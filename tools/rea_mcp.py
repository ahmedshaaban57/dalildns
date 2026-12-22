#!/usr/bin/env python3
"""Minimal MCP stdio client for the project-local REA server (tools/rea).

Standard library only. It launches `node tools/rea/node_modules/rea-agents/
scripts/rea.mjs mcp`, performs the MCP initialize handshake, and then lists
tools, prints one tool's schema, or calls a tool and prints the raw JSON-RPC
result. Nothing is simulated: every output comes from the REA server.

Usage:
  tools/rea_mcp.py list
  tools/rea_mcp.py schema TOOL
  tools/rea_mcp.py call TOOL '{"arg": "value"}' [--save FILE]
"""
import json
import os
import subprocess
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(HERE, "rea", "node_modules", "rea-agents", "scripts", "rea.mjs")
PROTOCOL = "2025-06-18"


class Client:
    def __init__(self, timeout=900):
        if not os.path.exists(SERVER):
            sys.exit(f"REA is not installed: run `npm ci` in {os.path.join(HERE, 'rea')}")
        self.p = subprocess.Popen(["node", SERVER, "mcp"], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  text=True, bufsize=1)
        self.next_id = 0
        self.timeout = timeout

    def _send(self, msg):
        self.p.stdin.write(json.dumps(msg) + "\n")
        self.p.stdin.flush()

    def request(self, method, params=None):
        self.next_id += 1
        rid = self.next_id
        self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}})
        result = {}

        def read():
            for line in self.p.stdout:
                line = line.strip()
                if not line:
                    continue
                msg = json.loads(line)
                if msg.get("id") == rid and ("result" in msg or "error" in msg):
                    result["msg"] = msg
                    return
                if "method" in msg and "id" in msg:  # server->client request (e.g. ping)
                    self._send({"jsonrpc": "2.0", "id": msg["id"], "result": {}})

        t = threading.Thread(target=read, daemon=True)
        t.start()
        t.join(self.timeout)
        if "msg" not in result:
            raise SystemExit(f"no response to {method} within {self.timeout}s")
        if "error" in result["msg"]:
            raise SystemExit(f"{method} failed: {json.dumps(result['msg']['error'])}")
        return result["msg"]["result"]

    def initialize(self):
        r = self.request("initialize", {"protocolVersion": PROTOCOL, "capabilities": {},
                                        "clientInfo": {"name": "dnsrel-rea-client", "version": "0.1.0"}})
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return r

    def tools(self):
        out, cursor = [], None
        while True:
            r = self.request("tools/list", {"cursor": cursor} if cursor else {})
            out += r.get("tools", [])
            cursor = r.get("nextCursor")
            if not cursor:
                return out

    def close(self):
        try:
            self.p.stdin.close()
            self.p.wait(timeout=10)
        except Exception:
            self.p.kill()


def main(argv):
    if not argv:
        print(__doc__)
        return 2
    c = Client()
    try:
        info = c.initialize()
        si = info.get("serverInfo", {})
        print(f"# server: {si.get('name')} {si.get('version')} (protocol {info.get('protocolVersion')})", file=sys.stderr)
        if argv[0] == "list":
            ts = c.tools()
            for t in ts:
                print(f"{t['name']}\t{(t.get('description') or '').splitlines()[0][:120]}")
            print(f"# {len(ts)} tools", file=sys.stderr)
        elif argv[0] == "schema":
            t = next((t for t in c.tools() if t["name"] == argv[1]), None)
            print(json.dumps(t, indent=2))
        elif argv[0] == "call":
            args = json.loads(argv[2]) if len(argv) > 2 and not argv[2].startswith("--") else {}
            r = c.request("tools/call", {"name": argv[1], "arguments": args})
            text = json.dumps(r, indent=2)
            if "--save" in argv:
                with open(argv[argv.index("--save") + 1], "w") as f:
                    f.write(text + "\n")
            print(text)
            if r.get("isError"):
                return 1
        else:
            print(__doc__)
            return 2
    finally:
        c.close()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

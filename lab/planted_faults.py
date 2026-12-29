#!/usr/bin/env python3
"""Two small DNS servers on loopback, one right and one with planted faults, to
see what different DNS tools say about the same problems. Root (port 53).

  lab/planted_faults.py OUT_DIR TOOL=COMMAND ...

In COMMAND, {ns} is the server address, {name} the name and {type} the record
type; a command with neither {ns} runs once per name. All output is kept in
OUT_DIR, one file per tool. 127.0.0.61 is right, 127.0.0.62 is faulty.
"""
import os
import socket
import socketserver
import struct
import subprocess
import sys
import threading

GOOD, BAD = "127.0.0.61", "127.0.0.62"
A, AAAA = 1, 28
RIGHT = {("same.example.com", A): "151.101.1.140", ("wrong.example.com", A): "151.101.1.141",
         ("missing.example.com", A): "151.101.1.142", ("blocked.example.com", A): "151.101.1.143",
         ("silent.example.com", A): "151.101.1.144", ("broken.example.com", A): "151.101.1.145",
         ("v6.example.com", A): "151.101.1.146", ("v6.example.com", AAAA): "2a04:4e42::396"}
FAULTY = {**RIGHT, ("wrong.example.com", A): "185.53.178.9", ("missing.example.com", A): "NXDOMAIN",
          ("blocked.example.com", A): "0.0.0.0", ("silent.example.com", A): "", ("broken.example.com", A): "SERVFAIL",
          ("v6.example.com", AAAA): "NXDOMAIN"}
RCODE = {"SERVFAIL": 2, "NXDOMAIN": 3}
CASES = [("same.example.com", "A"), ("wrong.example.com", "A"), ("missing.example.com", "A"), ("blocked.example.com", "A"),
         ("silent.example.com", "A"), ("broken.example.com", "A"), ("v6.example.com", "AAAA"), ("does-not-exist.example.com", "A")]


def reply(q, records, rewrite):
    labels, i = [], 12
    while q[i]:
        labels.append(q[i + 1:i + 1 + q[i]].decode("ascii", "replace").lower())
        i += 1 + q[i]
    qtype, end, name = struct.unpack(">H", q[i + 1:i + 3])[0], i + 5, ".".join(labels)
    v = records.get((name, qtype))
    if v is None:  # another type of a known name: empty answer; else a missing name
        known = any(n == name for n, _ in records)
        v = "EMPTY" if known else "185.53.178.10" if rewrite and qtype == A else "NXDOMAIN"
    if v == "":
        return None
    answer = b""
    if "." in v or ":" in v:
        data = socket.inet_pton(socket.AF_INET if qtype == A else socket.AF_INET6, v)
        answer = b"\xc0\x0c" + struct.pack(">HHIH", qtype, 1, 60, len(data)) + data
    return q[:2] + struct.pack(">HHHHH", 0x8180 | RCODE.get(v, 0), 1, bool(answer), 0, 0) + q[12:end] + answer


def serve(ip, records, rewrite):
    class H(socketserver.BaseRequestHandler):
        def handle(self):
            r = reply(self.request[0], records, rewrite)
            if r:
                self.request[1].sendto(r, self.client_address)
    s = socketserver.ThreadingUDPServer((ip, 53), H)
    s.daemon_threads = True
    threading.Thread(target=s.serve_forever, daemon=True).start()


def main(out_dir, tools):
    os.makedirs(out_dir, exist_ok=True)
    serve(GOOD, RIGHT, False)
    serve(BAD, FAULTY, True)
    for tool in tools:
        label, command = tool.split("=", 1)
        with open(os.path.join(out_dir, label + ".txt"), "w") as f:
            for name, rtype in CASES if "{name}" in command else [("", "")]:
                for ns in (GOOD, BAD) if "{ns}" in command else ("",):
                    args = [a.format(ns=ns, name=name, type=rtype) for a in command.split()]
                    r = subprocess.run(args, capture_output=True, text=True, timeout=60)
                    f.write(f"$ {os.path.basename(args[0])} {' '.join(args[1:])}\n{r.stdout}{r.stderr}[exit {r.returncode}]\n\n")
        print("wrote", label)


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2:])

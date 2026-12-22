#!/usr/bin/env python3
"""Check the live-monitoring run (CAPTURE=1 lab/serve-lab.sh) with REA.

Question: do the metrics each monitor exports match what was on the wire?
For every name and resolver, REA's packet view gives the answer count of the
last response each tool received (UDP or TCP, TC flag). The script writes
those facts; the acceptance test compares them with the scraped
dnsrel_probe_answers and blackbox probe_dns_answer_rrs / probe_success.

Usage: tools/rea_analyze_serve.py SERVE_RUN_DIR OUT_DIR
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rea_mcp import Client  # noqa: E402
from rea_analyze_lab import FIELDS, call, packets  # noqa: E402

EXTRA = ["tcp.srcport", "tcp.dstport", "dns.flags.truncated", "dns.rr.udp_payload_size"]
PORTS = {5320: "office", 5310: "vpn"}


def main(run, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    run = os.path.abspath(run)
    phases = {}
    for line in open(os.path.join(run, "phases.jsonl")):
        p = json.loads(line)
        phases.setdefault(p["phase"], {})[p["edge"]] = p["t"]
    c = Client()
    info = c.initialize()
    log = []
    out = {"rea_server": info.get("serverInfo"), "phases": phases, "calls": log, "findings": {}}
    try:
        r = call(c, out_dir, "80-serve-client-dns", "inspect_packet_capture",
                 {"path": os.path.join(run, "serve.pcap"), "fields": FIELDS + EXTRA,
                  "display_filter": "dns && (udp.port == 5310 || udp.port == 5320 || tcp.port == 5310 || tcp.port == 5320)",
                  "decode_as": ["tcp.port==5310,dns", "tcp.port==5320,dns", "udp.port==5310,dns", "udp.port==5320,dns"],
                  "match_limit": None}, log)
        raw = sorted(r["normalized_result"]["packets"], key=lambda x: float(x["frame.time_epoch"][0]))
        pk = packets(r)
        for rp, p in zip(raw, pk):
            g = lambda k: rp.get(k) or []
            p["tcp"] = bool(g("tcp.srcport"))
            p["tc"] = (g("dns.flags.truncated") or ["0"])[0] in ("1", "True", "true")
            p["edns"] = int(g("dns.rr.udp_payload_size")[0]) if g("dns.rr.udp_payload_size") else None
            if p["tcp"]:
                p["sport"] = int(g("tcp.srcport")[0])
                p["dport"] = int(g("tcp.dstport")[0])
        last = {}
        for tool, edges in phases.items():
            ps = [p for p in pk if edges["start"] <= p["t"] <= edges.get("end", 1e18)]
            per = {}
            for p in ps:
                if not p["response"] or p["sport"] not in PORTS:
                    continue
                key = "%s %s" % (PORTS[p["sport"]], p["qname"])
                e = per.setdefault(key, {"responses": 0, "tc_udp_responses": 0, "tcp_responses": 0})
                e["responses"] += 1
                e["tc_udp_responses"] += int(p["tc"] and not p["tcp"])
                e["tcp_responses"] += int(p["tcp"])
                e["last_answers"] = len(p["a"])
                e["last_tcp"] = p["tcp"]
                e["last_tc"] = p["tc"]
            queries = [p for p in ps if not p["response"]]
            last[tool] = {"by_vantage_name": per,
                          "query_edns_sizes": sorted({p["edns"] for p in queries if p["edns"] is not None}),
                          "queries_without_edns": sum(1 for p in queries if p["edns"] is None),
                          "evidence_id": r["evidence_id"]}
        out["findings"]["final_response_per_tool"] = last
    finally:
        c.close()
    with open(os.path.join(out_dir, "serve-findings.json"), "w") as f:
        json.dump(out, f, indent=1, sort_keys=True)
    for tool, v in out["findings"]["final_response_per_tool"].items():
        for k in sorted(v["by_vantage_name"]):
            if "huge" in k or "big" in k:
                print(tool, k, v["by_vantage_name"][k])


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(*sys.argv[1:])

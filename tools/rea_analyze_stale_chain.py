#!/usr/bin/env python3
"""REA analysis of the stale chain lab (lab/stale-chain-lab.sh).

Questions:
  0. Which upstream artifacts ran?  -> inspect_go_binary (AdGuard Home),
                                       inspect_elf_notes (dnsmasq, Unbound, BIND)
  1. After the upstream stopped, which TTL does each record of an expired
     alias chain carry, answer by answer?  -> inspect_packet_capture

Usage: tools/rea_analyze_stale_chain.py RUN_DIR ADGUARD DNSMASQ UNBOUND NAMED OUT_DIR
All facts written come from REA tool results (plus the lab's own stop time).
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rea_mcp import Client  # noqa: E402
from rea_analyze_lab import call  # noqa: E402
from rea_analyze_resolvers import elf_identity, first, g, ordered  # noqa: E402

SRV = {"127.0.0.90": "dnsmasq", "127.0.0.92": "adguard", "127.0.0.94": "unbound", "127.0.0.95": "bind"}
FIELDS = ["frame.number", "frame.time_epoch", "ip.src", "dns.qry.name", "dns.flags.rcode", "dns.count.answers",
          "dns.resp.type", "dns.resp.ttl"]


def main(run, adguard, dnsmasq, unbound, named, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    stopped = float(open(os.path.join(run, "upstream-stopped.txt")).read())
    out = {"calls": [], "findings": {}, "lab_versions": open(os.path.join(run, "versions.txt")).read().splitlines()}
    c = Client()
    out["rea_server"] = c.initialize().get("serverInfo")
    try:
        gb = call(c, out_dir, "500-adguard-go-binary", "inspect_go_binary", {"path": os.path.realpath(adguard)}, out["calls"])
        ident = {"adguard": {"evidence_id": gb["evidence_id"], "sha256": gb["normalized_result"]["artifact"]["sha256"]}}
        for i, (name, path) in enumerate([("dnsmasq", dnsmasq), ("unbound", unbound), ("named", named)]):
            ident[name] = elf_identity(call(c, out_dir, f"{501 + i}-{name}-elf-notes", "inspect_elf_notes",
                                            {"path": os.path.realpath(path)}, out["calls"]))
        cap = call(c, out_dir, "510-stale-chain", "inspect_packet_capture",
                   {"path": os.path.join(run, "stale-chain.pcap"), "fields": FIELDS, "match_limit": None,
                    "display_filter": "dns.flags.response == 1 && udp.srcport == 53 && ip.src in {%s}" % ", ".join(SRV)}, out["calls"])
    finally:
        c.close()
    per = {}
    for p in ordered(cap):
        n = int(first(p, "dns.count.answers", "0"))
        t = float(first(p, "frame.time_epoch"))
        types = ["CNAME" if str(x) == "5" else "A" for x in g(p, "dns.resp.type")[:n]]
        per.setdefault(SRV[first(p, "ip.src")], {}).setdefault(first(p, "dns.qry.name"), []).append(
            {"upstream_up": t < stopped, "s_after_stop": round(t - stopped, 1), "rcode": int(first(p, "dns.flags.rcode", "0")),
             "ttls": dict(zip(types, (int(x) for x in g(p, "dns.resp.ttl")[:n])))})
    out["findings"] = {"identity": ident, "stale_chain": {
        "evidence_id": cap["evidence_id"], "per_server": per,
        "note": "Published TTLs: short-alias CNAME 3 and A 300; all-short CNAME 3 and A 5."}}
    with open(os.path.join(out_dir, "stale-chain-findings.json"), "w") as f:
        json.dump(out, f, indent=1, sort_keys=True)
    print(json.dumps(out["findings"], indent=1))


if __name__ == "__main__":
    if len(sys.argv) != 7:
        sys.exit(__doc__)
    main(os.path.abspath(sys.argv[1]), *sys.argv[2:])

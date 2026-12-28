#!/usr/bin/env python3
"""REA analysis of the VPN lab (CAPTURE=1 lab/vpn-lab.sh full-redirect).

Questions:
  0. Which upstream artifacts ran?   -> inspect_go_binary (WireGuard),
                                        inspect_elf_notes (dnsmasq, Unbound)
  1. Which TTL does dnsmasq give the company's own records, and which the
     records it forwards?            -> inspect_packet_capture
  2. When the company answers all DNS itself, who seems to answer a question
     that was sent to 1.1.1.1?       -> inspect_packet_capture
  3. What does the company's internet line show of the VPN and of the inside
     names?                          -> inspect_packet_capture

Usage: tools/rea_analyze_vpn.py RUN_DIR WIREGUARD DNSMASQ UNBOUND OUT_DIR
All facts written come from REA tool results.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rea_mcp import Client  # noqa: E402
from rea_analyze_lab import call  # noqa: E402
from rea_analyze_resolvers import elf_identity, first, g, ordered  # noqa: E402

FIELDS = ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "udp.srcport", "udp.dstport", "dns.flags.response", "dns.flags.rcode",
          "dns.qry.name", "dns.count.answers", "dns.resp.ttl", "dns.a"]


def main(run, wireguard, dnsmasq, unbound, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    out = {"calls": [], "findings": {}}
    c = Client()
    out["rea_server"] = c.initialize().get("serverInfo")

    def cap(label, side, flt):
        return call(c, out_dir, label, "inspect_packet_capture",
                    {"path": os.path.join(run, f"full-redirect-{side}.pcap"), "fields": FIELDS, "match_limit": None, "display_filter": flt}, out["calls"])
    try:
        gb = call(c, out_dir, "600-wireguard-go-binary", "inspect_go_binary", {"path": os.path.realpath(wireguard)}, out["calls"])
        ident = {"wireguard": {"evidence_id": gb["evidence_id"], "sha256": gb["normalized_result"]["artifact"]["sha256"]}}
        for i, (name, path) in enumerate([("dnsmasq", dnsmasq), ("unbound", unbound)]):
            ident[name] = elf_identity(call(c, out_dir, f"{601 + i}-{name}-elf-notes", "inspect_elf_notes", {"path": os.path.realpath(path)}, out["calls"]))
        vpn = cap("610-inside-the-vpn", "vpn", "dns.flags.response == 1 && udp.srcport == 53")
        line = cap("611-internet-line", "line", "udp")
    finally:
        c.close()

    answers = {}
    for p in ordered(vpn):
        if int(first(p, "dns.count.answers", "0")) == 0:
            continue
        e = answers.setdefault(first(p, "dns.qry.name"), {}).setdefault("answered as " + first(p, "ip.src"), [])
        r = {"addresses": g(p, "dns.a"), "ttl": int(first(p, "dns.resp.ttl"))}
        if r not in e:
            e.append(r)
    wg, names = 0, set()
    for p in ordered(line):
        if "51820" in (first(p, "udp.srcport"), first(p, "udp.dstport")):
            wg += 1
        elif first(p, "dns.qry.name"):
            names.add(first(p, "dns.qry.name"))
    out["findings"] = {"identity": ident,
                       "inside_the_vpn": {"evidence_id": vpn["evidence_id"], "answers": answers},
                       "internet_line": {"evidence_id": line["evidence_id"], "wireguard_packets": wg, "names_in_plain_dns": sorted(names)}}
    with open(os.path.join(out_dir, "vpn-findings.json"), "w") as f:
        json.dump(out, f, indent=1, sort_keys=True)
    print(json.dumps(out["findings"], indent=1))


if __name__ == "__main__":
    if len(sys.argv) != 6:
        sys.exit(__doc__)
    main(os.path.abspath(sys.argv[1]), *sys.argv[2:])

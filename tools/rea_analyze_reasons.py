#!/usr/bin/env python3
"""REA analysis of the reasons lab (lab/reasons-lab.sh).

Questions:
  0. Which upstream artifacts ran?   -> inspect_go_binary (Blocky, AdGuard Home),
                                        inspect_elf_notes (dnsmasq, Unbound, BIND)
  1. Blocked name answered with "does not exist": reply and reason per product
                                     -> inspect_packet_capture
  2. Dead source: reply and reason per product  -> inspect_packet_capture
  3. IPv6 question for a name with only an IPv4 address
                                     -> inspect_packet_capture
  4. DNS over TLS: dnsrel's questions as BIND received them, and whether any
     question reached the TLS servers in plain DNS at that time
                                     -> inspect_packet_capture

Usage: tools/rea_analyze_reasons.py RUN_DIR BLOCKY ADGUARD DNSMASQ UNBOUND NAMED OUT_DIR
All facts written come from REA tool results.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rea_mcp import Client  # noqa: E402
from rea_analyze_lab import call  # noqa: E402
from rea_analyze_resolvers import elf_identity, first, g, ordered  # noqa: E402
from rea_analyze_verdicts import SERVERS, SRV, go_identity  # noqa: E402

DNS = ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "udp.srcport", "udp.dstport", "dns.id", "dns.flags.response",
       "dns.flags.rcode", "dns.qry.name", "dns.qry.type", "dns.count.answers", "dns.count.auth_rr", "dns.a", "dns.aaaa",
       "dns.opt.ext_error.info_code", "dns.opt.ext_error.extra_text"]
TLS = ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport", "dns.id", "dns.flags.response",
       "dns.flags.rcode", "dns.qry.name", "dns.a"]


def replies(sc):
    """Distinct replies per product and question type."""
    out = {}
    for p in ordered(sc):
        t = {"1": "A", "28": "AAAA"}.get(first(p, "dns.qry.type"), first(p, "dns.qry.type"))
        r = {"rcode": int(first(p, "dns.flags.rcode", "0")), "addresses": g(p, "dns.a") + g(p, "dns.aaaa"),
             "authority_records": int(first(p, "dns.count.auth_rr", "0")),
             "ede": g(p, "dns.opt.ext_error.info_code"), "ede_text": g(p, "dns.opt.ext_error.extra_text")}
        seen = out.setdefault(SRV[first(p, "ip.src")], {}).setdefault(t, [])
        if r not in seen:
            seen.append(r)
    return {"evidence_id": sc["evidence_id"], "distinct_replies": out, "note": "rcode 0 = NOERROR, 2 = SERVFAIL, 3 = NXDOMAIN, 5 = REFUSED."}


def main(run, blocky, adguard, dnsmasq, unbound, named, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    pcap = os.path.join(run, "reasons.pcapng")
    out = {"calls": [], "findings": {}, "lab_versions": open(os.path.join(run, "versions.txt")).read().splitlines()}
    c = Client()
    out["rea_server"] = c.initialize().get("serverInfo")

    def cap(label, fields, flt):
        return call(c, out_dir, label, "inspect_packet_capture",
                    {"path": pcap, "fields": fields, "match_limit": None, "display_filter": flt}, out["calls"])
    reply = 'dns.flags.response == 1 && udp.srcport == 53 && ip.src in {%s} && dns.qry.name == "%%s"' % SERVERS
    try:
        ident = {}
        for i, (name, path) in enumerate([("blocky", blocky), ("adguard", adguard)]):
            ident[name] = go_identity(call(c, out_dir, f"{700 + i}-{name}-go-binary", "inspect_go_binary",
                                           {"path": os.path.realpath(path)}, out["calls"]))
        for i, (name, path) in enumerate([("dnsmasq", dnsmasq), ("unbound", unbound), ("named", named)]):
            ident[name] = elf_identity(call(c, out_dir, f"{702 + i}-{name}-elf-notes", "inspect_elf_notes",
                                            {"path": os.path.realpath(path)}, out["calls"]))
        q1 = cap("710-q1-blocked", DNS, reply % "ads.corp.example")
        q2 = cap("711-q2-dead-source", DNS, reply % "www.dead.example")
        q3 = cap("712-q3-ipv4-only", DNS, (reply % "v4.corp.example") + " && dns.qry.type == 28")
        q4 = cap("713-q4-dns-over-tls", TLS, "tcp.port == 853 && dns")
        plain = cap("714-q4-plain-questions", DNS, "udp.dstport == 53 && dns.flags.response == 0 && ip.dst in {127.0.0.84, 127.0.0.85}")
    finally:
        c.close()
    f = out["findings"]
    f["identity"], f["q1_blocked_name"], f["q2_dead_source"], f["q3_ipv4_only_name"] = ident, replies(q1), replies(q2), replies(q3)
    tls = [{"to_server": first(p, "tcp.dstport") == "853", "dns_id": g(p, "dns.id"), "qname": g(p, "dns.qry.name"),
            "rcode": g(p, "dns.flags.rcode"), "a": g(p, "dns.a")} for p in ordered(q4)]
    start = min((float(first(p, "frame.time_epoch")) for p in ordered(q4)), default=0)
    f["q4_dns_over_tls"] = {"evidence_id": q4["evidence_id"], "plain_evidence_id": plain["evidence_id"], "bind_exchanges": tls,
                            "plain_questions_to_the_tls_servers_since_then": sum(
                                float(first(p, "frame.time_epoch")) >= start for p in ordered(plain))}
    with open(os.path.join(out_dir, "reasons-findings.json"), "w") as fh:
        json.dump(out, fh, indent=1, sort_keys=True)
    print(json.dumps({"calls": out["calls"], "findings": f}, indent=1))


if __name__ == "__main__":
    if len(sys.argv) != 8:
        sys.exit(__doc__)
    main(os.path.abspath(sys.argv[1]), *sys.argv[2:])

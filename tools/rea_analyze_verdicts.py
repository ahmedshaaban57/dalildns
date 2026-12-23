#!/usr/bin/env python3
"""REA analysis of the verdicts lab (lab/verdicts-lab.sh).

Questions:
  0. Which upstream artifacts ran?   -> inspect_go_binary (Blocky, AdGuard Home),
                                        inspect_elf_notes (dnsmasq, Unbound, BIND)
  1. Blocked name: reply per product -> inspect_packet_capture
  2. Slow "not found": what clients of each product get, and when
                                     -> inspect_packet_capture
  3. DNS over HTTPS: dnsrel's requests as BIND received them, and whether any
     of those questions was sent in plain DNS by the client
                                     -> inspect_packet_capture

Usage: tools/rea_analyze_verdicts.py RUN_DIR BLOCKY ADGUARD DNSMASQ UNBOUND NAMED OUT_DIR
All facts written come from REA tool results.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rea_mcp import Client  # noqa: E402
from rea_analyze_lab import call  # noqa: E402
from rea_analyze_resolvers import elf_identity, first, g, ordered  # noqa: E402

SRV = {"127.0.0.44": "upstream", "127.0.0.80": "dnsmasq", "127.0.0.81": "blocky", "127.0.0.82": "adguard",
       "127.0.0.84": "unbound", "127.0.0.85": "bind"}
SERVERS = ", ".join(SRV)
DNS = ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "udp.srcport", "udp.dstport", "dns.id", "dns.flags.response",
       "dns.flags.rcode", "dns.qry.name", "dns.qry.type", "dns.count.answers", "dns.resp.ttl", "dns.a", "dns.aaaa"]
HTTP = ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport", "http2.streamid",
        "http2.headers.method", "http2.headers.path", "http2.headers.content_type", "http2.headers.status",
        "dns.id", "dns.flags.response", "dns.flags.rcode", "dns.qry.name", "dns.a"]


def go_identity(sc):
    bi = sc["normalized_result"]["build_info"]
    lines = bi["module_text"].splitlines()
    builds = dict(l.split("\t", 1)[1].split("=", 1) for l in lines if l.startswith("build\t") and "=" in l)
    return {"evidence_id": sc["evidence_id"], "sha256": sc["normalized_result"]["artifact"]["sha256"],
            "go_version": bi["go_version"], "module": next((l.split("\t", 1)[1] for l in lines if l.startswith("mod\t")), None),
            "vcs.revision": builds.get("vcs.revision")}


def main(run, blocky, adguard, dnsmasq, unbound, named, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    pcap = os.path.join(run, "verdicts.pcapng")
    out = {"calls": [], "findings": {}, "lab_versions": open(os.path.join(run, "versions.txt")).read().splitlines()}
    c = Client()
    out["rea_server"] = c.initialize().get("serverInfo")

    def cap(label, fields, flt):
        return call(c, out_dir, label, "inspect_packet_capture",
                    {"path": pcap, "fields": fields, "match_limit": None, "display_filter": flt}, out["calls"])
    try:
        ident = {}
        for i, (name, path) in enumerate([("blocky", blocky), ("adguard", adguard)]):
            ident[name] = go_identity(call(c, out_dir, f"{400 + i}-{name}-go-binary", "inspect_go_binary",
                                           {"path": os.path.realpath(path)}, out["calls"]))
        for i, (name, path) in enumerate([("dnsmasq", dnsmasq), ("unbound", unbound), ("named", named)]):
            ident[name] = elf_identity(call(c, out_dir, f"{402 + i}-{name}-elf-notes", "inspect_elf_notes",
                                            {"path": os.path.realpath(path)}, out["calls"]))
        q1 = cap("410-q1-blocked", DNS, 'dns.flags.response == 1 && udp.srcport == 53 && ip.src in {%s} && dns.qry.name == "ads.corp.example"' % SERVERS)
        q2 = cap("411-q2-slow-not-found", DNS, 'udp.port == 53 && dns.qry.name contains "dnsrel-nx-"')
        q3 = cap("412-q3-doh", HTTP, 'tcp.port == 443 && ip.addr == 127.0.0.85 && http2 && (dns || http2.headers.method || http2.headers.status)')
        tls = cap("413-q3-tls", ["frame.number", "frame.time_epoch", "ip.dst", "tls.handshake.extensions_alpn_str",
                                 "tls.handshake.extensions_server_name"], "tls.handshake.type == 1")
    finally:
        c.close()
    out["findings"]["identity"] = ident

    blocked = {}
    for p in ordered(q1):
        t = {"1": "A", "28": "AAAA"}.get(first(p, "dns.qry.type"), first(p, "dns.qry.type"))
        r = {"rcode": int(first(p, "dns.flags.rcode", "0")), "addresses": g(p, "dns.a") + g(p, "dns.aaaa"),
             "ttl": int(first(p, "dns.resp.ttl", "-1")) if int(first(p, "dns.count.answers", "0")) else None}
        seen = blocked.setdefault(SRV[first(p, "ip.src")], {}).setdefault(t, [])
        if r not in seen:
            seen.append(r)
    out["findings"]["q1_blocked_name"] = {"evidence_id": q1["evidence_id"], "distinct_replies": blocked,
                                          "note": "rcode 0 = NOERROR, 3 = NXDOMAIN. upstream is the unblocked answer."}

    # A client of a product talks to the product's address; the products
    # themselves only talk to the upstream (127.0.0.44).
    asked = {}
    for p in ordered(q2):
        src, dst, resp = first(p, "ip.src"), first(p, "ip.dst"), first(p, "dns.flags.response") in ("1", "True", "true")
        server = src if resp else dst
        if (first(p, "udp.srcport") if resp else first(p, "udp.dstport")) != "53" or server == "127.0.0.44":
            continue
        e = asked.setdefault(SRV[server], {}).setdefault(first(p, "dns.qry.name"), {"queries": [], "replies": []})
        t = float(first(p, "frame.time_epoch"))
        t0 = e["queries"][0] if e["queries"] else t
        if resp:
            e["replies"].append({"s_after_first_query": round(t - t0, 2), "rcode": int(first(p, "dns.flags.rcode", "0"))})
        else:
            e["queries"].append(t)
    for per in asked.values():
        for e in per.values():
            e["queries"] = [round(t - e["queries"][0], 2) for t in e["queries"]]
    out["findings"]["q2_slow_not_found"] = {"evidence_id": q2["evidence_id"], "per_server": asked,
                                            "note": "Seconds since the client's first query for that name."}

    http = []
    for p in ordered(q3):
        e = {"to_server": first(p, "tcp.dstport") == "443", "method": g(p, "http2.headers.method"), "path": g(p, "http2.headers.path"),
             "content_type": g(p, "http2.headers.content_type"), "status": g(p, "http2.headers.status"), "dns_id": g(p, "dns.id"),
             "qname": g(p, "dns.qry.name"), "rcode": g(p, "dns.flags.rcode"), "a": g(p, "dns.a")}
        http.append({k: v for k, v in e.items() if v not in ([], None)})
    out["findings"]["q3_doh"] = {"evidence_id": q3["evidence_id"], "tls_evidence_id": tls["evidence_id"], "bind_exchanges": http,
                                 "client_hellos": [{"to": SRV[first(p, "ip.dst")], "alpn": g(p, "tls.handshake.extensions_alpn_str"),
                                                    "sni": g(p, "tls.handshake.extensions_server_name")} for p in ordered(tls)]}
    with open(os.path.join(out_dir, "verdicts-findings.json"), "w") as f:
        json.dump(out, f, indent=1, sort_keys=True)
    print(json.dumps({"calls": out["calls"], "findings": out["findings"]}, indent=1))


if __name__ == "__main__":
    if len(sys.argv) != 8:
        sys.exit(__doc__)
    main(os.path.abspath(sys.argv[1]), *sys.argv[2:])

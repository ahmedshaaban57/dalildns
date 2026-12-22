#!/usr/bin/env python3
"""REA analysis of the resolvers lab (lab/resolvers-lab.sh): Pi-hole FTL,
AdGuard Home, systemd-resolved, Knot Resolver and BIND 9.

Questions:
  0. Which upstream artifacts ran?      -> inspect_go_binary (AdGuard Home),
                                           inspect_elf_notes (the other four)
  1. CNAME order: with a CNAME-last upstream, what order did each server send
     to its clients, query by query (cache miss, then hits)?
                                        -> inspect_packet_capture
  2. Disagreeing upstreams: what did each server answer for pool.corp.example
     and same.corp.example, query by query, with which TTL?
                                        -> inspect_packet_capture
  3. Upstream down (refused, then silent): what did each server answer for
     stale.corp.example, with which rcode, TTL and delay?
                                        -> inspect_packet_capture

Usage: tools/rea_analyze_resolvers.py RUN_DIR ADGUARD PIHOLE_FTL KRESD NAMED RESOLVED OUT_DIR
All facts written come from REA tool results (plus the lab's own phase times).
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rea_mcp import Client  # noqa: E402
from rea_analyze_lab import call  # noqa: E402

SRV = {"127.0.0.40": "upstream-cname-last", "127.0.0.42": "member-a", "127.0.0.53": "resolved",
       "127.0.0.70": "pihole", "127.0.0.71": "adguard", "127.0.0.72": "knot", "127.0.0.73": "bind"}
SERVERS = "127.0.0.53, 127.0.0.70, 127.0.0.71, 127.0.0.72, 127.0.0.73"
FIELDS = ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "udp.dstport", "dns.id", "dns.flags.rcode",
          "dns.qry.name", "dns.count.answers", "dns.resp.type", "dns.resp.name", "dns.resp.ttl", "dns.a", "dns.time"]


def g(p, k):
    return p.get(k) or []


def first(p, k, d=None):
    v = g(p, k)
    return v[0] if v else d


def ordered(sc):
    return sorted(sc["normalized_result"]["packets"], key=lambda p: float(first(p, "frame.time_epoch", 0)))


def elf_identity(sc):
    n = sc["normalized_result"]
    return {"evidence_id": sc["evidence_id"], "sha256": n["artifact"]["sha256"],
            "build_id": next((e["gnu"]["build_id_hex"] for e in n["entries"] if (e.get("gnu") or {}).get("build_id_hex")), None),
            "fdo_package": next((e["fdo"] for e in n["entries"] if e.get("fdo")), None)}


def main(run, adguard, pihole, kresd, named, resolved, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    pcap = os.path.join(run, "resolvers.pcap")
    phases = [json.loads(l) for l in open(os.path.join(run, "phases.jsonl"))]
    edge = {p["edge"]: p["t"] for p in phases if p["phase"] == "q3"}
    out = {"calls": [], "findings": {}, "lab_versions": open(os.path.join(run, "versions.txt")).read().splitlines()}
    c = Client()
    out["rea_server"] = c.initialize().get("serverInfo")
    try:
        gb = call(c, out_dir, "300-adguardhome-go-binary", "inspect_go_binary", {"path": os.path.abspath(adguard)}, out["calls"])
        elf = {}
        for i, (name, path) in enumerate([("pihole-FTL", pihole), ("kresd", kresd), ("named", named), ("systemd-resolved", resolved)]):
            elf[name] = call(c, out_dir, "%d-%s-elf-notes" % (301 + i, name), "inspect_elf_notes",
                             {"path": os.path.realpath(path)}, out["calls"])
        q1 = call(c, out_dir, "310-q1-cname-order", "inspect_packet_capture",
                  {"path": pcap, "fields": FIELDS, "match_limit": None,
                   "display_filter": "dns.flags.response == 1 && udp.srcport == 53 && (ip.src in {%s} || (ip.src == 127.0.0.40 && ip.dst == 127.0.0.1)) && dns.qry.name in {\"app.corp.example\", \"chain.corp.example\"}" % SERVERS},
                  out["calls"])
        q2 = call(c, out_dir, "311-q2-pool-answers", "inspect_packet_capture",
                  {"path": pcap, "fields": FIELDS, "match_limit": None,
                   "display_filter": 'dns.flags.response == 1 && udp.srcport == 53 && ip.src in {%s} && dns.qry.name in {"pool.corp.example", "same.corp.example"}' % SERVERS},
                  out["calls"])
        q3 = call(c, out_dir, "312-q3-upstream-down", "inspect_packet_capture",
                  {"path": pcap, "fields": FIELDS, "match_limit": None,
                   "display_filter": 'dns.flags.response == 1 && udp.srcport == 53 && dns.qry.name == "stale.corp.example" && ip.src in {%s}' % SERVERS},
                  out["calls"])
    finally:
        c.close()

    bi = gb["normalized_result"]["build_info"]
    lines = bi["module_text"].splitlines()
    builds = dict(l.split("\t", 1)[1].split("=", 1) for l in lines if l.startswith("build\t") and "=" in l)
    ident = {"adguard": {"evidence_id": gb["evidence_id"], "sha256": gb["normalized_result"]["artifact"]["sha256"],
                         "go_version": bi["go_version"],
                         "module_path": next((l.split("\t")[1] for l in lines if l.startswith("mod\t")), None),
                         "module": next((l.split("\t")[2] for l in lines if l.startswith("mod\t")), None),
                         "vcs.revision": builds.get("vcs.revision"), "vcs.time": builds.get("vcs.time"),
                         "vcs.modified": builds.get("vcs.modified"), "CGO_ENABLED": builds.get("CGO_ENABLED"),
                         "dnsproxy": next((l.split("\t")[2] for l in lines if l.startswith("dep\tgithub.com/AdguardTeam/dnsproxy\t")), None),
                         "trimpath": builds.get("-trimpath")}}
    for name, sc in elf.items():
        ident[name] = elf_identity(sc)
    out["findings"]["identity"] = ident

    # Q1: order per server, in time order (first = cache miss for each name).
    seq = {}
    for p in ordered(q1):
        n = int(first(p, "dns.count.answers", "0"))
        types = [str(t) for t in g(p, "dns.resp.type")][:n]
        names = g(p, "dns.resp.name")[:n]
        seq.setdefault(SRV[first(p, "ip.src")], {}).setdefault(first(p, "dns.qry.name", ""), []).append(
            {"t": float(first(p, "frame.time_epoch")), "order": ["%s %s" % (t, nm) for t, nm in zip(types, names)],
             "cname_first": bool(types) and types[0] == "5"})
    out["findings"]["q1_cname_order"] = {
        "question": "With an upstream that sends the CNAME after its target's records, what order reaches clients of each server, query by query?",
        "evidence_id": q1["evidence_id"], "per_server": seq,
        "note": "dns.resp.type is TShark's numeric type: 1 = A, 5 = CNAME. Responses from the five servers (they answer only clients) and from the upstream to 127.0.0.1 (clients and forwarders share that address, so the upstream list is longer); app.corp.example was first asked by the glibc client, chain.corp.example first by dnsrel."}

    # Q2: answers and TTLs per server in time order.
    q2seq = {}
    for p in ordered(q2):
        q2seq.setdefault(first(p, "dns.qry.name"), {}).setdefault(SRV[first(p, "ip.src")], []).append(
            {"t": float(first(p, "frame.time_epoch")), "a": ",".join(sorted(g(p, "dns.a"))),
             "ttl": int(first(p, "dns.resp.ttl", "-1"))})
    summary = {}
    for qn, per in q2seq.items():
        for k, v in per.items():
            a = [e["a"] for e in v]
            ttls = [e["ttl"] for e in v]
            summary.setdefault(qn, {})[k] = {
                "responses": len(v), "distinct": sorted(set(a)), "switches": sum(1 for x, y in zip(a, a[1:]) if x != y),
                "ttls": sorted(set(ttls)), "max_ttl": max(ttls),
                "answers_changed_while_ttl_held": sum(1 for x, y in zip(v, v[1:]) if x["a"] != y["a"] and x["ttl"] == y["ttl"])}
    out["findings"]["q2_disagreeing_upstreams"] = {
        "question": "Two upstreams disagree on pool.corp.example and agree on same.corp.example (TTL 1 at both). What does each server answer, query after query, with which TTL?",
        "evidence_id": q2["evidence_id"], "sequence": q2seq, "summary": summary,
        "note": "Responses from the five servers only (member-a direct answers are in q2-observations.jsonl). Includes dnsrel's quick re-asks (-recheck 3). Published TTL is 1 everywhere; a larger TTL comes from the server."}

    # Q3: before / after the upstream stopped, then went silent.
    queries, st = {}, {}
    for p in ordered(q3):
        t = float(first(p, "frame.time_epoch"))
        st_entry = {"t": t, "rcode": int(first(p, "dns.flags.rcode", "0")), "answers": g(p, "dns.a"),
                    "ttls": [int(x) for x in g(p, "dns.resp.ttl")],
                    "delay_ms": round(float(first(p, "dns.time", "0")) * 1000, 1),
                    "phase": "before" if t < edge["upstream-refusing"] else ("refused" if t < edge["upstream-silent"] else "silent")}
        st.setdefault(SRV[first(p, "ip.src")], []).append(st_entry)
    out["findings"]["q3_upstream_down"] = {
        "question": "The upstream stops (port closed: refused), later goes silent (timeouts); the 3 s TTL has run out. What does each server answer, with which rcode, TTL and delay?",
        "evidence_id": q3["evidence_id"], "per_server": st, "phase_edges": edge,
        "note": "rcode 0 = NOERROR, 2 = SERVFAIL. dns.time is TShark's query-to-response time. A query with no response in the capture timed out at the client (6 s); it does not appear here. Serve-stale was switched on in every product (see lab/resolvers/)."}
    with open(os.path.join(out_dir, "resolvers-findings.json"), "w") as f:
        json.dump(out, f, indent=1, sort_keys=True)
    print(json.dumps({"identity": {k: {x: v.get(x) for x in ("module", "vcs.revision", "go_version", "build_id", "fdo_package")} for k, v in ident.items()},
                      "q1": {k: {q: [e["cname_first"] for e in v] for q, v in d.items()} for k, d in seq.items()},
                      "q2": summary,
                      "q3": {k: [(e["phase"], e["rcode"], e["ttls"], e["delay_ms"]) for e in v] for k, v in st.items()}}, indent=1))


if __name__ == "__main__":
    if len(sys.argv) != 8:
        sys.exit(__doc__)
    main(os.path.abspath(sys.argv[1]), *sys.argv[2:])

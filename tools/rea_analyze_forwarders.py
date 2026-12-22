#!/usr/bin/env python3
"""REA analysis of the forwarders lab (lab/forwarders-lab.sh): dnsmasq and Blocky.

Questions:
  0. Which upstream artifacts ran?      -> inspect_go_binary (Blocky),
                                           inspect_elf_notes (dnsmasq)
  1. CNAME order: with a CNAME-last upstream, what order did each forwarder
     send to its clients, query by query (cache miss, then hits)?
                                        -> inspect_packet_capture
  2. Disagreeing upstreams: what did each forwarder answer for
     pool.corp.example, query by query? -> inspect_packet_capture
  3. Upstream down: what did each forwarder answer for stale.corp.example
     before and after the upstream stopped, with which TTL and rcode?
                                        -> inspect_packet_capture

Usage: tools/rea_analyze_forwarders.py RUN_DIR DNSMASQ_BIN BLOCKY_BIN OUT_DIR
All facts written come from REA tool results (plus the lab's own phase times).
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rea_mcp import Client  # noqa: E402
from rea_analyze_lab import call  # noqa: E402

FWD = {"127.0.0.40": "upstream-cname-last", "127.0.0.50": "dnsmasq", "127.0.0.60": "blocky",
       "127.0.0.51": "dnsmasq-stale", "127.0.0.61": "blocky-stale",
       "127.0.0.52": "dnsmasq-pool", "127.0.0.62": "blocky-pool"}
FIELDS = ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "udp.dstport", "dns.id", "dns.flags.rcode",
          "dns.qry.name", "dns.count.answers", "dns.resp.type", "dns.resp.name", "dns.resp.ttl", "dns.a"]


def g(p, k):
    return p.get(k) or []


def first(p, k, d=None):
    v = g(p, k)
    return v[0] if v else d


def main(run, dnsmasq, blocky, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    pcap = os.path.join(run, "forwarders.pcap")
    phases = [json.loads(l) for l in open(os.path.join(run, "phases.jsonl"))]
    stopped = next(p["t"] for p in phases if p["phase"] == "q3" and p["edge"] == "upstream-stopped")
    out = {"calls": [], "findings": {}, "lab_versions": open(os.path.join(run, "versions.txt")).read().splitlines()}
    c = Client()
    out["rea_server"] = c.initialize().get("serverInfo")
    try:
        gb = call(c, out_dir, "200-blocky-go-binary", "inspect_go_binary", {"path": os.path.abspath(blocky)}, out["calls"])
        en = call(c, out_dir, "201-dnsmasq-elf-notes", "inspect_elf_notes", {"path": os.path.abspath(dnsmasq)}, out["calls"])
        q1 = call(c, out_dir, "210-q1-cname-order", "inspect_packet_capture",
                  {"path": pcap, "fields": FIELDS, "match_limit": None,
                   "display_filter": "dns.flags.response == 1 && udp.srcport == 53 && ip.src in {127.0.0.40, 127.0.0.50, 127.0.0.60} && ip.dst == 127.0.0.1"},
                  out["calls"])
        q2 = call(c, out_dir, "211-q2-pool-answers", "inspect_packet_capture",
                  {"path": pcap, "fields": FIELDS, "match_limit": None,
                   "display_filter": 'dns.flags.response == 1 && udp.srcport == 53 && ip.src in {127.0.0.52, 127.0.0.62} && dns.qry.name == "pool.corp.example"'},
                  out["calls"])
        q3 = call(c, out_dir, "212-q3-upstream-down", "inspect_packet_capture",
                  {"path": pcap, "fields": FIELDS, "match_limit": None,
                   "display_filter": 'dns.flags.response == 1 && udp.srcport == 53 && ip.src in {127.0.0.51, 127.0.0.61} && dns.qry.name == "stale.corp.example"'},
                  out["calls"])
    finally:
        c.close()

    bi = gb["normalized_result"]["build_info"]
    lines = bi["module_text"].splitlines()
    builds = dict(l.split("\t", 1)[1].split("=", 1) for l in lines if l.startswith("build\t") and "=" in l)
    notes = en["normalized_result"]
    out["findings"]["identity"] = {
        "blocky": {"evidence_id": gb["evidence_id"], "sha256": gb["normalized_result"]["artifact"]["sha256"],
                   "go_version": bi["go_version"],
                   "module": next((l.split("\t")[2] for l in lines if l.startswith("mod\t")), None),
                   "vcs.revision": builds.get("vcs.revision"), "vcs.time": builds.get("vcs.time"),
                   "vcs.modified": builds.get("vcs.modified"), "CGO_ENABLED": builds.get("CGO_ENABLED")},
        "dnsmasq": {"evidence_id": en["evidence_id"], "sha256": notes["artifact"]["sha256"],
                    "build_id": next((e["gnu"]["build_id_hex"] for e in notes["entries"] if (e.get("gnu") or {}).get("build_id_hex")), None),
                    "fdo_package": next((e["fdo"] for e in notes["entries"] if e.get("fdo")), None)},
    }

    # Q1: order per forwarder, in time order (first = cache miss for each name).
    seq = {}
    for p in sorted(q1["normalized_result"]["packets"], key=lambda p: float(first(p, "frame.time_epoch", 0))):
        n = int(first(p, "dns.count.answers", "0"))
        types = [str(t) for t in g(p, "dns.resp.type")][:n]
        names = g(p, "dns.resp.name")[:n]
        q = first(p, "dns.qry.name", "")
        seq.setdefault(FWD[first(p, "ip.src")], {}).setdefault(q, []).append(
            {"t": float(first(p, "frame.time_epoch")), "order": ["%s %s" % (t, nm) for t, nm in zip(types, names)],
             "cname_first": bool(types) and types[0] == "5"})
    out["findings"]["q1_cname_order"] = {
        "question": "With an upstream that sends the CNAME after its target's records, what order reaches clients of dnsmasq and Blocky, query by query?",
        "evidence_id": q1["evidence_id"], "per_forwarder": seq,
        "note": "dns.resp.type is TShark's numeric type: 1 = A, 5 = CNAME. Responses to 127.0.0.1 only (the clients); upstream responses to the forwarders are excluded by ip.src."}

    # Q2: pool answers per forwarder in time order.
    pool = {}
    for p in sorted(q2["normalized_result"]["packets"], key=lambda p: float(first(p, "frame.time_epoch", 0))):
        pool.setdefault(FWD[first(p, "ip.src")], []).append(",".join(sorted(g(p, "dns.a"))))
    summary = {}
    for k, v in pool.items():
        switches = sum(1 for a, b in zip(v, v[1:]) if a != b)
        summary[k] = {"responses": len(v), "distinct": sorted(set(v)), "switches": switches,
                      "count": {a: v.count(a) for a in sorted(set(v))}}
    out["findings"]["q2_disagreeing_upstreams"] = {
        "question": "Two upstreams disagree on pool.corp.example. What does each forwarder answer, query after query?",
        "evidence_id": q2["evidence_id"], "sequence": pool, "summary": summary}

    # Q3: before / after the upstream stopped.
    st = {}
    for p in sorted(q3["normalized_result"]["packets"], key=lambda p: float(first(p, "frame.time_epoch", 0))):
        t = float(first(p, "frame.time_epoch"))
        st.setdefault(FWD[first(p, "ip.src")], []).append(
            {"after_upstream_stopped_s": round(t - stopped, 2), "rcode": int(first(p, "dns.flags.rcode", "0")),
             "answers": g(p, "dns.a"), "ttls": [int(x) for x in g(p, "dns.resp.ttl")]})
    out["findings"]["q3_upstream_down"] = {
        "question": "The upstream stops; the 3 s TTL runs out. What does each forwarder answer, with which TTL and rcode?",
        "evidence_id": q3["evidence_id"], "per_forwarder": st, "upstream_stopped_epoch": stopped,
        "note": "rcode 0 = NOERROR, 2 = SERVFAIL. dnsmasq ran with --use-stale-cache; Blocky with its defaults."}
    with open(os.path.join(out_dir, "forwarders-findings.json"), "w") as f:
        json.dump(out, f, indent=1, sort_keys=True)
    print(json.dumps({"identity_blocky": out["findings"]["identity"]["blocky"],
                      "q1": {k: {q: [e["cname_first"] for e in v] for q, v in d.items()} for k, d in seq.items()},
                      "q2": summary,
                      "q3": {k: [(e["after_upstream_stopped_s"], e["rcode"], e["ttls"]) for e in v] for k, v in st.items()}}, indent=1))


if __name__ == "__main__":
    if len(sys.argv) != 5:
        sys.exit(__doc__)
    main(os.path.abspath(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4])

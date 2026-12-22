#!/usr/bin/env python3
"""REA analysis of the CNAME answer-order lab (lab/cname-lab.sh).

Questions:
  1. Given an upstream that puts CNAMEs after their target's records, what
     order do CoreDNS 1.15.0 (forward+cache) and Unbound 1.19.2 (forward)
     hand to their clients?            -> inspect_packet_capture on cname.pcap
  2. What does glibc getaddrinfo return from each resolver?
                                      -> capture_process_scenario on the gai
                                         client, run while the lab is up

Usage:
  tools/rea_analyze_cname.py process RUN_DIR OUT_DIR   (lab running)
  tools/rea_analyze_cname.py pcap    RUN_DIR OUT_DIR   (after the capture is closed)
All facts written come from REA tool results.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rea_mcp import Client  # noqa: E402
from rea_analyze_lab import call  # noqa: E402

RESOLVERS = {"127.0.0.30": "ordered", "127.0.0.31": "reordering", "127.0.0.32": "coredns", "127.0.0.33": "unbound"}
LAB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lab", "cname")


def load(out_dir):
    p = os.path.join(out_dir, "cname-findings.json")
    return json.load(open(p)) if os.path.exists(p) else {"calls": [], "findings": {}}


def save(out_dir, out):
    with open(os.path.join(out_dir, "cname-findings.json"), "w") as f:
        json.dump(out, f, indent=1, sort_keys=True)


def process(run, out_dir):
    out = load(out_dir)
    c = Client()
    out["rea_server"] = c.initialize().get("serverInfo")
    per_client = {}
    clients = [("glibc", "gai", "90-glibc-gai-%s"), ("musl", "gai-musl", "92-musl-gai-%s"), ("go", "gai-go", "93-go-resolver-%s")]
    try:
        for client, binary, label in clients:
            path = os.path.join(run, "work", binary)
            if not os.path.exists(path):
                continue
            res = per_client.setdefault(client, {})
            for ip, name in RESOLVERS.items():
                r = call(c, out_dir, label % name, "capture_process_scenario",
                         {"executable": os.path.abspath(os.path.join(LAB, "in-ns.sh")),
                          "arguments": [ip, os.path.join(run, "work"), path, "app.corp.example"],
                          "working_directory": run, "timeout_ms": 30000, "idle_timeout_ms": 15000,
                          "terminal": {"columns": 120, "rows": 20, "scrollback": 200}}, out["calls"])
                nr = r["normalized_result"]
                frames = nr.get("rendered_frames") or []
                text = [l for l in (frames[-1].get("lines", []) if frames else []) if l.strip()]
                res[name] = {"exit_code": (nr.get("exit") or {}).get("code"), "output": text,
                             "evidence_id": r["evidence_id"]}
    finally:
        c.close()
    res = per_client.get("glibc", {})
    out["findings"]["glibc_getaddrinfo"] = {
        "question": "What does glibc 2.39 getaddrinfo(app.corp.example, AF_INET) return from each resolver?",
        "per_resolver": res}
    out["findings"]["client_matrix"] = {
        "question": "Same lookup with glibc 2.39, musl 1.2.4 (static) and Go's pure-Go resolver: which clients fail on CNAME-last answers?",
        "per_client": per_client}
    save(out_dir, out)
    for client, rs in per_client.items():
        print(client, {k: v["exit_code"] for k, v in rs.items()})


def pcap(run, out_dir):
    out = load(out_dir)
    c = Client()
    out["rea_server"] = c.initialize().get("serverInfo")
    try:
        flt = "dns.flags.response == 1 && udp.srcport == 53 && ip.src in {%s}" % ", ".join(RESOLVERS)
        r = call(c, out_dir, "91-cname-answer-order", "inspect_packet_capture",
                 {"path": os.path.join(os.path.abspath(run), "cname.pcap"),
                  "fields": ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "udp.dstport",
                             "dns.qry.name", "dns.resp.type", "dns.resp.name", "dns.a", "dns.count.answers"],
                  "display_filter": flt, "match_limit": None}, out["calls"])
    finally:
        c.close()
    orders = {}
    for p in r["normalized_result"]["packets"]:
        g = lambda k: p.get(k) or []
        src = g("ip.src")[0]
        q = (g("dns.qry.name") or [""])[0]
        n = int((g("dns.count.answers") or ["0"])[0])
        types = [str(t) for t in g("dns.resp.type")][:n]
        names = g("dns.resp.name")[:n]
        e = orders.setdefault(RESOLVERS[src], {}).setdefault(q, {"responses": 0, "orders": []})
        e["responses"] += 1
        o = ["%s %s" % (t, nm) for t, nm in zip(types, names)]
        if o not in e["orders"]:
            e["orders"].append(o)
    out["findings"]["answer_order"] = {
        "question": "With an upstream that sends CNAMEs last, what answer order reaches clients of each resolver?",
        "evidence_id": r["evidence_id"], "per_resolver": orders,
        "note": "dns.resp.type is TShark's numeric type: 1 = A, 5 = CNAME."}
    save(out_dir, out)
    for k in sorted(orders):
        for q in sorted(orders[k]):
            print(k, q, orders[k][q])


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[1] not in ("process", "pcap"):
        sys.exit(__doc__)
    os.makedirs(sys.argv[3], exist_ok=True)
    {"process": process, "pcap": pcap}[sys.argv[1]](os.path.abspath(sys.argv[2]), sys.argv[3])

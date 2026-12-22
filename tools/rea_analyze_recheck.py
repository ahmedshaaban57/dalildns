#!/usr/bin/env python3
"""REA analysis of the re-ask lab (lab/recheck-lab.sh).

Questions:
  1. What does respdiff's diffrepro + diffsum conclude about a stable
     difference (git), an intermittent one (pool) and a one-off (blip)?
                                -> capture_process_scenario (run while the
                                   simulators are up, after msgdiff)
  2. How many times did each tool ask each name, and what did the VPN
     resolver answer each time?  -> inspect_packet_capture on recheck.pcap

Usage:
  tools/rea_analyze_recheck.py process RUN_DIR RESPDIFF_DIR OUT_DIR
  tools/rea_analyze_recheck.py pcap    RUN_DIR RESPDIFF_DIR OUT_DIR
All facts written come from REA tool results.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rea_mcp import Client  # noqa: E402
from rea_analyze_lab import call  # noqa: E402

NAMES = ["git.corp.example", "pool.corp.example", "blip.corp.example", "mail.corp.example"]


def load(out_dir):
    p = os.path.join(out_dir, "recheck-findings.json")
    return json.load(open(p)) if os.path.exists(p) else {"calls": [], "findings": {}}


def save(out_dir, out):
    with open(os.path.join(out_dir, "recheck-findings.json"), "w") as f:
        json.dump(out, f, indent=1, sort_keys=True)


def screen(r):
    frames = r["normalized_result"].get("rendered_frames") or []
    return [l for l in (frames[-1].get("lines", []) if frames else []) if l.strip()]


def process(run, respdiff, out_dir):
    out = load(out_dir)
    c = Client()
    out["rea_server"] = c.initialize().get("serverInfo")
    py = os.path.join(respdiff, ".venv", "bin", "python")
    cfg = os.path.join(run, "work", "respdiff", "respdiff.cfg")
    env = os.path.join(run, "work", "respdiff", "env")
    term = {"columns": 160, "rows": 60, "scrollback": 1000}
    try:
        rp = call(c, out_dir, "100-respdiff-diffrepro", "capture_process_scenario",
                  {"executable": py, "arguments": [os.path.join(respdiff, "diffrepro.py"), "-c", cfg, env],
                   "working_directory": respdiff, "timeout_ms": 60000, "idle_timeout_ms": 30000, "terminal": term}, out["calls"])
        ds = call(c, out_dir, "101-respdiff-diffsum-after-repro", "capture_process_scenario",
                  {"executable": py, "arguments": [os.path.join(respdiff, "diffsum.py"), "-c", cfg, env],
                   "working_directory": respdiff, "timeout_ms": 60000, "idle_timeout_ms": 30000, "terminal": term}, out["calls"])
    finally:
        c.close()
    lines = screen(ds)
    with open(os.path.join(run, "respdiff-after-repro.txt"), "w") as f:
        f.write("\n".join(lines) + "\n")
    stat = {}
    for l in lines:
        for key in ("target disagrees", "not 100% reproducible", "upstream unstable", "manually ignored"):
            if l.startswith(key):
                stat[key] = int(l.split()[len(key.split())])
    queries = sorted({w for l in lines for w in l.split() if w.rstrip(".") in NAMES})
    out["findings"]["respdiff_after_diffrepro"] = {
        "question": "After diffrepro, what does diffsum report for git (stable), pool (intermittent) and blip (one-off)?",
        "diffrepro_exit": (rp["normalized_result"].get("exit") or {}).get("code"),
        "diffsum_exit": (ds["normalized_result"].get("exit") or {}).get("code"),
        "statistics": stat, "names_listed_in_details": queries,
        "evidence_ids": [rp["evidence_id"], ds["evidence_id"]]}
    save(out_dir, out)
    print(json.dumps(out["findings"]["respdiff_after_diffrepro"], indent=1))


def pcap(run, respdiff, out_dir):
    out = load(out_dir)
    c = Client()
    out["rea_server"] = c.initialize().get("serverInfo")
    phases = {}
    for line in open(os.path.join(run, "phases.jsonl")):
        p = json.loads(line)
        phases.setdefault(p["phase"], {})[p["edge"]] = p["t"]
    try:
        r = call(c, out_dir, "102-recheck-vpn-answers", "inspect_packet_capture",
                 {"path": os.path.join(run, "recheck.pcap"),
                  "fields": ["frame.number", "frame.time_epoch", "udp.srcport", "udp.dstport",
                             "dns.flags.response", "dns.qry.name", "dns.a"],
                  "display_filter": "dns && (udp.port == 5341 || udp.port == 5342)", "match_limit": None}, out["calls"])
    finally:
        c.close()
    per = {}
    for p in r["normalized_result"]["packets"]:
        g = lambda k: p.get(k) or []
        t = float(g("frame.time_epoch")[0])
        tool = next((k for k, e in phases.items() if e["start"] <= t <= e.get("end", 1e18)), None)
        if tool is None or (g("dns.flags.response") or ["0"])[0] not in ("1", "True", "true"):
            continue
        side = {"5341": "office", "5342": "vpn"}.get(str(g("udp.srcport")[0]))
        q = (g("dns.qry.name") or [""])[0]
        per.setdefault(tool, {}).setdefault(side, {}).setdefault(q, []).append(",".join(g("dns.a")))
    out["findings"]["answers_per_tool"] = {
        "question": "How often did each tool ask each name, and what did each resolver answer, in order?",
        "evidence_id": r["evidence_id"], "per_tool": per}
    save(out_dir, out)
    for tool in sorted(per):
        for q in NAMES:
            print(tool, q, "office", per[tool].get("office", {}).get(q), "vpn", per[tool].get("vpn", {}).get(q))


if __name__ == "__main__":
    if len(sys.argv) != 5 or sys.argv[1] not in ("process", "pcap"):
        sys.exit(__doc__)
    run, respdiff, out_dir = (os.path.abspath(x) for x in sys.argv[2:])
    os.makedirs(out_dir, exist_ok=True)
    {"process": process, "pcap": pcap}[sys.argv[1]](run, respdiff, out_dir)

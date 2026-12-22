#!/usr/bin/env python3
"""Analyse the three-tool comparison run (lab/compare-tools.sh) with REA.

Same task for dnsrel, respdiff and blackbox_exporter, one packet capture.
Each tool's traffic is separated by the phase timestamps the script wrote.
All facts in findings come from REA tool results.

Usage: tools/rea_analyze_tools.py TOOLS_RUN_DIR BLACKBOX_BINARY RESPDIFF_DIR OUT_DIR
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rea_mcp import Client  # noqa: E402
from rea_analyze_lab import FIELDS, call, packets  # noqa: E402

EXTRA = ["tcp.srcport", "tcp.dstport", "dns.flags.truncated", "dns.rr.udp_payload_size", "dns.flags.authoritative"]


def main(run, bbe, respdiff, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    run, bbe, respdiff = os.path.abspath(run), os.path.abspath(bbe), os.path.abspath(respdiff)
    pcap = os.path.join(run, "tools.pcap")
    phases = {}
    for line in open(os.path.join(run, "phases.jsonl")):
        p = json.loads(line)
        phases.setdefault(p["phase"], {})[p["edge"]] = p["t"]
    c = Client()
    info = c.initialize()
    log = []
    out = {"rea_server": info.get("serverInfo"), "phases": phases, "findings": {}, "calls": log, "artifacts": {}}
    try:
        go = call(c, out_dir, "70-blackbox-go-binary", "inspect_go_binary", {"path": os.path.abspath(bbe), "detail": "complete"}, log)
        bi = go["normalized_result"].get("build_info") or {}
        mod = [l.split("\t") for l in (bi.get("module_text") or "").splitlines()]
        out["artifacts"]["blackbox_exporter"] = {
            "sha256": go["subject"]["identity"].get("sha256"), "go_version": bi.get("go_version"),
            "main_module": next(("@".join(x[1:3]) for x in mod if x and x[0] == "mod"), None),
            "vcs.revision": next((x[1].split("=", 1)[1] for x in mod if x and x[0] == "build" and x[1].startswith("vcs.revision=")), None),
            "miekg_dns": next((x[2] for x in mod if len(x) > 2 and x[0] == "dep" and x[1] == "github.com/miekg/dns"), None),
            "evidence_id": go["evidence_id"]}
        # Every DNS packet to/from the two resolvers, UDP and TCP.
        r = call(c, out_dir, "71-tools-all-client-dns", "inspect_packet_capture",
                 {"path": pcap, "fields": FIELDS + EXTRA,
                  "display_filter": "dns && (udp.port == 5310 || udp.port == 5320 || tcp.port == 5310 || tcp.port == 5320)",
                  "decode_as": ["tcp.port==5310,dns", "tcp.port==5320,dns", "udp.port==5310,dns", "udp.port==5320,dns"],
                  "match_limit": None}, log)
        raw = r["normalized_result"]["packets"]
        pk = packets(r)
        for rp, p in zip(sorted(raw, key=lambda x: float(x["frame.time_epoch"][0])), pk):
            g = lambda k: rp.get(k) or []
            p["tcp"] = bool(g("tcp.srcport"))
            p["tc"] = (g("dns.flags.truncated") or ["0"])[0] in ("1", "True", "true")
            p["edns"] = int(g("dns.rr.udp_payload_size")[0]) if g("dns.rr.udp_payload_size") else None
            p["aa"] = (g("dns.flags.authoritative") or ["0"])[0] in ("1", "True", "true")
            if p["tcp"]:
                p["sport"] = int(g("tcp.srcport")[0]); p["dport"] = int(g("tcp.dstport")[0])
        per_tool = {}
        for tool, edges in phases.items():
            ps = [p for p in pk if edges["start"] <= p["t"] <= edges["end"]]
            def summary(name):
                qs = [p for p in ps if not p["response"] and p["qname"] == name]
                rs = [p for p in ps if p["response"] and p["qname"] == name]
                return {
                    "queries_udp": sum(1 for p in qs if not p["tcp"]), "queries_tcp": sum(1 for p in qs if p["tcp"]),
                    "query_edns_sizes": sorted({p["edns"] for p in qs if p["edns"] is not None}),
                    "queries_without_edns": sum(1 for p in qs if p["edns"] is None),
                    "responses": [{"tcp": p["tcp"], "tc": p["tc"], "answers": len(p["a"]), "port": p["sport"]} for p in rs],
                }
            per_tool[tool] = {n: summary(n) for n in ("huge.corp.example", "big.corp.example", "git.corp.example")}
            per_tool[tool]["aa_by_resolver"] = {str(port): sorted({p["aa"] for p in ps if p["response"] and p["sport"] == port})
                                                for port in (5320, 5310)}
        out["findings"]["truncation_handling"] = {
            "question": "Given the same oversized answers, what does each tool send and receive (EDNS size, TC, TCP retry)?",
            "per_tool": per_tool,
        }
        # respdiff's own verdict, observed by running its diffsum under REA.
        env = os.path.join(run, "work", "respdiff", "env")
        if not os.path.exists(os.path.join(env, "data.mdb")):
            # The LMDB file is 10 GiB sparse, so the run keeps it as a sparse tarball.
            import tarfile
            dst = os.path.join(os.path.abspath(out_dir), "respdiff-unpacked")
            with tarfile.open(os.path.join(run, "respdiff-env.tgz")) as t:
                t.extractall(dst, filter="data")
            env = os.path.join(dst, "env")
        cfg = os.path.join(run, "work", "respdiff", "respdiff.cfg")
        pr = call(c, out_dir, "72-respdiff-diffsum-run", "capture_process_scenario",
                  {"executable": os.path.join(respdiff, ".venv", "bin", "python"),
                   "arguments": [os.path.join(respdiff, "diffsum.py"), "-c", cfg, env],
                   "working_directory": respdiff, "timeout_ms": 120000, "idle_timeout_ms": 60000,
                   "terminal": {"columns": 200, "rows": 100, "scrollback": 2000}}, log)
        out["findings"]["respdiff_diffsum"] = {"evidence_id": pr["evidence_id"],
                                               "normalized_result_keys": sorted(pr["normalized_result"].keys())}
        with open(os.path.join(out_dir, "72-respdiff-diffsum-run.normalized.json"), "w") as f:
            json.dump(pr["normalized_result"], f, indent=1)
    finally:
        c.close()
    with open(os.path.join(out_dir, "tools-findings.json"), "w") as f:
        json.dump(out, f, indent=1, sort_keys=True)
    print(json.dumps(out["findings"]["truncation_handling"], indent=1)[:5000])


if __name__ == "__main__":
    if len(sys.argv) != 5:
        sys.exit(__doc__)
    main(*sys.argv[1:])

#!/usr/bin/env python3
"""Analyse the reference-lab artifacts with REA and derive findings.

Every fact in the output is computed from REA tool results (structuredContent
of real MCP calls), never from dnsrel's own probe output. Raw REA results are
saved next to the findings so each claim can be traced to an evidence_id.

Usage: tools/rea_analyze_lab.py LAB_RUN_DIR COREDNS_BINARY UNBOUND_BINARY OUT_DIR
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rea_mcp import Client  # noqa: E402

FIELDS = ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "udp.srcport", "udp.dstport",
          "dns.id", "dns.flags.response", "dns.qry.name", "dns.flags.rcode", "dns.a", "dns.resp.ttl",
          "dns.count.answers", "dns.flags.recdesired", "dns.flags.recavail", "dns.soa.serial_number"]


def call(c, out_dir, label, tool, args, log):
    r = c.request("tools/call", {"name": tool, "arguments": args})
    with open(os.path.join(out_dir, f"{label}.json"), "w") as f:
        json.dump(r, f, indent=1)
    sc = r.get("structuredContent")
    if sc is None:
        sc = json.loads(r["content"][0]["text"])
    log.append({"label": label, "tool": tool, "arguments": args,
                "evidence_id": sc.get("evidence_id"), "is_error": bool(r.get("isError"))})
    if r.get("isError"):
        raise SystemExit(f"REA {tool} ({label}) returned an error: {json.dumps(sc)[:2000]}")
    return sc


def packets(sc):
    out = []
    for p in sc["normalized_result"]["packets"]:
        g = lambda k: p.get(k) or []
        out.append({
            "frame": int(g("frame.number")[0]),
            "t": float(g("frame.time_epoch")[0]),
            "src": g("ip.src")[0] if g("ip.src") else None,
            "dst": g("ip.dst")[0] if g("ip.dst") else None,
            "sport": int(g("udp.srcport")[0]) if g("udp.srcport") else None,
            "dport": int(g("udp.dstport")[0]) if g("udp.dstport") else None,
            "response": (g("dns.flags.response") or ["0"])[0] in ("1", "True", "true"),
            "qname": (g("dns.qry.name") or [None])[0],
            "rcode": (g("dns.flags.rcode") or [None])[0],
            "a": g("dns.a"),
            # dns.resp.ttl lists answer TTLs first, then authority/additional;
            # keep only as many as there are answers.
            "ttls": [int(x) for x in g("dns.resp.ttl")][: int((g("dns.count.answers") or ["0"])[0])],
            "rd": (g("dns.flags.recdesired") or ["1"])[0] in ("1", "True", "true"),
            "ra": (g("dns.flags.recavail") or ["0"])[0] in ("1", "True", "true"),
            "soa_serials": [int(x) for x in g("dns.soa.serial_number")],
        })
    return sorted(out, key=lambda p: p["t"])


def capture(c, out_dir, pcap, label, flt, log):
    return packets(call(c, out_dir, label, "inspect_packet_capture",
                        {"path": pcap, "fields": FIELDS, "display_filter": flt, "match_limit": None}, log))


def main(lab, coredns, unbound, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    coredns, unbound = os.path.abspath(coredns), os.path.abspath(unbound)
    pcap = os.path.abspath(os.path.join(lab, "lab.pcap"))
    c = Client()
    info = c.initialize()
    log = []
    findings = {"rea_server": info.get("serverInfo"), "artifacts": {}, "findings": {}, "calls": log}
    try:
        # Artifact identities.
        go = call(c, out_dir, "10-coredns-go-binary", "inspect_go_binary", {"path": coredns, "detail": "complete"}, log)
        bi = go["normalized_result"].get("build_info") or {}
        mod = [l.split("\t") for l in (bi.get("module_text") or "").splitlines()]
        findings["artifacts"]["coredns"] = {
            "sha256": go["subject"]["identity"].get("sha256"),
            "go_version": bi.get("go_version"),
            "main_module": next(("@".join(x[1:3]) for x in mod if x and x[0] == "mod"), None),
            "build_settings": {x[1].split("=", 1)[0]: x[1].split("=", 1)[1] for x in mod
                               if x and x[0] == "build" and len(x) > 1 and "=" in x[1]},
            "dependency_count": sum(1 for x in mod if x and x[0] == "dep"),
            "has_expr_lang": any(x and x[0] == "dep" and "expr-lang/expr" in x[1] for x in mod if len(x) > 1),
            "evidence_id": go["evidence_id"]}
        notes = call(c, out_dir, "11-unbound-elf-notes", "inspect_elf_notes", {"path": unbound}, log)
        findings["artifacts"]["unbound"] = {"sha256": notes["subject"]["identity"].get("sha256"),
                                            "evidence_id": notes["evidence_id"]}
        summ = call(c, out_dir, "12-pcap-summary", "inspect_pcap_capture", {"path": pcap, "detail": "complete"}, log)
        findings["artifacts"]["capture"] = {"sha256": summ["subject"]["identity"].get("sha256"),
                                            "evidence_id": summ["evidence_id"]}

        # Q1 CoreDNS view plugin: does the answer depend on the client address,
        # and does anything in the response say which view answered?
        view = capture(c, out_dir, pcap, "20-coredns-view",
                       'dns.flags.response == 1 && udp.srcport == 5301 && '
                       '(dns.qry.name == "intranet.corp.example" || dns.qry.name == "git.corp.example")', log)
        by_client = {}
        for p in view:
            by_client.setdefault(p["dst"], {}).setdefault(p["qname"], set()).update(p["a"])
        findings["findings"]["coredns_view_by_client"] = {
            "question": "With the CoreDNS view plugin, does the answer depend on the querying client's address?",
            "observed": {cl: {q: sorted(v) for q, v in names.items()} for cl, names in by_client.items()},
            "responses": len(view),
        }

        # Q2 answer order: CoreDNS (5320) vs Unbound (5310) for a 3-record RRset.
        orders = {}
        for port, name in ((5320, "coredns"), (5310, "unbound")):
            ps = capture(c, out_dir, pcap, f"30-order-{name}",
                         f'dns.flags.response == 1 && udp.srcport == {port} && dns.qry.name == "api.corp.example"', log)
            seqs = [p["a"] for p in ps]
            orders[name] = {"responses": len(seqs), "distinct_orders": sorted({",".join(s) for s in seqs}),
                            "distinct_sets": sorted({",".join(sorted(s)) for s in seqs}),
                            "sequence": [",".join(s) for s in seqs]}
        findings["findings"]["answer_order"] = {
            "question": "Does each resolver keep a stable order for a multi-record answer across repeated queries?",
            "observed": orders,
        }

        # Q3 stale serving after a record change (wiki .50 -> .51) and after the
        # upstream stops. Client-facing responses plus resolver->upstream queries.
        wiki = capture(c, out_dir, pcap, "40-wiki-all", 'dns.qry.name == "wiki.corp.example"', log)
        mail = capture(c, out_dir, pcap, "41-mail-all", 'dns.qry.name == "mail.corp.example"', log)
        auth = capture(c, out_dir, pcap, "42-authoritative-responses",
                       "dns.flags.response == 1 && udp.srcport == 5301", log)
        auth_last = max(p["t"] for p in auth)
        def client_responses(ps, port):
            return [{"t": round(p["t"], 3), "a": p["a"], "ttl": p["ttls"][0] if p["ttls"] else None}
                    for p in ps if p["response"] and p["sport"] == port]
        upstream_q = [{"t": round(p["t"], 3), "from": p["src"]} for p in wiki
                      if not p["response"] and p["dport"] == 5301]
        vpn = client_responses(wiki, 5310)
        # First answer of the new address, and what Unbound sent just before.
        first_new = next(i for i, r in enumerate(vpn) if "10.10.0.51" in r["a"])
        before = vpn[first_new - 1] if first_new > 0 else None
        findings["findings"]["unbound_change_sequence"] = {
            "question": "After a cached record expires and the source has changed, what does Unbound return next, and with what TTL?",
            "client_responses": vpn,
            "upstream_queries_from_unbound": [q for q in upstream_q if q["from"] == "127.0.0.2"],
            "last_old_answer": before,
            "first_new_answer": vpn[first_new],
        }
        # A client answer counts as stale only if it was sent after the
        # authoritative server's last response plus the record's full TTL
        # (as the authoritative server published it), so no cached copy
        # could still be fresh.
        orig_ttl = {}
        for p in wiki + mail:
            if p["response"] and p["sport"] == 5301 and p["ttls"]:
                orig_ttl.setdefault(p["qname"], p["ttls"][0])
        down = {}
        for port, name in ((5320, "coredns"), (5310, "unbound")):
            rs = [dict(r, qname=p["qname"]) for p in wiki + mail if p["response"] and p["sport"] == port
                  for r in client_responses([p], port)
                  if r["t"] > auth_last + orig_ttl.get(p["qname"], 0)]
            down[name] = {"responses": len(rs), "ttls": sorted({r["ttl"] for r in rs}),
                          "answers": sorted({",".join(r["a"]) for r in rs})}
        findings["findings"]["published_ttls"] = orig_ttl
        findings["findings"]["stale_ttl_upstream_down"] = {
            "question": "When the upstream is unreachable after expiry, what TTL does each resolver put on the stale answer?",
            "authoritative_last_packet_epoch": auth_last,
            "observed": down,
        }
        # Q5 cache snooping: how does each resolver answer RD=0, and does it
        # contact the upstream for a never-asked name?
        sn = capture(c, out_dir, pcap, "50-snoop-rd0",
                     "dns.flags.recdesired == 0 && (udp.srcport == 5310 || udp.srcport == 5320 || "
                     "udp.dstport == 5310 || udp.dstport == 5320)", log)
        ctrl_up = capture(c, out_dir, pcap, "51-snoop-control-upstream",
                          'udp.dstport == 5301 && dns.flags.response == 0 && dns.qry.name contains "dnsrel-snoop-control"', log)
        snoop = {}
        for port, name in ((5320, "coredns"), (5310, "unbound")):
            rs = [p for p in sn if p["response"] and p["sport"] == port]
            by_client = {}
            for p in rs:
                by_client.setdefault(p["dst"], []).append({
                    "qname": p["qname"], "rcode": p["rcode"], "a": p["a"], "ra": p["ra"],
                    "control": "dnsrel-snoop-control" in (p["qname"] or "")})
            snoop[name] = by_client
        findings["findings"]["snoop_rd0"] = {
            "question": "Can RD=0 queries show what each resolver has cached?",
            "responses": snoop,
            "control_names_forwarded_upstream": sorted({(p["src"], p["qname"]) for p in ctrl_up}),
        }
        # Q6 zone versions: SOA serials each resolver hands out.
        soa = capture(c, out_dir, pcap, "60-soa-serials",
                      'dns.flags.response == 1 && dns.qry.type == 6', log)
        serials = {}
        for p in soa:
            key = {5320: "coredns(office)", 5310: "unbound(vpn)", 5301: "authoritative->" + str(p["dst"])}.get(p["sport"])
            if key:
                serials.setdefault(key, set()).update(p["soa_serials"])
        findings["findings"]["soa_serials"] = {k: sorted(v) for k, v in serials.items()}
    finally:
        c.close()
    with open(os.path.join(out_dir, "findings.json"), "w") as f:
        json.dump(findings, f, indent=1, sort_keys=True)
    print(json.dumps(findings["findings"], indent=1)[:6000])


if __name__ == "__main__":
    if len(sys.argv) != 5:
        sys.exit(__doc__)
    main(*sys.argv[1:])

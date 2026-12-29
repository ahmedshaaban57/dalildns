#!/usr/bin/env bash
# One-shot verification from a fresh checkout:
#   1. install REA project-locally (tools/rea, pinned 7.2.0) and make read-only REA calls
#   2. build dnsrel, run every test (unit + acceptance + REA-agreement)
#   3. run the offline acceptance demo
#   4. if CoreDNS, Unbound and tshark are present, re-run REA on the committed captures
#      (and the resolvers capture F17-F19 when its five upstreams are installed)
#      (lab run F1-F6, live-monitoring run F9, and the three-tool run F7/F8 when
#      blackbox_exporter and respdiff are installed; see scripts/fetch-upstream.sh)
# Needs: Go >= 1.26, Node >= 22 with npm, Python 3. Optional: tshark (REA pcap tools).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
step() { printf '\n=== %s\n' "$*"; }

step "REA: project-local install (tools/rea)"
(cd tools/rea && { [[ -d node_modules/rea-agents ]] || npm ci --no-fund --no-audit; } \
  && printf 'rea-agents %s\n' "$(node node_modules/rea-agents/scripts/rea.mjs --version)")

step "REA: read-only calls (tools/list, search_guidance)"
python3 tools/rea_mcp.py list > out-rea-tools.txt
printf '%s tools listed\n' "$(wc -l < out-rea-tools.txt)"
python3 tools/rea_mcp.py call search_guidance '{"query":"packet capture DNS","limit":3}' \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); s=d["structuredContent"]; print("search_guidance:", s["status"], s["package"], s["total_matches"], "match(es)")'
mv out-rea-tools.txt "${TMPDIR:-/tmp}/rea-tools.txt"

step "Build"
go build -o bin/dnsrel ./cmd/dnsrel

step "Tests"
go test ./...

step "Acceptance demo (offline, simulated resolvers)"
./bin/dnsrel demo -out out/demo > out-demo.txt
sed -n '1,22p' out-demo.txt
mv out-demo.txt out/demo/stdout.txt

COREDNS="$(command -v coredns || true)"; [[ -x tools/bin/coredns ]] && COREDNS="tools/bin/coredns"
if [[ -n "$COREDNS" ]] && command -v unbound >/dev/null && command -v tshark >/dev/null; then
  step "REA: analyse committed lab capture + upstream binaries (writes to out/rea)"
  python3 tools/rea_analyze_lab.py docs/evidence/lab-run "$COREDNS" "$(command -v unbound)" out/rea > /dev/null
  python3 - <<'EOF'
import json
d = json.load(open("out/rea/findings.json"))
f = d["findings"]
print("calls:", len(d["calls"]), "evidence ids:", all(c["evidence_id"].startswith("ev_") for c in d["calls"]))
print("F1 view by client:", f["coredns_view_by_client"]["observed"])
print("F2 distinct orders:", {k: len(v["distinct_orders"]) for k, v in f["answer_order"]["observed"].items()})
print("F3 last old / first new:", f["unbound_change_sequence"]["last_old_answer"], f["unbound_change_sequence"]["first_new_answer"])
print("F4 stale TTLs:", {k: v["ttls"] for k, v in f["stale_ttl_upstream_down"]["observed"].items()})
EOF
  step "REA: re-check the CNAME-order capture (F10, writes to out/rea-cname)"
  mkdir -p out/rea-cname && cp docs/evidence/rea-cname/cname-findings.json out/rea-cname/
  python3 tools/rea_analyze_cname.py pcap docs/evidence/cname-run out/rea-cname | grep -E "^(coredns|unbound) app"
  step "REA: re-check the re-ask capture (F12, writes to out/rea-recheck)"
  mkdir -p out/rea-recheck && cp docs/evidence/rea-recheck/recheck-findings.json out/rea-recheck/
  python3 tools/rea_analyze_recheck.py pcap docs/evidence/recheck-run tools/upstream/respdiff out/rea-recheck | grep -E "^dnsrel (pool|blip)"
  step "REA: re-check the forwarders capture (F14-F16, dnsmasq + Blocky, writes to out/rea-forwarders)"
  BLOCKY="tools/upstream/blocky-v0.38.0/blocky"
  if [[ -x "$BLOCKY" ]] && command -v dnsmasq >/dev/null; then
    python3 tools/rea_analyze_forwarders.py docs/evidence/forwarders-run "$(command -v dnsmasq)" "$BLOCKY" out/rea-forwarders > out-fw.txt
    python3 -c 'import json; d=json.load(open("out/rea-forwarders/forwarders-findings.json"))["findings"]; print("Q2 switches:", {k: v["switches"] for k, v in d["q2_disagreeing_upstreams"]["summary"].items()})'
    rm -f out-fw.txt
  else
    echo "skipped: run scripts/fetch-upstream.sh for Blocky and dnsmasq"
  fi
  step "REA: re-check the resolvers capture (F17-F19: Pi-hole, AdGuard Home, systemd-resolved, Knot, BIND; writes to out/rea-resolvers)"
  AGH="tools/upstream/adguardhome-v0.107.80/AdGuardHome"; PHF="tools/upstream/pihole-2026.11.0/pihole-FTL"
  if [[ -x "$AGH" && -x "$PHF" ]] && command -v kresd >/dev/null && command -v named >/dev/null && [[ -x /lib/systemd/systemd-resolved ]]; then
    python3 tools/rea_analyze_resolvers.py docs/evidence/resolvers-run "$AGH" "$PHF" "$(command -v kresd)" "$(command -v named)" /lib/systemd/systemd-resolved out/rea-resolvers > /dev/null
    python3 -c 'import json; d=json.load(open("out/rea-resolvers/resolvers-findings.json"))["findings"]; print("Q1 CNAME-first:", {k: all(e["cname_first"] for e in v["chain.corp.example"]) for k, v in d["q1_cname_order"]["per_server"].items()}); print("Q3 stale TTLs:", {k: sorted({t for e in v if e["phase"] != "before" for t in e["ttls"]}) for k, v in d["q3_upstream_down"]["per_server"].items()})'
  else
    echo "skipped: run scripts/fetch-upstream.sh for AdGuard Home, Pi-hole FTL, Knot, BIND and systemd-resolved"
  fi
  step "REA: re-check the verdicts capture (F20-F22: dnsmasq, Blocky, AdGuard Home, Unbound, BIND; writes to out/rea-verdicts)"
  if [[ -x "$AGH" && -x "$BLOCKY" ]] && command -v dnsmasq >/dev/null && command -v unbound >/dev/null && command -v named >/dev/null; then
    python3 tools/rea_analyze_verdicts.py docs/evidence/verdicts-run "$BLOCKY" "$AGH" "$(command -v dnsmasq)" "$(command -v unbound)" "$(command -v named)" out/rea-verdicts > /dev/null
    python3 -c 'import json; d=json.load(open("out/rea-verdicts/verdicts-findings.json"))["findings"]; print("Q1 blocked A:", {k: [(r["rcode"], r["addresses"], r["ttl"]) for r in v["A"]] for k, v in d["q1_blocked_name"]["distinct_replies"].items()})'
  else
    echo "skipped: run scripts/fetch-upstream.sh for Blocky, AdGuard Home, dnsmasq, Unbound and BIND"
  fi
  step "REA: re-check the stale chain capture (F23: dnsmasq, AdGuard Home, Unbound, BIND; writes to out/rea-stale-chain)"
  if [[ -x "$AGH" ]] && command -v dnsmasq >/dev/null && command -v unbound >/dev/null && command -v named >/dev/null; then
    python3 tools/rea_analyze_stale_chain.py docs/evidence/stale-chain-run "$AGH" "$(command -v dnsmasq)" "$(command -v unbound)" "$(command -v named)" out/rea-stale-chain > /dev/null
    python3 -c 'import json; d=json.load(open("out/rea-stale-chain/stale-chain-findings.json"))["findings"]["stale_chain"]["per_server"]; print({k: v["short-alias.corp.example"][-1]["ttls"] for k, v in d.items()})'
  else
    echo "skipped: run scripts/fetch-upstream.sh for AdGuard Home, dnsmasq, Unbound and BIND"
  fi
  step "REA: re-check the reasons capture (F25: Blocky, AdGuard Home, dnsmasq, Unbound, BIND; writes to out/rea-reasons)"
  if [[ -x "$AGH" && -x "$BLOCKY" ]] && command -v dnsmasq >/dev/null && command -v unbound >/dev/null && command -v named >/dev/null; then
    python3 tools/rea_analyze_reasons.py docs/evidence/reasons-run "$BLOCKY" "$AGH" "$(command -v dnsmasq)" "$(command -v unbound)" "$(command -v named)" out/rea-reasons > /dev/null
    python3 -c 'import json; d=json.load(open("out/rea-reasons/reasons-findings.json")); print("calls:", len(d["calls"]), "findings:", ", ".join(d["findings"]))'
  else
    echo "skipped: run scripts/fetch-upstream.sh for Blocky, AdGuard Home, dnsmasq, Unbound and BIND"
  fi
  step "REA: re-check the live-monitoring capture (F9, writes to out/rea-serve)"
  python3 tools/rea_analyze_serve.py docs/evidence/serve-run out/rea-serve | grep huge
  BBE="${BLACKBOX:-tools/upstream/blackbox_exporter-0.30.0.linux-amd64/blackbox_exporter}"
  [[ -x "$BBE" ]] || BBE="$HOME/upstream/bbe/blackbox_exporter-0.30.0.linux-amd64/blackbox_exporter"
  RD="${RESPDIFF:-tools/upstream/respdiff}"
  [[ -x "$RD/.venv/bin/python" ]] || RD="$HOME/upstream/respdiff"
  if [[ -x "$BBE" && -x "$RD/.venv/bin/python" ]]; then
    step "REA: re-analyse the three-tool capture (F7/F8, writes to out/rea-tools)"
    python3 tools/rea_analyze_tools.py docs/evidence/tools-run "$BBE" "$RD" out/rea-tools > /dev/null
    python3 -c 'import json; d=json.load(open("out/rea-tools/tools-findings.json")); t=d["findings"]["truncation_handling"]["per_tool"]; print({k: [(r["answers"], "tcp" if r["tcp"] else ("udp-TC" if r["tc"] else "udp")) for r in v["huge.corp.example"]["responses"][:4]] for k, v in t.items()})'
  fi
else
  step "Skipping REA lab re-analysis (needs coredns, unbound, tshark: run scripts/fetch-upstream.sh)"
fi
step "All checks passed"

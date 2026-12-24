#!/usr/bin/env bash
# Stale chain lab: an alias (CNAME) and its address have different TTLs. When
# the upstream is gone, which TTL does each record of an expired answer carry?
# Loopback only, needs root. Answered from the capture with REA
# (tools/rea_analyze_stale_chain.py).
#   127.0.0.45  upstream (stopped)   127.0.0.90  dnsmasq   127.0.0.92  AdGuard Home
#   127.0.0.94  Unbound              127.0.0.95  BIND
set -euo pipefail
LAB="$(cd "$(dirname "$0")" && pwd)"; ROOT="$LAB/.."
OUT="${OUT:-$ROOT/out/stale-chain}"
ADGUARD="${ADGUARD:-$ROOT/tools/upstream/adguardhome-v0.107.80/AdGuardHome}"
DNSREL="${DNSREL:-$ROOT/bin/dnsrel}"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"; WORK="$OUT/work"; mkdir -p "$WORK/bind" "$WORK/adguard"
rm -f "$OUT"/*.jsonl "$OUT"/*.pcap
{ dnsmasq --version | head -1; "$ADGUARD" --version; unbound -V | head -1; named -v; } > "$OUT/versions.txt"
aliases=(); pids=()
cleanup() {
  for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true
  for a in "${aliases[@]:-}"; do ip addr del "$a/32" dev lo 2>/dev/null || true; done
}
trap cleanup EXIT
if ! ip -4 addr show dev lo | grep -q "inet 127.0.0.95/"; then ip addr add 127.0.0.95/32 dev lo; aliases+=(127.0.0.95); fi
for f in unbound-stale.conf named-stale.conf; do sed "s#@WORK@#$WORK#g" "$LAB/verdicts/$f.in" > "$WORK/$f"; done
cp "$LAB/verdicts/adguardhome-stale.yaml" "$WORK/adguard/AdGuardHome.yaml"

tcpdump -i lo -U -n -w "$OUT/stale-chain.pcap" 'port 53 and net 127.0.0.0/8' 2>"$WORK/tcpdump.err" & pids+=($!); TCPDUMP=$!
"$DNSREL" simulate -fixture "$LAB/verdicts/chain-upstream.yaml" >"$WORK/upstream.log" 2>&1 & pids+=($!); UPSTREAM=$!
dnsmasq --keep-in-foreground --no-resolv --no-hosts --no-poll --port=53 --listen-address=127.0.0.90 --bind-interfaces \
  --user=root --pid-file="$WORK/dnsmasq.pid" --log-facility="$WORK/dnsmasq.log" --server=127.0.0.45 --use-stale-cache & pids+=($!)
"$ADGUARD" --no-check-update -c "$WORK/adguard/AdGuardHome.yaml" -w "$WORK/adguard" >"$WORK/adguard.log" 2>&1 & pids+=($!)
unbound -d -c "$WORK/unbound-stale.conf" >"$WORK/unbound.log" 2>&1 & pids+=($!)
named -g -u root -c "$WORK/named-stale.conf" >"$WORK/bind.log" 2>&1 & pids+=($!)
sleep 5
ask() { # one probe of both names at every server
  for r in dnsmasq=127.0.0.90 adguard=127.0.0.92 unbound=127.0.0.94 bind=127.0.0.95; do
    "$DNSREL" probe -vantage "${r%%=*}" -resolver "${r#*=}:53" -timeout 4s -out "$OUT/observations.jsonl" short-alias.corp.example all-short.corp.example >/dev/null || true
  done
}
ask
kill "$UPSTREAM"; wait "$UPSTREAM" 2>/dev/null || true
python3 -c 'import time; print(time.time())' > "$OUT/upstream-stopped.txt"
sleep 8
for _ in 1 2 3; do ask; sleep 3; done
kill "$TCPDUMP"; wait "$TCPDUMP" 2>/dev/null || true
echo "done: $OUT" >&2

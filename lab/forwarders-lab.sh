#!/usr/bin/env bash
# Forwarders lab: the small DNS forwarders many offices and home networks run
# in front of their real resolvers -- dnsmasq (routers, Pi-hole's FTL fork,
# libvirt, NetworkManager) and Blocky (Go ad-blocking proxy) -- against
# simulated upstreams. Loopback only, no public DNS. Needs root (port 53 on
# 127.0.0.40-62, tcpdump, a private mount namespace for the glibc client).
#
# Questions (answered from the capture with REA, tools/rea_analyze_forwarders.py):
#   Q1 CNAME order: the upstream puts the CNAME after its target's records.
#      What order does each forwarder hand to clients, on a cache miss and on
#      a cache hit?
#   Q2 Disagreeing upstreams: two upstreams answer pool.corp.example
#      differently. What does each forwarder return, query after query?
#   Q3 Upstream down: after the TTL expires and the upstream is gone, what
#      does each forwarder answer, and with which TTL?
#
#   127.0.0.40  sim upstream, CNAME last        127.0.0.41  sim upstream for Q3 (stopped)
#   127.0.0.42  sim pool member A (10.10.0.95)  127.0.0.43  sim pool member B (10.99.0.95)
#   127.0.0.50  dnsmasq -> .40                  127.0.0.60  Blocky -> .40
#   127.0.0.51  dnsmasq --use-stale-cache -> .41  127.0.0.61  Blocky -> .41
#   127.0.0.52  dnsmasq -> .42 + .43, no cache  127.0.0.62  Blocky -> .42 + .43, no cache
set -euo pipefail
LAB="$(cd "$(dirname "$0")" && pwd)"
OUT="${OUT:-$LAB/../out/forwarders}"
DNSMASQ="${DNSMASQ:-dnsmasq}"; BLOCKY="${BLOCKY:-blocky}"; DNSREL="${DNSREL:-$LAB/../bin/dnsrel}"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"; WORK="$OUT/work"; mkdir -p "$WORK"
log() { printf '[forwarders-lab %s] %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
phase() { python3 -c 'import json,sys,time; print(json.dumps({"phase":sys.argv[1],"edge":sys.argv[2],"t":time.time()}))' "$1" "$2" >> "$OUT/phases.jsonl"; }
: > "$OUT/phases.jsonl"

gcc -O1 -o "$WORK/gai" "$LAB/cname/gai.c"
{ "$DNSMASQ" --version | head -1; "$BLOCKY" version | head -1; } > "$OUT/versions.txt"

pids=()
cleanup() { for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; }
trap cleanup EXIT
tcpdump -i lo -U -n -w "$OUT/forwarders.pcap" 'port 53 and net 127.0.0.0/8' 2>"$WORK/tcpdump.err" & pids+=($!); TCPDUMP=$!
"$DNSREL" simulate -fixture "$LAB/forwarders/upstream.yaml" >"$WORK/upstream.log" 2>&1 & pids+=($!)
"$DNSREL" simulate -fixture "$LAB/forwarders/stale-upstream.yaml" >"$WORK/stale-upstream.log" 2>&1 & pids+=($!); STALE=$!

dm() { # dnsmasq IP ARGS...
  local ip="$1"; shift
  "$DNSMASQ" --keep-in-foreground --no-resolv --no-hosts --no-poll --port=53 --listen-address="$ip" \
    --bind-interfaces --user=root --pid-file="$WORK/dnsmasq-$ip.pid" --log-facility="$WORK/dnsmasq-$ip.log" "$@" & pids+=($!)
}
bl() { # blocky IP CACHE UPSTREAMS...
  local ip="$1" cache="$2"; shift 2
  { echo "upstreams:"; echo "  init: {strategy: fast}"; echo "  groups:"; echo "    default:"
    for u in "$@"; do echo "      - $u"; done
    echo "ports:"; echo "  dns: $ip:53"; echo "log: {level: info}"
    [ "$cache" = nocache ] && echo "caching: {maxTime: -1}"; } > "$WORK/blocky-$ip.yml"
  "$BLOCKY" --config "$WORK/blocky-$ip.yml" >"$WORK/blocky-$ip.log" 2>&1 & pids+=($!)
}
dm 127.0.0.50 --server=127.0.0.40
dm 127.0.0.51 --server=127.0.0.41 --use-stale-cache
dm 127.0.0.52 --server=127.0.0.42 --server=127.0.0.43 --cache-size=0
bl 127.0.0.60 cache 127.0.0.40
bl 127.0.0.61 cache 127.0.0.41
bl 127.0.0.62 nocache 127.0.0.42 127.0.0.43
sleep 3

log "Q1 glibc getaddrinfo through each forwarder: first lookup (cache miss), then again (cache hit)"
phase q1-glibc start
: > "$OUT/glibc.txt"
for r in dnsmasq:127.0.0.50 blocky:127.0.0.60; do
  for try in miss hit; do
    echo "### ${r%%:*} ${r#*:} app.corp.example $try" >> "$OUT/glibc.txt"
    "$LAB/cname/in-ns.sh" "${r#*:}" "$WORK" "$WORK/gai" app.corp.example >> "$OUT/glibc.txt" 2>&1 || echo "exit $?" >> "$OUT/glibc.txt"
  done
done
phase q1-glibc end

log "Q1 dnsrel check: direct upstream vs dnsmasq vs Blocky (chain is a cache miss on round 1)"
phase q1-dnsrel start
printf '%s\n' app.corp.example chain.corp.example direct.corp.example > "$WORK/q1-names.txt"
"$DNSREL" check -names "$WORK/q1-names.txt" -count 3 -interval 1s -out "$OUT/q1-observations.jsonl" \
  -vantage direct=127.0.0.40:53 -vantage dnsmasq=127.0.0.50:53 -vantage blocky=127.0.0.60:53 \
  > "$OUT/q1-dnsrel-report.txt" 2>"$WORK/q1-dnsrel.err" || true
phase q1-dnsrel end

log "Q2 dnsrel check: pool member A vs dnsmasq vs Blocky (both forward to A and B)"
phase q2-dnsrel start
printf '%s\n' pool.corp.example same.corp.example > "$WORK/q2-names.txt"
"$DNSREL" check -names "$WORK/q2-names.txt" -count 12 -interval 2s -recheck 3 -out "$OUT/q2-observations.jsonl" \
  -vantage member-a=127.0.0.42:53 -vantage dnsmasq=127.0.0.52:53 -vantage blocky=127.0.0.62:53 \
  > "$OUT/q2-dnsrel-report.txt" 2>"$WORK/q2-dnsrel.err" || true
phase q2-dnsrel end

log "Q3 upstream down: fill the caches, stop the upstream, ask again after the TTL (3 s)"
phase q3 start
for r in dnsmasq-stale=127.0.0.51:53 blocky-stale=127.0.0.61:53; do
  "$DNSREL" probe -vantage "${r%%=*}" -resolver "${r#*=}" -out "$OUT/q3-observations.jsonl" stale.corp.example
done
kill "$STALE"; wait "$STALE" 2>/dev/null || true
phase q3 upstream-stopped
sleep 5
for i in 1 2 3; do
  for r in dnsmasq-stale=127.0.0.51:53 blocky-stale=127.0.0.61:53; do
    "$DNSREL" probe -vantage "${r%%=*}" -resolver "${r#*=}" -timeout 6s -out "$OUT/q3-observations.jsonl" stale.corp.example
  done
  sleep 1
done
phase q3 end
sleep 2
kill -INT "$TCPDUMP"; wait "$TCPDUMP" 2>/dev/null || true
cp "$WORK"/blocky-*.yml "$OUT/" 2>/dev/null || true
log "done: $OUT"

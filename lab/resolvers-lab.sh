#!/usr/bin/env bash
# Resolvers lab: five more DNS servers that sit between offices/homes and
# their upstreams -- Pi-hole FTL (dnsmasq fork), AdGuard Home, systemd-resolved
# (Ubuntu's stub at 127.0.0.53), Knot Resolver and BIND 9 -- all forwarding
# to the same simulated upstreams as lab/forwarders-lab.sh. Loopback only, no
# public DNS. Needs root (port 53, loopback aliases for BIND and Knot,
# tcpdump, private mount namespaces for Pi-hole, systemd-resolved and the
# glibc client).
#
# Questions (answered from the capture with REA, tools/rea_analyze_resolvers.py):
#   Q1 CNAME order: the upstream puts the CNAME after its target's records.
#      What order does each server hand to clients, on a cache miss and on a
#      cache hit?
#   Q2 Disagreeing upstreams: two upstreams answer pool.corp.example
#      differently. What does each server return, query after query?
#   Q3 Upstream down, serve-stale switched on in each product: after the TTL
#      expires, what does each server answer (rcode, TTL), first while the
#      upstream refuses (port closed), then while it is silent (timeouts)?
#
#   127.0.0.40  sim upstream, CNAME last         127.0.0.41  sim upstream for Q3 (refused, then silent)
#   127.0.0.42  sim pool member A (10.10.0.95)   127.0.0.43  sim pool member B (10.99.0.95)
#   127.0.0.53  systemd-resolved stub (DNS= .40 for Q1, .42 .43 for Q2, .41 for Q3)
#   127.0.0.70  Pi-hole FTL    127.0.0.71  AdGuard Home    127.0.0.72  Knot Resolver    127.0.0.73  BIND
#   (.70-.73 forward stale.corp.example to .41, pool.corp.example to .42 + .43, the rest to .40)
set -euo pipefail
LAB="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$LAB/.." && pwd)"
OUT="${OUT:-$ROOT/out/resolvers}"
PIHOLE="${PIHOLE:-$ROOT/tools/upstream/pihole-2026.11.0/pihole-FTL}"
ADGUARD="${ADGUARD:-$ROOT/tools/upstream/adguardhome-v0.107.80/AdGuardHome}"
KRESD="${KRESD:-kresd}"; NAMED="${NAMED:-named}"; RESOLVED="${RESOLVED:-/lib/systemd/systemd-resolved}"
DNSREL="${DNSREL:-$ROOT/bin/dnsrel}"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"; WORK="$OUT/work"; rm -rf "$WORK"; mkdir -p "$WORK"
log() { printf '[resolvers-lab %s] %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
phase() { python3 -c 'import json,sys,time; print(json.dumps({"phase":sys.argv[1],"edge":sys.argv[2],"t":time.time()}))' "$1" "$2" >> "$OUT/phases.jsonl"; }
: > "$OUT/phases.jsonl"
rm -f "$OUT"/q[123]-observations.jsonl "$OUT"/q[12]-dnsrel-report.txt "$OUT/resolvers.pcap"

gcc -O1 -o "$WORK/gai" "$LAB/cname/gai.c"
{ "$PIHOLE" -v | sed 's/^/pihole-FTL /'; "$ADGUARD" --version; "$RESOLVED" --version | head -1 | sed 's/^/systemd-resolved /'
  "$KRESD" --version; "$NAMED" -v; } > "$OUT/versions.txt"

aliases=()
pids=()
cleanup() {
  for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true
  for a in "${aliases[@]:-}"; do ip addr del "$a/32" dev lo 2>/dev/null || true; done
}
trap cleanup EXIT
# BIND and Knot listen only on configured interface addresses.
for a in 127.0.0.72 127.0.0.73; do
  if ! ip -4 addr show dev lo | grep -q "inet $a/"; then ip addr add "$a/32" dev lo; aliases+=("$a"); fi
done

tcpdump -i lo -U -n -w "$OUT/resolvers.pcap" 'port 53 and net 127.0.0.0/8' 2>"$WORK/tcpdump.err" & pids+=($!); TCPDUMP=$!
"$DNSREL" simulate -fixture "$LAB/forwarders/upstream.yaml" >"$WORK/upstream.log" 2>&1 & pids+=($!)
"$DNSREL" simulate -fixture "$LAB/forwarders/stale-upstream.yaml" >"$WORK/stale-upstream.log" 2>&1 & pids+=($!); STALE=$!

# Pi-hole FTL: defaults (dns.cache.optimizer 3600 = dnsmasq use-stale-cache) except listening
# on 127.0.0.70 only, no web server on :80, no NTP; upstreams as above.
mkdir -p "$WORK/pihole"
FTLCONF_dns_upstreams="127.0.0.40" FTLCONF_dns_listeningMode=NONE FTLCONF_webserver_port="127.0.0.1:8070" \
FTLCONF_ntp_ipv4_active=false FTLCONF_ntp_ipv6_active=false FTLCONF_ntp_sync_active=false \
FTLCONF_misc_dnsmasq_lines="listen-address=127.0.0.70;bind-interfaces;server=/stale.corp.example/127.0.0.41;server=/pool.corp.example/same.corp.example/127.0.0.42;server=/pool.corp.example/same.corp.example/127.0.0.43" \
  unshare -m --propagation private "$LAB/resolvers/pihole-ns.sh" "$WORK/pihole" "$PIHOLE" >"$WORK/pihole.log" 2>&1 & pids+=($!)
mkdir -p "$WORK/adguard"; cp "$LAB/resolvers/adguardhome.yaml" "$WORK/adguard/AdGuardHome.yaml"
"$ADGUARD" --no-check-update -c "$WORK/adguard/AdGuardHome.yaml" -w "$WORK/adguard" >"$WORK/adguard.log" 2>&1 & pids+=($!)
mkdir -p "$WORK/kresd"; (cd "$WORK/kresd" && exec "$KRESD" -n -c "$LAB/resolvers/kresd.lua" "$WORK/kresd") >"$WORK/kresd.log" 2>&1 & pids+=($!)
mkdir -p "$WORK/bind"; sed "s#@WORK@#$WORK#g" "$LAB/resolvers/named.conf" > "$WORK/bind/named.conf"
"$NAMED" -g -u root -c "$WORK/bind/named.conf" >"$WORK/bind.log" 2>&1 & pids+=($!)

RESOLVED_PID=
resolved() { # resolved DNS...  (restart systemd-resolved with these upstreams)
  if [[ -n "$RESOLVED_PID" ]]; then kill "$RESOLVED_PID" 2>/dev/null || true; wait "$RESOLVED_PID" 2>/dev/null || true; fi
  sed "s#@DNS@#$*#" "$LAB/resolvers/resolved.conf.in" > "$WORK/resolved.conf"
  unshare -m --propagation private "$LAB/resolvers/resolved-ns.sh" "$WORK/resolved.conf" >>"$WORK/resolved.log" 2>&1 & pids+=($!); RESOLVED_PID=$!
  sleep 2
}
resolved 127.0.0.40
sleep 4

ALL=(-vantage pihole=127.0.0.70:53 -vantage adguard=127.0.0.71:53 -vantage knot=127.0.0.72:53
     -vantage bind=127.0.0.73:53 -vantage resolved=127.0.0.53:53)

log "Q1 glibc getaddrinfo through each server: first lookup (cache miss), then again (cache hit)"
phase q1-glibc start
: > "$OUT/glibc.txt"
for r in pihole:127.0.0.70 adguard:127.0.0.71 knot:127.0.0.72 bind:127.0.0.73 resolved:127.0.0.53; do
  for try in miss hit; do
    echo "### ${r%%:*} ${r#*:} app.corp.example $try" >> "$OUT/glibc.txt"
    "$LAB/cname/in-ns.sh" "${r#*:}" "$WORK" "$WORK/gai" app.corp.example >> "$OUT/glibc.txt" 2>&1 || echo "exit $?" >> "$OUT/glibc.txt"
  done
done
phase q1-glibc end

log "Q1 dnsrel check: direct upstream vs the five servers (chain is a cache miss on round 1)"
phase q1-dnsrel start
printf '%s\n' chain.corp.example direct.corp.example > "$WORK/q1-names.txt"
"$DNSREL" check -names "$WORK/q1-names.txt" -count 3 -interval 1s -out "$OUT/q1-observations.jsonl" \
  -vantage direct=127.0.0.40:53 "${ALL[@]}" > "$OUT/q1-dnsrel-report.txt" 2>"$WORK/q1-dnsrel.err" || true
phase q1-dnsrel end

log "Q2 dnsrel check: pool member A vs the five servers (each forwards to A and B)"
resolved 127.0.0.42 127.0.0.43
phase q2-dnsrel start
printf '%s\n' pool.corp.example same.corp.example > "$WORK/q2-names.txt"
"$DNSREL" check -names "$WORK/q2-names.txt" -count 12 -interval 2s -recheck 3 -out "$OUT/q2-observations.jsonl" \
  -vantage member-a=127.0.0.42:53 "${ALL[@]}" > "$OUT/q2-dnsrel-report.txt" 2>"$WORK/q2-dnsrel.err" || true
phase q2-dnsrel end

log "Q3 upstream down: fill the caches, stop the upstream (refused), then make it silent (timeouts)"
resolved 127.0.0.41
phase q3 start
Q3=(pihole=127.0.0.70:53 adguard=127.0.0.71:53 knot=127.0.0.72:53 bind=127.0.0.73:53 resolved=127.0.0.53:53)
for r in "${Q3[@]}"; do
  "$DNSREL" probe -vantage "${r%%=*}" -resolver "${r#*=}" -out "$OUT/q3-observations.jsonl" stale.corp.example
done
kill "$STALE"; wait "$STALE" 2>/dev/null || true
phase q3 upstream-refusing
sleep 6
for i in 1 2; do
  for r in "${Q3[@]}"; do
    "$DNSREL" probe -vantage "${r%%=*}" -resolver "${r#*=}" -timeout 6s -out "$OUT/q3-observations.jsonl" stale.corp.example
  done
  sleep 1
done
python3 "$LAB/resolvers/blackhole.py" 127.0.0.41 & pids+=($!)
sleep 1
phase q3 upstream-silent
for i in 1 2; do
  for r in "${Q3[@]}"; do
    "$DNSREL" probe -vantage "${r%%=*}" -resolver "${r#*=}" -timeout 6s -out "$OUT/q3-observations.jsonl" stale.corp.example
  done
  sleep 1
done
phase q3 end
sleep 2
kill -INT "$TCPDUMP"; wait "$TCPDUMP" 2>/dev/null || true
log "done: $OUT"

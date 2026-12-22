#!/usr/bin/env bash
# Reference lab: real upstream resolvers on loopback, no external DNS.
#
#   authoritative  CoreDNS + view plugin  127.0.0.1:5301  (split horizon by client IP)
#   office         CoreDNS cache/forward  127.0.0.1:5320  -> asks from 127.0.0.1 (office view)
#   vpn            Unbound                127.0.0.1:5310  -> asks from 127.0.0.2 (VPN view)
#
# The run probes both resolvers with `dnsrel probe`, records a packet capture
# of all loopback DNS traffic, changes a record mid-run, and finally stops the
# authoritative server to observe stale serving. Outputs go to $OUT.
#
# Requires: coredns (COREDNS=...), unbound (UNBOUND=...), tcpdump, dnsrel (DNSREL=...).
set -euo pipefail
LAB="$(cd "$(dirname "$0")" && pwd)"
OUT="${OUT:-$LAB/../out/lab}"
COREDNS="${COREDNS:-coredns}"
UNBOUND="${UNBOUND:-unbound}"
DNSREL="${DNSREL:-$LAB/../bin/dnsrel}"
ROUNDS="${ROUNDS:-9}"
INTERVAL="${INTERVAL:-5}"

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
WORK="$OUT/work"
rm -rf "$WORK"; mkdir -p "$WORK"
rm -f "$OUT"/*.jsonl "$OUT"/lab.pcap
log() { printf '[lab %s] %s\n' "$(date -u +%H:%M:%S)" "$*" | tee -a "$OUT/lab.log" >&2; }
: > "$OUT/lab.log"

for z in office vpn; do cp "$LAB/zones/$z.zone.in" "$WORK/$z.zone"; done
for f in Corefile.auth Corefile.office unbound.conf; do
  sed "s|@WORK@|$WORK|g" "$LAB/$f.in" > "$WORK/$f"
done

pids=()
cleanup() { for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; }
trap cleanup EXIT

if command -v tcpdump >/dev/null; then
  tcpdump -i lo -U -n -w "$OUT/lab.pcap" 'udp port 5301 or udp port 5310 or udp port 5320' 2>"$WORK/tcpdump.err" &
  pids+=($!); TCPDUMP=$!
else
  log "tcpdump not found: continuing without a packet capture"; TCPDUMP=""
fi
"$COREDNS" -conf "$WORK/Corefile.auth" -dns.port 5301 >"$WORK/auth.log" 2>&1 & pids+=($!); AUTH=$!
"$COREDNS" -conf "$WORK/Corefile.office" -dns.port 5320 >"$WORK/office.log" 2>&1 & pids+=($!)
"$UNBOUND" -d -c "$WORK/unbound.conf" >"$WORK/unbound.stderr" 2>&1 & pids+=($!)
sleep 2
log "started: $("$COREDNS" -version | head -1), $("$UNBOUND" -V | head -1)"

probe() { # vantage resolver round outfile [source] names...
  local v=$1 r=$2 n=$3 f=$4 s=$5; shift 5
  "$DNSREL" probe -vantage "$v" -resolver "$r" -round "$n" -timeout 1s ${s:+-source "$s"} -out "$f" "$@"
}

log "phase 1: split horizon at the authoritative server, queried from both source addresses"
probe auth-office 127.0.0.1:5301 1 "$OUT/authoritative.jsonl" 127.0.0.1 intranet.corp.example/A git.corp.example/A
probe auth-vpn    127.0.0.1:5301 1 "$OUT/authoritative.jsonl" 127.0.0.2 intranet.corp.example/A git.corp.example/A

log "phase 2: VPN resolver caches wiki=10.10.0.50, then the record changes to .51"
probe vpn 127.0.0.1:5310 0 "$OUT/prewarm.jsonl" "" wiki.corp.example/A
for z in office vpn; do
  perl -pi -e 's/10\.10\.0\.50/10.10.0.51/; s/(IN SOA ns1 hostmaster )(\d+)/$1.($2+1)/e' "$WORK/$z.zone"
done
log "zone change written (wiki -> 10.10.0.51, serial +1)"
sleep 2.5

log "phase 3: $ROUNDS rounds, ${INTERVAL}s apart, both resolvers"
for ((i=1; i<=ROUNDS; i++)); do
  probe office 127.0.0.1:5320 "$i" "$OUT/observations.jsonl" "" -names "$LAB/names.txt"
  probe vpn    127.0.0.1:5310 "$i" "$OUT/observations.jsonl" "" -names "$LAB/names.txt"
  [[ $i -lt $ROUNDS ]] && sleep "$INTERVAL"
done

log "phase 3b: cache snooping (RD=0) on both resolvers: cached names and names never asked"
# office: CoreDNS; vpn: Unbound under "allow"; vpn-snoop: Unbound, asked from
# 127.0.0.3 which has "allow_snoop". Each run adds a random control name.
for v in "office 127.0.0.1:5320 127.0.0.1" "vpn 127.0.0.1:5310 127.0.0.1" "vpn-snoop 127.0.0.1:5310 127.0.0.3"; do
  set -- $v
  "$DNSREL" probe -snoop -vantage "$1" -resolver "$2" -source "$3" -round 1 -timeout 1s -out "$OUT/snoop.jsonl" \
    wiki.corp.example/A git.corp.example/A printer.corp.example/A nosuch.corp.example/A
done

log "phase 4: authoritative server stopped; waiting 25s for cached entries to expire"
kill "$AUTH"; wait "$AUTH" 2>/dev/null || true
sleep 25
for ((i=1; i<=3; i++)); do
  probe office 127.0.0.1:5320 "$i" "$OUT/upstream-down.jsonl" "" wiki.corp.example/A mail.corp.example/A
  probe vpn    127.0.0.1:5310 "$i" "$OUT/upstream-down.jsonl" "" wiki.corp.example/A mail.corp.example/A
  [[ $i -lt 3 ]] && sleep 3
done
sleep 3   # let tcpdump drain its buffer before stopping it
[[ -n "$TCPDUMP" ]] && { kill -INT "$TCPDUMP"; wait "$TCPDUMP" 2>/dev/null || true; }
log "done; outputs in $OUT"

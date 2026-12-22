#!/usr/bin/env bash
# Live monitoring demo on the reference lab: CoreDNS 1.15.0 (authority +
# office cache) and Unbound 1.19.2 (VPN cache) on loopback, watched by
# `dnsrel serve`. If BLACKBOX is set, blackbox_exporter 0.30.0 is scraped for
# the same names and resolvers, so the two metric sets can be compared.
#
#   SCRAPE_AFTER=N  scrape after N rounds into $OUT and exit (default: run until Ctrl-C)
#   INTERVAL        dnsrel round interval (default 5s)
#   CAPTURE=1       record loopback DNS with tcpdump into $OUT/serve.pcap (+ phases.jsonl) for REA
#
# Env: COREDNS, UNBOUND, DNSREL, BLACKBOX (optional). Loopback only, no public DNS.
set -euo pipefail
LAB="$(cd "$(dirname "$0")" && pwd)"
OUT="${OUT:-$LAB/../out/serve}"
COREDNS="${COREDNS:-coredns}"; UNBOUND="${UNBOUND:-unbound}"
DNSREL="${DNSREL:-$LAB/../bin/dnsrel}"; BLACKBOX="${BLACKBOX:-}"
INTERVAL="${INTERVAL:-5s}"; SCRAPE_AFTER="${SCRAPE_AFTER:-}"
LISTEN="${LISTEN:-127.0.0.1:9553}"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"; WORK="$OUT/work"; mkdir -p "$WORK"
log() { printf '[serve-lab %s] %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }

for z in office vpn; do cp "$LAB/zones/$z.zone.in" "$WORK/$z.zone"; done
for f in Corefile.auth Corefile.office unbound.conf; do sed "s|@WORK@|$WORK|g" "$LAB/$f.in" > "$WORK/$f"; done
pids=()
cleanup() { for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; }
trap cleanup EXIT
phase() { python3 -c 'import json,sys,time; print(json.dumps({"phase":sys.argv[1],"edge":sys.argv[2],"t":time.time()}))' "$1" "$2" >> "$OUT/phases.jsonl"; }
: > "$OUT/phases.jsonl"
TCPDUMP=""
if [ "${CAPTURE:-}" = 1 ]; then
  tcpdump -i lo -U -n -w "$OUT/serve.pcap" 'port 5301 or port 5310 or port 5320' 2>"$WORK/tcpdump.err" & pids+=($!); TCPDUMP=$!
fi
"$COREDNS" -conf "$WORK/Corefile.auth" -dns.port 5301 >"$WORK/auth.log" 2>&1 & pids+=($!)
"$COREDNS" -conf "$WORK/Corefile.office" -dns.port 5320 >"$WORK/office.log" 2>&1 & pids+=($!)
"$UNBOUND" -d -c "$WORK/unbound.conf" >"$WORK/unbound.stderr" 2>&1 & pids+=($!)
sleep 2

phase dnsrel start
"$DNSREL" serve -listen "$LISTEN" -interval "$INTERVAL" -window 5m \
  -policy "$LAB/lab-policy.yaml" -names "$LAB/tools-names.txt" \
  -vantage office=127.0.0.1:5320 -vantage vpn=127.0.0.1:5310 2>"$WORK/serve.log" & pids+=($!); SERVE=$!
log "dnsrel serve on http://$LISTEN/  (/metrics, /report)"

if [ -n "$BLACKBOX" ]; then
  {
    echo "modules:"
    while read -r name type; do
      cat <<MOD
  dns_${name%%.*}_${type}:
    prober: dns
    timeout: 3s
    dns: {query_name: "${name}", query_type: "${type}", transport_protocol: udp, preferred_ip_protocol: ip4, ip_protocol_fallback: false}
MOD
    done < "$LAB/tools-names.txt"
  } > "$WORK/blackbox.yml"
  [ -n "$SCRAPE_AFTER" ] || log "blackbox_exporter on http://127.0.0.1:9115/probe?module=dns_huge_A&target=127.0.0.1:5310"
  "$BLACKBOX" --config.file="$WORK/blackbox.yml" --web.listen-address=127.0.0.1:9115 >"$WORK/blackbox.log" 2>&1 & pids+=($!)
fi

if [ -z "$SCRAPE_AFTER" ]; then
  log "Ctrl-C to stop"
  wait
  exit 0
fi

# Wait for N rounds.
for _ in $(seq 1 120); do
  n=$(curl -s "http://$LISTEN/metrics" | awk '/^dnsrel_rounds_total/{print $2}') || n=0
  [ "${n:-0}" -ge "$SCRAPE_AFTER" ] && break
  sleep 1
done
curl -s "http://$LISTEN/metrics" > "$OUT/dnsrel-metrics.txt"
curl -s "http://$LISTEN/report"  > "$OUT/dnsrel-report.txt"
curl -s "http://$LISTEN/"        > "$OUT/dnsrel-page.html"
kill "$SERVE"; wait "$SERVE" 2>/dev/null || true
phase dnsrel end
sleep 1
log "scraped dnsrel after $n rounds"

if [ -n "$BLACKBOX" ]; then
  phase blackbox start
  : > "$OUT/blackbox-metrics.txt"
  while read -r name type; do
    for r in office:127.0.0.1:5320 vpn:127.0.0.1:5310; do
      echo "### ${r%%:*} $name $type" >> "$OUT/blackbox-metrics.txt"
      curl -s "http://127.0.0.1:9115/probe?module=dns_${name%%.*}_${type}&target=${r#*:}" \
        | grep -E '^probe_(success|dns_answer_rrs|dns_lookup_time_seconds) ' >> "$OUT/blackbox-metrics.txt"
    done
  done < "$LAB/tools-names.txt"
  phase blackbox end
  log "scraped blackbox_exporter"
fi
if [ -n "$TCPDUMP" ]; then sleep 3; kill -INT "$TCPDUMP"; wait "$TCPDUMP" 2>/dev/null || true; fi
log "done: $OUT"

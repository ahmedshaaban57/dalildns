#!/usr/bin/env bash
# Reasons lab: does real DNS software say why it gives no address, how does it
# answer the IPv6 question, and does DNS over TLS work with it? Loopback only,
# no public DNS. Needs root (ports 53 and 853 on 127.0.0.44-85, tcpdump).
#
# Questions (answered from the capture with REA, tools/rea_analyze_reasons.py):
#   Q1 Blocked name answered with "does not exist": who adds the reason (EDE)?
#   Q2 The source of a name is dead: what is the reply, and with which reason?
#   Q3 A name with only an IPv4 address: what is the reply to the IPv6 question?
#   Q4 DNS over TLS: does it work, and is the question absent from plain DNS?
#
#   127.0.0.44  upstream                         127.0.0.45  nothing (dead source)
#   127.0.0.80  dnsmasq                          127.0.0.81  Blocky
#   127.0.0.82  AdGuard Home                     127.0.0.84  Unbound (+ TLS)
#   127.0.0.85  BIND (+ TLS)
set -euo pipefail
LAB="$(cd "$(dirname "$0")" && pwd)"; ROOT="$LAB/.."
OUT="${OUT:-$ROOT/out/reasons}"
BLOCKY="${BLOCKY:-$ROOT/tools/upstream/blocky-v0.38.0/blocky}"
ADGUARD="${ADGUARD:-$ROOT/tools/upstream/adguardhome-v0.107.80/AdGuardHome}"
DNSREL="${DNSREL:-$ROOT/bin/dnsrel}"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"; WORK="$OUT/work"; mkdir -p "$WORK/bind" "$WORK/adguard"
rm -f "$OUT"/*.jsonl "$OUT"/*.pcap* "$WORK/keys.log"
log() { printf '[reasons-lab %s] %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
{ dnsmasq --version | head -1; "$BLOCKY" version | sed -n "s/^Version: */blocky /p"; "$ADGUARD" --version; unbound -V | head -1; named -v; } > "$OUT/versions.txt"

aliases=(); pids=()
cleanup() {
  for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true
  for a in "${aliases[@]:-}"; do ip addr del "$a/32" dev lo 2>/dev/null || true; done
}
trap cleanup EXIT
# BIND listens only on configured interface addresses.
if ! ip -4 addr show dev lo | grep -q "inet 127.0.0.85/"; then ip addr add 127.0.0.85/32 dev lo; aliases+=(127.0.0.85); fi

openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=dnsrel lab" \
  -addext "subjectAltName=IP:127.0.0.84,IP:127.0.0.85" -keyout "$WORK/key.pem" -out "$WORK/cert.pem" 2>/dev/null
for f in unbound.conf named.conf; do sed "s#@WORK@#$WORK#g" "$LAB/reasons/$f.in" > "$WORK/$f"; done
printf '$TTL 60\n@ SOA localhost. root.localhost. 1 3600 600 86400 60\n@ NS localhost.\nads.corp.example CNAME .\n' > "$WORK/bind/rpz.zone"
cp "$LAB/reasons/adguardhome.yaml" "$WORK/adguard/AdGuardHome.yaml"

tcpdump -i lo -U -n -w "$OUT/reasons-raw.pcap" '(port 53 or port 853) and net 127.0.0.0/8' 2>"$WORK/tcpdump.err" & pids+=($!); TCPDUMP=$!
python3 -I "$LAB/verdicts/slow_upstream.py" 127.0.0.44 0 >"$WORK/upstream.log" 2>&1 & pids+=($!)
dnsmasq --keep-in-foreground --no-resolv --no-hosts --no-poll --port=53 --listen-address=127.0.0.80 --bind-interfaces \
  --user=root --pid-file="$WORK/dnsmasq.pid" --log-facility="$WORK/dnsmasq.log" --server=127.0.0.44 --server=/dead.example/127.0.0.45 --server=/ads.corp.example/ & pids+=($!)
"$BLOCKY" --config "$LAB/reasons/blocky.yml" >"$WORK/blocky.log" 2>&1 & pids+=($!)
"$ADGUARD" --no-check-update -c "$WORK/adguard/AdGuardHome.yaml" -w "$WORK/adguard" >"$WORK/adguard.log" 2>&1 & pids+=($!)
unbound -d -c "$WORK/unbound.conf" >"$WORK/unbound.log" 2>&1 & pids+=($!)
SSLKEYLOGFILE="$WORK/keys.log" named -g -u root -c "$WORK/named.conf" >"$WORK/bind.log" 2>&1 & pids+=($!)
sleep 5

log "Q1-Q3 dnsrel check over plain DNS"
"$DNSREL" check -count 1 -timeout 5s -nx-zone corp.example -out "$OUT/plain-observations.jsonl" \
  -vantage direct=127.0.0.44:53 -vantage dnsmasq=127.0.0.80:53 -vantage blocky=127.0.0.81:53 \
  -vantage adguard=127.0.0.82:53 -vantage unbound=127.0.0.84:53 -vantage bind=127.0.0.85:53 \
  ads.corp.example www.corp.example www.corp.example/AAAA v4.corp.example v4.corp.example/AAAA www.dead.example \
  > "$OUT/plain-report.txt" 2>"$WORK/plain.err" || true

log "Q4 dnsrel check over TLS"
SSL_CERT_FILE="$WORK/cert.pem" "$DNSREL" check -count 1 -nx-zone corp.example -out "$OUT/dot-observations.jsonl" \
  -vantage unbound-tls=tls://127.0.0.84 -vantage bind-tls=tls://127.0.0.85 \
  www.corp.example > "$OUT/dot-report.txt" 2>"$WORK/dot.err" || true
sleep 1
kill "$TCPDUMP"; wait "$TCPDUMP" 2>/dev/null || true
# BIND writes its session keys, so its TLS traffic can be read; the keys are
# stored inside the capture. Unbound has no such option.
editcap --inject-secrets "tls,$WORK/keys.log" "$OUT/reasons-raw.pcap" "$OUT/reasons.pcapng"
rm -f "$OUT/reasons-raw.pcap"
log "done: $OUT"

#!/usr/bin/env bash
# Same task, three tools: "do the office and VPN resolvers agree for these
# names, and if not, why?" Runs against the reference lab (CoreDNS 1.15.0
# authority + office cache, Unbound 1.19.2 VPN cache), under one packet
# capture, so REA can compare what each tool actually sent and received.
#
#   dnsrel check           (this project)
#   respdiff (CZ.NIC)      qprep -> orchestrator -> msgdiff -> diffsum
#   blackbox_exporter      /probe?module=dns_* for each name and resolver
#
# Env: COREDNS, UNBOUND, RESPDIFF (repo dir with .venv), BLACKBOX (binary), DNSREL.
set -euo pipefail
LAB="$(cd "$(dirname "$0")" && pwd)"
OUT="${OUT:-$LAB/../out/tools}"
COREDNS="${COREDNS:-coredns}"; UNBOUND="${UNBOUND:-unbound}"
RESPDIFF="${RESPDIFF:?path to respdiff checkout with .venv}"; BLACKBOX="${BLACKBOX:?path to blackbox_exporter}"
DNSREL="${DNSREL:-$LAB/../bin/dnsrel}"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"; WORK="$OUT/work"; mkdir -p "$WORK"
: > "$OUT/phases.jsonl"
phase() { python3 -c 'import json,sys,time; print(json.dumps({"phase":sys.argv[1],"edge":sys.argv[2],"t":time.time()}))' "$1" "$2" >> "$OUT/phases.jsonl"; }
log() { printf '[tools %s] %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }

for z in office vpn; do cp "$LAB/zones/$z.zone.in" "$WORK/$z.zone"; done
for f in Corefile.auth Corefile.office unbound.conf; do sed "s|@WORK@|$WORK|g" "$LAB/$f.in" > "$WORK/$f"; done
pids=()
cleanup() { for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; }
trap cleanup EXIT
tcpdump -i lo -U -n -w "$OUT/tools.pcap" 'port 5301 or port 5310 or port 5320' 2>"$WORK/tcpdump.err" & pids+=($!); TCPDUMP=$!
"$COREDNS" -conf "$WORK/Corefile.auth" -dns.port 5301 >"$WORK/auth.log" 2>&1 & pids+=($!)
"$COREDNS" -conf "$WORK/Corefile.office" -dns.port 5320 >"$WORK/office.log" 2>&1 & pids+=($!)
"$UNBOUND" -d -c "$WORK/unbound.conf" >"$WORK/unbound.stderr" 2>&1 & pids+=($!)
sleep 2

log "dnsrel check"
phase dnsrel start
"$DNSREL" check -policy "$LAB/lab-policy.yaml" -names "$LAB/tools-names.txt" \
  -vantage office=127.0.0.1:5320 -vantage vpn=127.0.0.1:5310 -count 3 -interval 3s \
  -out "$OUT/dnsrel-observations.jsonl" > "$OUT/dnsrel-report.txt" 2>"$WORK/dnsrel.err"
"$DNSREL" compare -policy "$LAB/lab-policy.yaml" -format json "$OUT/dnsrel-observations.jsonl" > "$OUT/dnsrel-report.json"
phase dnsrel end
sleep 1

log "respdiff"
phase respdiff start
RD="$WORK/respdiff"; mkdir -p "$RD"
cat > "$RD/respdiff.cfg" <<CFG
[sendrecv]
timeout = 3
jobs = 4
time_delay_min = 0
time_delay_max = 0
max_timeouts = 10
[servers]
names = office, vpn
[office]
ip = 127.0.0.1
port = 5320
transport = udp
[vpn]
ip = 127.0.0.1
port = 5310
transport = udp
[diff]
target = vpn
criteria = opcode, rcode, flags, question, answertypes, answerrrsigs, answer
[report]
field_weights = timeout, malformed, opcode, question, rcode, flags, answertypes, answerrrsigs, answer, authority, additional, edns, nsid
CFG
PY="$RESPDIFF/.venv/bin/python"
"$PY" "$RESPDIFF/qprep.py" "$RD/env" < "$LAB/tools-names.txt"
"$PY" "$RESPDIFF/orchestrator.py" -c "$RD/respdiff.cfg" "$RD/env"
"$PY" "$RESPDIFF/msgdiff.py" -c "$RD/respdiff.cfg" "$RD/env"
"$PY" "$RESPDIFF/diffsum.py" -c "$RD/respdiff.cfg" "$RD/env" > "$OUT/respdiff-diffsum.txt" 2>&1 || true
cp "$RD/env/report.json" "$OUT/respdiff-report.json" 2>/dev/null || true
tar -czSf "$OUT/respdiff-env.tgz" -C "$RD" env   # LMDB is 10 GiB sparse; keep a sparse tarball
phase respdiff end
sleep 1

log "blackbox_exporter"
phase blackbox start
{
  echo "modules:"
  while read -r name type; do
    short="${name%%.*}_${type}"
    cat <<MOD
  dns_${short}:
    prober: dns
    timeout: 3s
    dns:
      query_name: "${name}"
      query_type: "${type}"
      transport_protocol: udp
      preferred_ip_protocol: ip4
      ip_protocol_fallback: false
MOD
  done < "$LAB/tools-names.txt"
} > "$WORK/blackbox.yml"
"$BLACKBOX" --config.file="$WORK/blackbox.yml" --web.listen-address=127.0.0.1:9115 >"$WORK/blackbox.log" 2>&1 & pids+=($!); BBE=$!
sleep 1.5
: > "$OUT/blackbox-probes.txt"
while read -r name type; do
  short="${name%%.*}_${type}"
  for r in office:127.0.0.1:5320 vpn:127.0.0.1:5310; do
    v="${r%%:*}"; addr="${r#*:}"
    echo "### $v $name $type" >> "$OUT/blackbox-probes.txt"
    curl -s "http://127.0.0.1:9115/probe?module=dns_${short}&target=${addr}&debug=true" >> "$OUT/blackbox-probes.txt"
    echo >> "$OUT/blackbox-probes.txt"
  done
done < "$LAB/tools-names.txt"
kill "$BBE"; wait "$BBE" 2>/dev/null || true
phase blackbox end
sleep 3   # let tcpdump drain its buffer before stopping it
kill -INT "$TCPDUMP"; wait "$TCPDUMP" 2>/dev/null || true
log "done: $OUT"

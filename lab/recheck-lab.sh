#!/usr/bin/env bash
# Re-ask lab: the same disagreements through respdiff (orchestrator -> msgdiff
# -> diffrepro -> diffsum) and dnsrel check -recheck 3, under one capture.
# The simulators restart before each tool so both see the same sequences.
# Loopback only; tcpdump needs root.
#   Env: RESPDIFF (checkout with .venv), DNSREL, REA_OUT (optional: run REA)
set -euo pipefail
LAB="$(cd "$(dirname "$0")" && pwd)"
OUT="${OUT:-$LAB/../out/recheck}"; DNSREL="${DNSREL:-$LAB/../bin/dnsrel}"
RESPDIFF="${RESPDIFF:?path to respdiff checkout with .venv}"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"; WORK="$OUT/work"; mkdir -p "$WORK"
log() { printf '[recheck-lab %s] %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
phase() { python3 -c 'import json,sys,time; print(json.dumps({"phase":sys.argv[1],"edge":sys.argv[2],"t":time.time()}))' "$1" "$2" >> "$OUT/phases.jsonl"; }
: > "$OUT/phases.jsonl"
cp "$LAB/recheck/resolvers.yaml" "$LAB/recheck/names.txt" "$WORK/"
pids=(); SIM=""
cleanup() { for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; }
trap cleanup EXIT
sims() {
  [ -n "$SIM" ] && { kill "$SIM"; wait "$SIM" 2>/dev/null || true; }
  "$DNSREL" simulate -fixture "$WORK/resolvers.yaml" >>"$WORK/sim.log" 2>&1 & SIM=$!; pids+=($SIM)
  sleep 1
}
tcpdump -i lo -U -n -w "$OUT/recheck.pcap" 'udp port 5341 or udp port 5342' 2>"$WORK/tcpdump.err" & pids+=($!); TCPDUMP=$!
sleep 1

log "dnsrel check -recheck 3"
sims; phase dnsrel start
"$DNSREL" check -count 1 -recheck 3 -recheck-gap 100ms -names "$WORK/names.txt" \
  -vantage office=127.0.0.1:5341 -vantage vpn=127.0.0.1:5342 -out "$OUT/observations.jsonl" \
  > "$OUT/dnsrel-report.txt" 2>"$WORK/dnsrel.err"
phase dnsrel end; sleep 1

log "respdiff (with diffrepro)"
sims; phase respdiff start
RD="$WORK/respdiff"; mkdir -p "$RD"
cat > "$RD/respdiff.cfg" <<CFG
[sendrecv]
timeout = 3
jobs = 1
time_delay_min = 0
time_delay_max = 0
max_timeouts = 10
[servers]
names = office, vpn
[office]
ip = 127.0.0.1
port = 5341
transport = udp
[vpn]
ip = 127.0.0.1
port = 5342
transport = udp
[diff]
target = vpn
criteria = opcode, rcode, question, answertypes, answer
[report]
field_weights = timeout, malformed, opcode, question, rcode, flags, answertypes, answerrrsigs, answer, authority, additional, edns, nsid
CFG
PY="$RESPDIFF/.venv/bin/python"
"$PY" "$RESPDIFF/qprep.py" "$RD/env" < "$WORK/names.txt"
"$PY" "$RESPDIFF/orchestrator.py" -c "$RD/respdiff.cfg" "$RD/env"
"$PY" "$RESPDIFF/msgdiff.py" -c "$RD/respdiff.cfg" "$RD/env"
"$PY" "$RESPDIFF/diffsum.py" -c "$RD/respdiff.cfg" "$RD/env" > "$OUT/respdiff-before-repro.txt" 2>&1 || true
if [ -n "${REA_OUT:-}" ]; then
  log "REA: capture_process_scenario on respdiff diffrepro + diffsum"
  python3 "$LAB/../tools/rea_analyze_recheck.py" process "$OUT" "$RESPDIFF" "$REA_OUT" > "$WORK/rea-process.out"
else
  "$PY" "$RESPDIFF/diffrepro.py" -c "$RD/respdiff.cfg" "$RD/env"
  "$PY" "$RESPDIFF/diffsum.py" -c "$RD/respdiff.cfg" "$RD/env" > "$OUT/respdiff-after-repro.txt" 2>&1 || true
fi
cp "$RD/env/report.json" "$OUT/respdiff-report.json"
tar -czSf "$OUT/respdiff-env.tgz" -C "$RD" env && rm -r "$RD/env"
phase respdiff end
sleep 3
kill -INT "$TCPDUMP"; wait "$TCPDUMP" 2>/dev/null || true
if [ -n "${REA_OUT:-}" ]; then
  log "REA: inspect_packet_capture on recheck.pcap"
  python3 "$LAB/../tools/rea_analyze_recheck.py" pcap "$OUT" "$RESPDIFF" "$REA_OUT"
fi
log "done: $OUT"

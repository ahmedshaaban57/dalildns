#!/usr/bin/env bash
# CNAME answer-order lab: does a reordered answer (CNAME after its target's
# records) reach clients through CoreDNS and Unbound, and what does glibc
# getaddrinfo make of it? Loopback only, no public DNS. Needs root (port 53
# on 127.0.0.30-33, tcpdump, a private mount namespace for the glibc client).
#
#   127.0.0.30:53  simulated upstream, CNAME first (control)
#   127.0.0.31:53  simulated upstream, CNAME last (the 1.1.1.1 Jan 2026 order)
#   127.0.0.32:53  CoreDNS 1.15.0 forward+cache -> .31
#   127.0.0.33:53  Unbound 1.19.2 forward       -> .31
set -euo pipefail
LAB="$(cd "$(dirname "$0")" && pwd)"
OUT="${OUT:-$LAB/../out/cname}"
COREDNS="${COREDNS:-coredns}"; UNBOUND="${UNBOUND:-unbound}"; DNSREL="${DNSREL:-$LAB/../bin/dnsrel}"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"; WORK="$OUT/work"; mkdir -p "$WORK"
log() { printf '[cname-lab %s] %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
phase() { python3 -c 'import json,sys,time; print(json.dumps({"phase":sys.argv[1],"edge":sys.argv[2],"t":time.time()}))' "$1" "$2" >> "$OUT/phases.jsonl"; }
: > "$OUT/phases.jsonl"

sed "s|@WORK@|$WORK|g" "$LAB/cname/unbound.conf.in" > "$WORK/unbound.conf"
cp "$LAB/cname/Corefile.in" "$WORK/Corefile"
cp "$LAB/cname/upstream.yaml" "$WORK/upstream.yaml"
gcc -O1 -o "$WORK/gai" "$LAB/cname/gai.c"
# Same client statically linked against musl (Alpine's C library), if musl-gcc is installed.
if command -v musl-gcc >/dev/null; then musl-gcc -static -O1 -o "$WORK/gai-musl" "$LAB/cname/gai.c"; fi
# And Go's pure-Go resolver (no cgo), as used by most Go services in containers.
(cd "$LAB/.." && CGO_ENABLED=0 go build -o "$WORK/gai-go" ./lab/cname/goresolve)

pids=()
cleanup() { for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; }
trap cleanup EXIT
tcpdump -i lo -U -n -w "$OUT/cname.pcap" 'port 53 and net 127.0.0.0/8' 2>"$WORK/tcpdump.err" & pids+=($!); TCPDUMP=$!
"$DNSREL" simulate -fixture "$WORK/upstream.yaml" >"$WORK/upstream.log" 2>&1 & pids+=($!)
"$COREDNS" -conf "$WORK/Corefile" >"$WORK/coredns.log" 2>&1 & pids+=($!)
"$UNBOUND" -d -c "$WORK/unbound.conf" >"$WORK/unbound.stderr" 2>&1 & pids+=($!)
sleep 2

NAMES="app.corp.example chain.corp.example direct.corp.example"
log "dnsrel check"
phase dnsrel start
printf '%s\n' $NAMES > "$WORK/names.txt"
"$DNSREL" check -names "$WORK/names.txt" -count 2 -interval 1s -out "$OUT/observations.jsonl" \
  -vantage ordered=127.0.0.30:53 -vantage reordering=127.0.0.31:53 \
  -vantage coredns=127.0.0.32:53 -vantage unbound=127.0.0.33:53 > "$OUT/dnsrel-report.txt" 2>"$WORK/dnsrel.err"
phase dnsrel end
sleep 1

log "glibc getaddrinfo + getent in a private mount namespace per resolver"
phase glibc start
: > "$OUT/glibc.txt"
for r in ordered:127.0.0.30 reordering:127.0.0.31 coredns:127.0.0.32 unbound:127.0.0.33; do
  for n in $NAMES; do
    echo "### ${r%%:*} ${r#*:} $n" >> "$OUT/glibc.txt"
    "$LAB/cname/in-ns.sh" "${r#*:}" "$WORK" "$WORK/gai" "$n" >> "$OUT/glibc.txt" 2>&1 || echo "exit $?" >> "$OUT/glibc.txt"
    if [ -x "$WORK/gai-musl" ]; then
      "$LAB/cname/in-ns.sh" "${r#*:}" "$WORK" "$WORK/gai-musl" "$n" | sed 's/^/musl /' >> "$OUT/glibc.txt" 2>&1 || echo "musl exit $?" >> "$OUT/glibc.txt"
    fi
    "$LAB/cname/in-ns.sh" "${r#*:}" "$WORK" "$WORK/gai-go" "$n" | sed 's/^/go /' >> "$OUT/glibc.txt" 2>&1 || echo "go exit $?" >> "$OUT/glibc.txt"
    "$LAB/cname/in-ns.sh" "${r#*:}" "$WORK" getent ahostsv4 "$n" | awk '{print "getent " $0}' >> "$OUT/glibc.txt" 2>&1 || echo "getent exit $?" >> "$OUT/glibc.txt"
  done
done
phase glibc end
cp "$WORK/gai" "$OUT/gai"; [ -x "$WORK/gai-musl" ] && cp "$WORK/gai-musl" "$OUT/gai-musl"

if [ -n "${BLACKBOX:-}" ]; then
  log "blackbox_exporter: same names, each resolver"
  phase blackbox start
  { echo "modules:"; for n in $NAMES; do
      printf '  dns_%s:\n    prober: dns\n    timeout: 3s\n    dns: {query_name: "%s", query_type: A, transport_protocol: udp, preferred_ip_protocol: ip4, ip_protocol_fallback: false}\n' "${n%%.*}" "$n"
    done; } > "$WORK/blackbox.yml"
  "$BLACKBOX" --config.file="$WORK/blackbox.yml" --web.listen-address=127.0.0.1:9115 >"$WORK/blackbox.log" 2>&1 & pids+=($!); BBE=$!
  sleep 1.5
  : > "$OUT/blackbox.txt"
  for r in ordered:127.0.0.30 reordering:127.0.0.31 coredns:127.0.0.32 unbound:127.0.0.33; do
    for n in $NAMES; do
      echo "### ${r%%:*} $n" >> "$OUT/blackbox.txt"
      curl -s "http://127.0.0.1:9115/probe?module=dns_${n%%.*}&target=${r#*:}:53" | grep -E '^probe_(success|dns_answer_rrs) ' >> "$OUT/blackbox.txt"
    done
  done
  kill "$BBE"; wait "$BBE" 2>/dev/null || true
  phase blackbox end
fi

if [ -n "${RESPDIFF:-}" ]; then
  log "respdiff: ordered (reference) vs coredns and unbound (targets)"
  phase respdiff start
  PY="$RESPDIFF/.venv/bin/python"
  for tgt in coredns:127.0.0.32 unbound:127.0.0.33; do
    RD="$WORK/respdiff-${tgt%%:*}"; mkdir -p "$RD"
    cat > "$RD/respdiff.cfg" <<CFG
[sendrecv]
timeout = 3
jobs = 1
time_delay_min = 0
time_delay_max = 0
max_timeouts = 10
[servers]
names = ordered, ${tgt%%:*}
[ordered]
ip = 127.0.0.30
port = 53
transport = udp
[${tgt%%:*}]
ip = ${tgt#*:}
port = 53
transport = udp
[diff]
target = ${tgt%%:*}
criteria = opcode, rcode, question, answertypes, answer
[report]
field_weights = timeout, malformed, opcode, question, rcode, flags, answertypes, answerrrsigs, answer, authority, additional, edns, nsid
CFG
    for n in $NAMES; do echo "$n A"; done | "$PY" "$RESPDIFF/qprep.py" "$RD/env"
    "$PY" "$RESPDIFF/orchestrator.py" -c "$RD/respdiff.cfg" "$RD/env"
    "$PY" "$RESPDIFF/msgdiff.py" -c "$RD/respdiff.cfg" "$RD/env"
    "$PY" "$RESPDIFF/diffsum.py" -c "$RD/respdiff.cfg" "$RD/env" > "$OUT/respdiff-${tgt%%:*}.txt" 2>&1 || true
    tar -czSf "$OUT/respdiff-${tgt%%:*}-env.tgz" -C "$RD" env && rm -r "$RD/env"
  done
  phase respdiff end
fi
if [ -n "${REA_OUT:-}" ]; then
  log "REA: capture_process_scenario on the glibc client while the lab is up"
  phase rea-process start
  python3 "$LAB/../tools/rea_analyze_cname.py" process "$OUT" "$REA_OUT" > "$WORK/rea-process.out"
  phase rea-process end
fi
sleep 3
kill -INT "$TCPDUMP"; wait "$TCPDUMP" 2>/dev/null || true
if [ -n "${REA_OUT:-}" ]; then
  log "REA: inspect_packet_capture on cname.pcap"
  python3 "$LAB/../tools/rea_analyze_cname.py" pcap "$OUT" "$REA_OUT"
fi
log "done: $OUT"

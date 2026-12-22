#!/usr/bin/env bash
# Real packet loss and delay with tc netem inside a network namespace.
# Usage: netem.sh /path/to/dnsrel
# Needs root, ip(8), tc(8) and the sch_netem kernel module. The Go test runs
# this only when `tc qdisc add ... netem` works; it prints one line per check
# and exits non-zero if a check fails.
set -u
DNSREL="${1:?path to dnsrel}"
NS="dnsrel-netem-$$"
WORK="$(mktemp -d)"
cleanup() { kill $(jobs -p) 2>/dev/null; ip netns del "$NS" 2>/dev/null; rm -rf "$WORK"; }
trap cleanup EXIT
ip netns add "$NS" && ip netns exec "$NS" ip link set lo up || exit 2
cat > "$WORK/f.yaml" <<YAML
zone: corp.example.
start: 2026-12-12T09:00:00Z
queries: [{name: mail.corp.example, type: A}]
resolvers:
  - vantage: auth
    listen: 127.0.0.1:5353
    serial: 1
    records: [{name: mail.corp.example, type: A, ttl: 30, data: 10.10.0.80}]
YAML
ip netns exec "$NS" "$DNSREL" simulate -fixture "$WORK/f.yaml" >"$WORK/sim.log" 2>&1 &
sleep 1
fail=0
probe() { # timeout tries -> prints outcome
  ip netns exec "$NS" "$DNSREL" probe -vantage x -resolver 127.0.0.1:5353 -timeout "$1" -tries "$2" -count 20 -interval 50ms mail.corp.example 2>/dev/null
}
count() { grep -c "\"outcome\":\"$1\"" ; }
# 1. 30% loss on lo (applies to both directions: a round trip survives ~49%)
ip netns exec "$NS" tc qdisc add dev lo root netem loss 30% || exit 2
out=$(probe 300ms 3)
a=$(echo "$out" | count answer); to=$(echo "$out" | count timeout); bad=$(echo "$out" | grep -c '"outcome":"\(nxdomain\|nodata\|servfail\)"')
echo "loss30: answers=$a timeouts=$to wrong=$bad"
[ "$bad" = 0 ] && [ "$a" -ge 10 ] || fail=1
# 2. delay 1500ms each way on lo: a round trip takes 3 s
ip netns exec "$NS" tc qdisc change dev lo root netem delay 750ms
out=$(probe 1s 1); to=$(echo "$out" | count timeout)
echo "delay1.5s-timeout1s: timeouts=$to of 20"
[ "$to" = 20 ] || fail=1
out=$(probe 4s 1); a=$(echo "$out" | count answer)
echo "delay1.5s-timeout4s: answers=$a of 20"
[ "$a" = 20 ] || fail=1
# 3. 100% loss
ip netns exec "$NS" tc qdisc change dev lo root netem loss 100%
out=$(probe 300ms 2); to=$(echo "$out" | count timeout)
echo "loss100: timeouts=$to of 20"
[ "$to" = 20 ] || fail=1
exit $fail

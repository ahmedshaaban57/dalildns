# Adding a real vantage point

A vantage point is a place observations come from: a host on the office LAN, a
laptop on the VPN, a branch office. It's identified only by the name you give
it (`-vantage`), so pick a stable name and use it everywhere: in probe output
and in the policy.

## 1. Run the probe from that place

Build once (`make build`) and copy `bin/dnsrel` to the host. It's a single
static binary with no runtime dependencies.

```sh
# The resolver this machine actually uses (first nameserver in /etc/resolv.conf):
dnsrel probe -vantage vpn -resolver system -names names.txt -out vpn.jsonl

# A specific resolver, several rounds. Use an interval longer than the TTLs
# you care about, so you can see expiry:
dnsrel probe -vantage office -resolver 10.10.0.53:53 -names names.txt \
  -count 6 -interval 60s -out office.jsonl

# On a multi-homed host, pin the source address. Split-horizon servers choose
# the answer by it, and nothing in the response says which view answered:
dnsrel probe -vantage vpn -resolver 10.10.0.53:53 -source 172.16.5.10 -names names.txt
```

`names.txt` has one name per line, optionally followed by a type (`api.corp.example AAAA`). Lines starting with `#` are comments.

Probe both locations over the same window. Observations from two vantages are
paired when they're within `pair_window_seconds` of each other (default 60), so
run the probes at the same times. Cron on both hosts with the same schedule
works fine. Clocks should be NTP-synced: TTL countdown checks assume both
timestamps come from a correct clock.

If the two runs cannot overlap (one laptop, VPN off and then on), run them one
after the other: `dnsrel compare` lines them up and says how far apart they
were, unless the policy file sets `pair_window_seconds`.

## 2. Describe it in the policy

```yaml
vantages:
  branch-cairo:
    description: Cairo branch office, resolver 10.30.0.53
split_horizon:
  - name: intranet.corp.example
    type: A
    reason: Branch users go through the local proxy
    expected:
      office: [10.10.0.0/24]
      vpn: [172.16.0.20]
      branch-cairo: [10.30.0.20]
```

Each split-horizon entry lists the allowed addresses or CIDR prefixes for every
vantage it covers. A vantage missing from an entry counts as a policy
violation for that name, which catches a new location that was forgotten in the
policy.

## 3. Compare

```sh
dnsrel compare -policy policy.yaml office.jsonl vpn.jsonl branch.jsonl
dnsrel compare -policy policy.yaml -format json office.jsonl vpn.jsonl > report.json
```

Every pair of vantages is compared for each name.

## 4. Continuous: an agent at each site, one collector

Instead of copying JSONL files around, run `dnsrel agent` at each site and one
`dnsrel serve` as the collector. Each agent probes its own resolver every
interval and pushes over HTTP(S). The collector compares all sites and serves
the live page and `/metrics`.

```sh
# Collector (central host). Use a long random token; give HTTPS a cert/key,
# or put it behind a TLS reverse proxy.
export DNSREL_INGEST_TOKEN=$(openssl rand -hex 24)
export DNSREL_VIEW_TOKEN=$(openssl rand -hex 24)   # for people and Prometheus
dnsrel serve -listen 0.0.0.0:9553 -policy policy.yaml \
  -allow-vantage office -allow-vantage vpn \
  -tls-cert collector.pem -tls-key collector-key.pem \
  -history /var/lib/dnsrel/history.jsonl

# At the office (any host that uses the office resolver):
DNSREL_TOKEN=<same token> dnsrel agent -vantage office -resolver system \
  -names names.txt -interval 30s -push https://collector.corp.example:9553 [-ca collector-ca.pem]

# On a VPN-connected host:
DNSREL_TOKEN=<same token> dnsrel agent -vantage vpn -resolver system \
  -names names.txt -interval 30s -push https://collector.corp.example:9553
```

Details:
- The collector rejects requests without the bearer token (401), and requests for vantages not in `-allow-vantage` (400). Tokens shorter than 16 characters are refused at startup. Bodies are limited to 8 MiB.
- Agent observations keep their own timestamps and are paired across sites by time (`pair_window_seconds`, default 60 s), so keep agent clocks in sync with NTP.
- If the collector is unreachable, the agent keeps observations (up to 20,000) and delivers them with the next successful push.
- `dnsrel_vantage_last_seen_timestamp_seconds{vantage,source}` tells you when an agent went quiet. Alert on `time() - … > 3 * interval`.
- With `-view-token` (or `$DNSREL_VIEW_TOKEN`) the live page, `/metrics`, `/report*` and `/history.json` need that token: a browser asks for a login (any user name, the token as password), and Prometheus sends it with `authorization: {credentials: <token>}` in the scrape config. `/healthz` stays open; `/ingest` uses the ingest token only, so an agent's token cannot read the reports. Without a view token, `serve` warns at startup when it listens beyond loopback.
- Not done by agents: the immediate cross-site re-ask (`-recheck`). That needs both sites at the same moment, so it only works when the collector probes both resolvers itself.

## Notes for real networks
- **Timeouts:** a timeout is recorded as `timeout`, never as a negative answer. Use `-timeout` to match the path (VPN tunnels can be slow).
- **TCP:** answers with the TC bit set are retried over TCP automatically, and `transport` records which one was used.
- **Stale TTLs:** if your resolvers use a different stale-reply TTL (Unbound `serve-expired-reply-ttl`, BIND `stale-answer-ttl`), add it to `stale_reply_ttls` in the policy.
- **Privacy:** observations hold only names, addresses and timings for the names you list. They contain no client data.

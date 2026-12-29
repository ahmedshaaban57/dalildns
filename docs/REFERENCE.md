# dnsrel reference: classes, commands, monitoring, lab

The short introduction is in the [README](../README.md). This page is the full reference.

`dnsrel` is the first version of a DNS reliability platform for an organization
with office and VPN users. It records structured DNS observations from each
location (vantage point), compares them, and writes an operator-readable report
that puts the evidence behind every finding. Every finding falls into one of
these classes:

- **DECLARED_SPLIT_HORIZON**: the difference is intended, as declared in the policy file.
- **CDN_DIFFERENCE** (OK): a name listed under `cdn` in the policy got different public addresses at two locations. Big sites are served from many places, so that is normal. A private or reserved address for such a name is still reported as UNEXPECTED_DIFFERENCE. The browser page also uses this class for any name whose different addresses all showed a valid certificate for it.
- **BLOCKED_NAME** (LOW; MEDIUM for a name under `cdn`): one location answers with a dead-end address (0.0.0.0, :: or loopback) and the other with a public one, as ad blockers and filters do on purpose.
- **INTERNAL_NAME** (OK, or MEDIUM; browser page only): a server inside the network gives a private address, and a server known to be outside (a public one, or the router or hotspot) does not know the name or gives a public address. MEDIUM when there is a public address and the inside one did not show a valid certificate for the name. `inside` (JSON) names the location inside. On the command line, declare such names under `split_horizon` instead.
- **UNEXPECTED_DIFFERENCE**: different addresses, not declared. The report says whether caching can explain it. On the browser page it is MEDIUM when every address is public and none was shown to be wrong; `not_the_site` (JSON) names the locations whose address showed another site's certificate. When no address could be confirmed or ruled out it is LOW and `unconfirmed` is true.
- **ORDER_ONLY**: the same records in a different order. This isn't a difference; it notes which resolver rotates.
- **RESOLVED_STALE_CACHE_LIKELY**: the locations disagreed, then converged in a way that fits a cache entry expiring.
- **SERVING_STALE**: the locations agree, but a resolver is serving answers past expiry: either it cannot reach its upstream, or it uses optimistic caching. The report says how to tell which. Not reported for Cloudflare, Google, Quad9 and OpenDNS: each has many caches behind one address, so their TTLs prove nothing.
- **OPTIMISTIC_CACHE** (INFO): a resolver answered with an expired copy and a fresh answer followed a moment later, so its upstream is fine (AdGuard Home `cache_optimistic`, Pi-hole's default cache optimizer).
- **OUTCOME_DIFFERENCE**: for example NODATA (NOERROR with an empty answer) at one location and NXDOMAIN at the other.
- **INCONCLUSIVE**: no usable answer on one or both sides (a timeout, or SERVFAIL on both). `check` and the page ask a name without a reply once more with three times the wait, up to 8 names for each server and round; a late reply that agrees with the other side makes the finding LOW and says that the server is slow (`late_ms`). A timeout is never treated as a negative answer, and the finding says how long dnsrel waited ("no reply after 2 tries of 2s each over UDP"). `-tries N` (default 2; 1 = a single attempt) sets the UDP attempts per query on `probe`, `check`, `serve` and `agent`; an answer that needed try 2 is recorded as "answered on try 2", a packet-loss hint, and is still an answer.
- **DNSSEC_FAILURE_LIKELY** (HIGH): one location got SERVFAIL, the other an answer, and re-asking with the CD (checking disabled) bit made the SERVFAIL go away: that server refuses data whose DNSSEC signatures do not check out. Either the domain's DNSSEC is broken, or something on the path tampers with answers. SERVFAIL without that signature is an OUTCOME_DIFFERENCE that says SERVFAIL means "the server tried and failed", never "name does not exist" and never a timeout. `-cd-retry=false` turns the extra query off.
- **INTERMITTENT_DIFFERENCE**: re-asking right after a disagreement reproduced it only some of the time (for example a resolver pool with one bad member). A difference reproduced 0 times becomes RESOLVED_TRANSIENT_DIFFERENCE. A missing reply is not a difference: when every reply that came agrees, the result is MATCH, or INCONCLUSIVE at LOW when some re-asks were lost too. When the question itself was lost and most re-asks differ, the re-asks are compared instead. `check` and `serve` re-ask 3 times by default (`-recheck N`, `0` turns it off).
- **CNAME_ORDER_RISK**: same data, but a resolver puts a CNAME after the records it points to, so glibc `getaddrinfo` gets no address (the 1.1.1.1 failure of 8 Jan 2026).
- **NXDOMAIN_REWRITING** (HIGH): one resolver returned an address for a random name that cannot exist (an ISP or router "DNS assist" / error redirect). Found by the missing-name check: `check`, `serve` and `agent` ask every resolver for `dnsrel-nx-<random>.<zone>` once per round (`-nx-probe=false` turns it off; `-nx-zone` picks the zone, default `com`, where ISP rewriting happens, so the resolver may look that name up on the real internet; labs pass their own zone; `probe` has `-nx-probe`, off by default). It is about one location, so the finding names a single vantage.
- **MISSING_NAME_NO_ANSWER** (MEDIUM): a resolver answers real names but mostly gives no usable reply for names that do not exist, so apps wait for the full timeout (no reply, or one that takes seconds) or see a DNS failure instead of "not found" (an error reply such as SERVFAIL). The finding says which: after a timeout one more made-up name is asked with three times the wait, so a slow server is told from a silent one (`late_ms`). Each vantage's line in the report shows `missing-name check: OK` when it answers NXDOMAIN correctly.
- **EDNS_DROPPED** (LOW): a location only got answers when dnsrel left out EDNS (a modern DNS extension): after every UDP try with EDNS timed out, one plain-DNS query was answered. An old router or firewall on the path drops EDNS queries; modern apps may time out. The EDNS question is then asked once more: a reply (`edns_answered`), or an EDNS reply to any other question from that location, means that packets were lost, and nothing is reported. The plain answer is compared like any other answer; the finding is about the one vantage and its cost is one or two extra queries only when a query would otherwise have timed out.
- **SPLIT_HORIZON_POLICY_VIOLATION** and **MATCH** cover the remaining cases.

With many vantages one bad resolver shows up in many pairwise findings. Each
report therefore has a **BY LOCATION** section that names the location whose
own resolver causes them (sends the CNAME last, flaps, serves expired answers)
and lists the findings it explains.

Everything runs offline. The demo uses simulated resolvers and the reference
lab uses real CoreDNS and Unbound, all on 127.0.0.0/8. Nothing contacts public
DNS.

## Fastest way to see it work

```sh
go run ./cmd/dnsrel demo        # or: make demo
```

This starts two simulated caching resolvers ("office" and "vpn") on
127.0.0.1, probes them over real UDP across four rounds on a simulated clock,
and prints the report. It also writes `out/observations.jsonl`, `out/report.txt`
and `out/report.json`. A sample is in [sample/demo-report.txt](sample/demo-report.txt).

Requirements: Go 1.26 or newer. Modules come from proxy.golang.org on first build.

**On Windows, without Go:** `scripts/build-windows.sh` makes
`dist/dnsrel-windows.zip` with `dnsrel.exe`, `START_DNSREL.bat` (opens the
GUI in the browser; double-clicking `dnsrel.exe` does the same) and the
read-me files. On Windows `-resolver system` picks the first DNS server of
the connected adapter with the lowest metric, which is the VPN adapter while
a VPN is up.

## Commands

```sh
make build                  # bin/dnsrel
make test                   # unit + acceptance tests (no network, no root)
make demo                   # offline demo (milestone 1)

dnsrel probe   -vantage vpn -resolver 10.10.0.53:53 -names names.txt -count 6 -interval 60s -out vpn.jsonl
dnsrel compare -policy policy.yaml office.jsonl vpn.jsonl          # text report
dnsrel compare -policy policy.yaml -format json office.jsonl vpn.jsonl
dnsrel check   -policy policy.yaml -vantage office=10.10.0.53:53 -vantage vpn=172.16.0.53:53 -names names.txt
dnsrel serve   -policy policy.yaml -vantage office=10.10.0.53:53 -vantage vpn=172.16.0.53:53 -names names.txt \
               -listen 127.0.0.1:9553 -interval 30s -window 10m
dnsrel agent   -vantage vpn -resolver system -names names.txt -push https://collector:9553   # token in $DNSREL_TOKEN
dnsrel simulate -fixture fixtures/demo.yaml   # keep the simulators running, for dig
```

A resolver can also be an encrypted one: DNS over HTTPS, written as
`-vantage enc=https://1.1.1.1/dns-query`, or DNS over TLS, written as
`-vantage enc=tls://9.9.9.9` (port 853, or `tls://9.9.9.9:8853`). The certificate must
be valid for that address or name. Neither can be combined with `@SOURCE`; there is no
fallback to plain DNS. DNS over HTTPS uses the HTTPS proxy of the environment when there is one.

Per-vantage probe settings go in the policy file:

```yaml
vantages:
  office: {description: Office LAN resolver, edns_udp_size: 4096}  # fragments pass on the LAN
  vpn:    {description: VPN resolver}                             # default 1232, safe through tunnels
```

`edns_udp_size` is 0 (default 1232), 512..65535, or -1 (no EDNS). For a single
`dnsrel probe`, use `-edns`.

### Runs taken one after the other (VPN off, then VPN on)

`check` and `serve` only compare answers taken within `pair_window_seconds`
of each other (default 60). `compare` also accepts runs that are further
apart: when two locations have no answers of a name within the window, it
lines up their latest answers and says how far apart they were. A
`pair_window_seconds` written in the policy file is a strict limit and turns
this off. A name that could not be compared is listed under WARNINGS and in
`not_compared` (JSON), and such a report never says "Nothing needs attention".

Answers are compared by where they lead: a resolver that leaves the CNAME
(alias) out, as some home routers do from their cache, gives the same answer
as one that sends the whole chain.

### Sites far apart: `dnsrel agent` + a collector

Run `dnsrel agent` at each site and `dnsrel serve -ingest-token …` centrally.
Agents push over HTTPS with a bearer token, and the collector compares the
sites. See [docs/adding-a-vantage-point.md](adding-a-vantage-point.md#4-continuous-an-agent-at-each-site-one-collector).

### Live monitoring: `dnsrel serve`

`serve` probes every vantage each interval, keeps a sliding window of
observations, re-runs the comparison and serves:

| Endpoint | What |
|---|---|
| `/` | Live page (refreshes every 15 s): findings table and full report |
| `/metrics` | Prometheus text format, see below |
| `/report`, `/report.json` | The current report |
| `/healthz` | 503 until the first round completes |
| (all of the above) | With `-view-token T` / `$DNSREL_VIEW_TOKEN`: need `Authorization: Bearer T`, or in a browser any user name and `T` as password. `/healthz` stays open |
| `/history.json` | With `-history FILE`: open and resolved episodes (first seen, last seen, classes) |

Metrics: `dnsrel_finding{qname,qtype,vantage_a,vantage_b,class,severity}`
(value 4 HIGH … 0 OK), `dnsrel_findings{class}`, `dnsrel_worst_severity`
(alert on `>= 3`), and per vantage and name `dnsrel_probe_success`,
`dnsrel_probe_answers`, `dnsrel_probe_udp_truncated`, `dnsrel_probe_cname_order_risk`,
`dnsrel_probe_min_ttl_seconds` and `dnsrel_probe_duration_seconds`.
`dnsrel_probe_success` is 1 only for a definitive answer (data, NODATA or
NXDOMAIN), and a truncated UDP answer counts only after the TCP retry got the
full set. blackbox_exporter 0.30.0 reports `probe_success 1` with 29 or 0 of
100 records (REA F7 and F9).

### When did it start? `-history FILE`

With `serve -history /var/lib/dnsrel/history.jsonl`, each problem finding
(LOW or worse) opens an episode the first time it is reported, logs a
change of class (for example UNEXPECTED_DIFFERENCE then
INTERMITTENT_DIFFERENCE), and closes on the first report without it. Each
of these is one JSON line appended to the file; a restart replays the file,
so an open episode keeps its original start time. The live page gets a
"Since" column and a "Recently resolved" table, `/metrics` gets
`dnsrel_finding_first_seen_timestamp_seconds{qname,qtype,vantage_a,vantage_b}`,
and `dnsrel history FILE` prints the episodes offline. An episode ends when
the disagreeing observations leave the `-window`, so its end is up to one
window late; "last seen" is the last report that still had it. Downtime of
`serve` is not a gap: if the difference is still there after a restart,
the episode simply continues.

Example Prometheus alert:

```yaml
- alert: DNSLocationsDisagree
  expr: dnsrel_worst_severity >= 4
  for: 5m
  annotations:
    summary: "Office and VPN resolve a name differently and policy does not allow it; see http://dnsrel:9553/"
```

## Reference lab (real upstream resolvers) and REA

```sh
scripts/fetch-upstream.sh   # CoreDNS 1.15.0 (sha256-verified), unbound/tcpdump/tshark (apt), REA 7.2.0 (npm ci)
make lab                    # ~80 s: CoreDNS split-horizon authority + CoreDNS and Unbound caches, captured
make rea-verify             # REA: tools/list + search_guidance (read-only)
make rea-analyze            # REA analyses the committed capture and binaries -> docs/evidence/rea/findings.json
make lab-report             # dnsrel reports on the committed lab run
make serve-lab              # live: lab + dnsrel serve on http://127.0.0.1:9553/ (+ blackbox_exporter side by side)
make tools-compare          # same task with dnsrel, respdiff and blackbox_exporter under one capture
make rea-analyze-tools      # REA on that capture (F7, F8)
make rea-analyze-serve      # REA on the live-monitoring capture (F9)
make recheck-lab            # re-ask lab: stable / intermittent / one-off differences through respdiff (diffrepro) and dnsrel, REA F12
make cname-lab              # CNAME-order lab: CoreDNS/Unbound behind a reordering upstream, real glibc client, REA F10/F11
make resolvers-lab          # Pi-hole FTL, AdGuard Home, systemd-resolved, Knot Resolver, BIND behind the same upstreams (root)
make rea-analyze-resolvers  # REA on that capture and the five binaries (F17-F19)
scripts/verify.sh           # everything above that needs no root: REA install + calls, tests, demo, REA re-analysis
```

`lab/run-lab.sh` needs root (tcpdump on `lo`). The committed run in
`docs/evidence/lab-run/` (packet capture, probe output, configs, logs) is what the
acceptance tests use, so `make test` needs neither root nor the upstream
binaries. What REA showed about CoreDNS and Unbound, and how each finding
changed dnsrel, is in [rea-findings.md](rea-findings.md).

## Files

| Path | What |
|---|---|
| `internal/probe` | Observation format (JSONL), DNS client, normalisation |
| `internal/compare` | Pairing, classification, TTL timeline analysis, text/JSON report |
| `internal/policy` | Policy file: split-horizon declarations, tolerances, stale-reply TTLs |
| `internal/sim`, `internal/demo` | Deterministic resolver simulators on a fake clock |
| `internal/serve` | Continuous monitor and collector: sliding window, `/ingest`, Prometheus metrics, live page |
| `internal/history` | Finding episodes (first seen, class changes, resolved) in an append-only JSONL file |
| `internal/agent` | Remote-site agent: probe, push with token, backlog while the collector is down |
| `internal/recheck` | Round + immediate re-asks of disagreeing names |
| `internal/acceptance` | Demo scenario test + REA-agreement tests (F1–F9) on the committed runs |
| `fixtures/demo.yaml`, `fixtures/policy.yaml` | Offline scenario and its policy |
| `lab/` | Reference lab configs and runner |
| `tools/rea/`, `tools/rea_mcp.py`, `tools/rea_analyze_*.py` | Pinned REA install, stdio MCP client, analyses of the lab, three-tool and live runs |
| `docs/evidence/` | Lab, three-tool and live-monitoring runs (captures, outputs) and saved REA results |
| `docs/` | Adding a vantage point, cache vs config, REA findings, decisions, dependencies |

## Observation format

One JSON object per line:

```json
{"schema":1,"observed_at":"2026-12-12T09:00:00Z","vantage":"vpn","resolver":"127.0.0.1:5310",
 "source":"172.16.5.10","qname":"wiki.corp.example.","qtype":"A","outcome":"answer","rcode":"NOERROR",
 "answers":[{"name":"wiki.corp.example.","type":"A","ttl":200,"data":"10.10.0.50"}],
 "authority_soa":null,"latency_ms":0.4,"transport":"udp","round":1}
```

`outcome` is one of `answer`, `nodata`, `nxdomain`, `servfail`, `refused`,
`timeout` or `error`. `answers` keeps the order the resolver sent; comparison
normalises it. `ttl` is the remaining TTL as reported at `observed_at`.
`authority_soa` (zone, serial, minimum) is recorded for negative answers.

See also [docs/adding-a-vantage-point.md](adding-a-vantage-point.md) and
[cache-vs-config.md](cache-vs-config.md).

## Licenses and attribution
dnsrel uses `github.com/miekg/dns` (BSD-3-Clause) and `gopkg.in/yaml.v3`
(MIT / Apache-2.0). REA (`rea-agents`, MIT) is a development tool installed
under `tools/rea`; it isn't redistributed. CoreDNS (Apache-2.0) and Unbound
(BSD-3-Clause) are run in the lab and observed, not linked or redistributed;
no upstream code is copied into dnsrel.

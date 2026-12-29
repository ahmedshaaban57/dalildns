# Hard tests report (phase 3)

Date: 2026-12-20, root in a Linux container.
Product code (`cmd/`, `internal/`) is unchanged; failing cases are real product behaviour and are inputs for phase 4.

## Tools

go 1.24 (`/usr/local/go/bin/go`), CoreDNS 1.15.0 (`tools/bin/coredns`), unbound 1.19.2, BIND named 9.18.39 (+ dnssec-keygen/-signzone),
pdns_recursor 4.9.3, dnsmasq 2.91, dig 9.18.39, kdig 3.3.4, tc/ip (netns works, sch_netem missing).

## Commands

```
make hard                                   # = mkdir -p out/hard; go test -tags hard ./tests/hard/ -v -count=1 -timeout 30m | tee out/hard/hard.log
go test -tags hard ./tests/hard/ -v -count=1 2>&1 | tee out/hard/hard.log
go test -tags hard ./tests/hard/ -run '^$' -fuzz '^FuzzFromMsg$'    -fuzztime 60s
go test -tags hard ./tests/hard/ -run '^$' -fuzz '^FuzzReadJSONL$'  -fuzztime 60s
go test -tags hard ./tests/hard/ -run '^$' -fuzz '^FuzzPolicyParse$' -fuzztime 60s
go test ./...                               # unchanged, still passes (cmd/dnsrel 13 s, rest cached/fast)
```

Full hard suite wall time: 75 s (limit was 10 min). Fuzz: 3 x 60 s extra.

## Summary

| Area | Cases | Passed | Failed | Skipped (WAITING) |
|---|---|---|---|---|
| H1 known-answer lab (real resolvers) | 14 | 13 | 1 (BUG-1) | 0 |
| H2 dig/kdig oracle | runs inside 12 H1/H4 cases, 36 comparisons per tool | 36 / 36 | 0 | 0 |
| H3 public resolvers, Tranco 100 | 1 | 0 | 0 | 1 |
| H4 loss and delay | 6 | 5 | 0 | 1 (netem) |
| H5 hostile server: `Prober.Query` | 14 | 9 | 5 (BUG-2, BUG-3, BUG-4) | 0 |
| H5 hostile server: `dnsrel check` | 14 | 9 | 5 (same bugs) | 0 |
| H5 fuzz seed corpora (as tests) | 3 | 3 | 0 | 0 |
| **Total** | **52** | **39** | **11** | **2** |

Cases = test functions, plus subtests for H5 (one per hostile behaviour).
Controls: every H1 run that has a faulty name also asserts a healthy control name (MATCH/OK) in the same run.

### H1 cases

| Case | Result | Label asserted |
|---|---|---|
| split horizon declared (CoreDNS views, `@source`) | pass | DECLARED_SPLIT_HORIZON; control MATCH |
| split horizon undeclared | pass | UNEXPECTED_DIFFERENCE HIGH; control MATCH |
| stale cache (Unbound vs fresh Unbound, record changed) | pass | RESOLVED_STALE_CACHE_LIKELY LOW |
| serve-stale (Unbound serve-expired, auth stopped, 6 s after last fresh answer) | pass | SERVING_STALE LOW |
| serve-stale, first stale answer 1.5 s after expiry | **FAIL** | got MATCH, want SERVING_STALE (BUG-1) |
| NXDOMAIN rewriting (pdns_recursor Lua `nxdomain` hook, `-nx-zone corp.example`) | pass | NXDOMAIN_REWRITING HIGH on the rewriting vantage only |
| missing names dropped (pdns_recursor Lua `postresolve` DROP) | pass | MISSING_NAME_NO_ANSWER MEDIUM |
| SERVFAIL (Unbound forwarding to a dead upstream vs healthy) | pass | OUTCOME_DIFFERENCE MEDIUM, summary says SERVFAIL |
| timeout, silent UDP socket | pass | INCONCLUSIVE MEDIUM, text has "2 tries" and "500ms" |
| timeout, nothing listening | pass | INCONCLUSIVE MEDIUM; see note 1 |
| CNAME order (CoreDNS forward of a CNAME-last sim vs Unbound) | pass | CNAME_ORDER_RISK HIGH naming coredns |
| truncation + TCP (120-record A set via CoreDNS and Unbound) | pass | answer 120/120, `udp_truncated`, transport tcp, MATCH/ORDER_ONLY |
| DNSSEC failure (BIND serving expired signatures; Unbound validating) | pass | DNSSEC_FAILURE_LIKELY HIGH, evidence servfail + CD=1 answer; control zone MATCH |
| dnsmasq forwarder control | pass | MATCH / ORDER_ONLY, no NX findings |

### H2 oracle (dig and kdig)

For each case above the observation file written by `-out` is re-queried against the same server and source address with
`dig +tries=2 +time=2 +bufsize=1232` and `kdig +retry=1 +timeout=2 +bufsize=1232`. Compared: outcome, rcode, answer set (sorted, TTL ignored), UDP/TCP transport.
Identical rounds are collapsed before comparing (one comparison per distinct vantage, name, outcome and answer set).

| | dig | kdig |
|---|---|---|
| distinct observations compared | 36 | 36 |
| mismatches | 0 | 0 |

Cases with the oracle: 12 (11 H1 + H4 router). Not compared: 18 observations of names whose answer legitimately changes (stale-cache `wiki`, the two serve-stale cases),
136 observation lines in recheck or nx-probe mode. Truncated answers were compared too (both tools retry over TCP and report TCP, as dnsrel did).
Details are in `out/hard/oracle.json` (written by the run, not committed).

### H4 notes

- 30% loss each way (seeded fault proxy), `-tries 3`, 30 names: 28 or 29 answered per run (about 12 on a later try), 1-2 timeouts. No timeout carried data, no outcome other than answer/timeout, every answer had the right address, the text report shows "answered on try N", no false difference class.
- `-tries 1`: 24 of 30 answered, 6 timeouts.
- 100% UDP loss with TCP open: timeout over UDP although `dig +tcp` answers through the same proxy. **dnsrel does not fall back to TCP on timeout** (asserted, documented, not treated as a bug by this suite).
- delay 1.5 s: timeout 1 s -> timeout; timeout 3 s -> answer.
- Router that drops only NXDOMAIN replies -> MISSING_NAME_NO_ANSWER MEDIUM on the router, control MATCH.

### H5 fuzzing (60 s each, no crashers)

| Target | Executions | New interesting inputs | Crashers |
|---|---|---|---|
| FuzzFromMsg | 1,529,727 | 417 | 0 |
| FuzzReadJSONL | 1,933,614 | 253 | 0 |
| FuzzPolicyParse | 261,093 | 237 | 0 |

## Product bugs found (for phase 4)

**BUG-1: stale serving is missed when the first stale answer comes within the TTL tolerance of expiry.**
Test: `TestH1_ServeStaleJustAfterExpiry`. Two Unbound (serve-expired) resolvers, record TTL 3, upstream stopped. Observations: ttl 3, ttl 2 at +1 s, then ttl 30 at +4.5 s (expiry was 1.5 s before). Report: MATCH, expected SERVING_STALE.
Root cause: `internal/compare/temporal.go` `analyseVantage`: the stale-signature case (line 180) requires `expected < -tolS` (more than 2 s past expiry). At 1.5 s past expiry it is skipped, the "ambiguous" case needs `abs(expected) > tolS` too, and the step falls into `case expected <= 0` (line 207), which records a "re-fetch" although TTL 30 is larger than the published TTL 3 (`nt > cur.maxTTL`), which the code's own comment calls definite stale serving. With a 6 s pause the same scenario passes.
Repro: `go test -tags hard ./tests/hard/ -run TestH1_ServeStaleJustAfterExpiry -v`.

**BUG-2: replies that are not complete, well-formed messages are accepted as answers.**
Failing subtests: `header-only` (12-byte reply that claims 1 question and 1 answer, recorded as NODATA with empty `error`), `answer-count-larger-than-present` (header says 5 answers, 1 present: recorded as an answer), `garbage-after-message` (valid reply plus 8 trailing bytes: recorded as an answer). 
Root cause: `internal/probe/client.go` `Query` passes whatever `miekg/dns` `Unpack` accepts straight into `FromMsg` (line 156). miekg tolerates truncated sections and trailing bytes, and `Query` never compares the section counts or the consumed length with the datagram. 
Repro: `go test -tags hard ./tests/hard/ -run 'TestH5_HostileServerProberQuery/(header-only|answer-count|garbage)' -v`.

**BUG-3: a reply with QR=0 (a query, not a response) is accepted as an answer.**
Subtest `qr-is-0`. Root cause: `Query` only relies on miekg's ID check; `in.Response` is never tested before `FromMsg` (client.go:156). Repro: `... -run 'TestH5_HostileServerProberQuery/qr-is-0'`.

**BUG-4: a reply whose question section names a different name is accepted, and its records are recorded for the asked name.**
Subtest `wrong-question-name` (reply for `other.example.` with 10.9.9.9 recorded as the answer for `victim.corp.example.`, and `check` then reports the data as a real vantage difference). Root cause: same place; `in.Question` is not compared with `m.Question`. Repro: `... -run 'TestH5_HostileServerProberQuery/wrong-question-name'`.

Other hostile replies behave correctly (error or timeout within 1 s, readable `error` text, exit status 0, INCONCLUSIVE line in the report): empty packet, 2-byte packet, wrong message ID (timeout), compression pointer loop, pointer past end, rdlength past end, A with 3-byte rdata, TC then TCP length 65535 with short body, TC with TCP closed.

## Notes (behaviour recorded, not failures)

1. "Nothing listening" on loopback is not silence: the kernel returns ICMP port unreachable and the observation is `error: ... connection refused`, still INCONCLUSIVE, but the text cannot say "N tries of T"; the silent-socket case covers the tries/timeout wording.
2. Unbound loaded with the default `subnetcache` module does not serve stale; the lab config uses `module-config: "iterator"` (as the existing labs do) and `serve-expired-client-timeout: 0`.
3. A DNSKEY RRset with expired signatures makes Unbound treat the zone as insecure (answers returned, no SERVFAIL). The DNSSEC case therefore signs everything with expired signatures except the DNSKEY RRSIG (spliced from a fresh signing), which is what a real "signatures expired on the data" outage looks like to a validator.
4. BIND only listens on addresses present on an interface, so the BIND case uses 127.0.0.1 with a per-test port; all other servers use unique `127.40.N.x:5353` addresses.

## Not run, and why

| Test | Reason |
|---|---|
| `TestH3_PublicResolversTranco100` | `t.Skip("WAITING: public DNS is intercepted in this machine; runs in CI on a schedule")`. The test checks the network first (NXDOMAIN for a bogus name, example.com has an address from 1.1.1.1, 8.8.8.8, 9.9.9.9); here every name is NXDOMAIN. The Tranco list would also be a download (WAITING FOR DOWNLOAD: set `DNSREL_TRANCO=/path/top-1m.csv` or let the test fetch tranco-list.eu in CI). |
| `TestH4_NetemRealQdisc` | `t.Skip("WAITING: kernel has no sch_netem here ...")`. Netns works; `tc qdisc add dev lo root netem` fails with "Specified qdisc kind is unknown". `tests/hard/netem.sh` (loss 30%, delay 1.5 s vs timeouts, loss 100%) is written but has never been executed. |
| LAPTOP.md steps | Not run tonight (needs the laptop, a real router and VPN). |

Not in the plan's table and not built: BIND `view` split horizon (CoreDNS views cover the case), pdns_recursor as a second SERVFAIL source.

## Files

`tests/hard/`: `lab.go` (process, report, dnsrel helpers), `resolvers.go` (CoreDNS auth, Unbound, pdns, dnsmasq, sim starters), `oracle.go` (dig/kdig),
`faultproxy.go`, `hostile.go`, `lab_test.go`, `dnssec_test.go`, `loss_test.go`, `hostile_test.go`, `fuzz_test.go`, `public_test.go`, `main_test.go`, `netem.sh`, `LAPTOP.md`.

## After phase 4 fixes (re-run of the whole hard suite)

Command: `go test -tags hard ./tests/hard/ -v -count=1 -timeout 30m`, 74 s.

| Area | Cases | Passed | Failed | Skipped (WAITING) |
|---|---|---|---|---|
| H1 known-answer lab | 14 | 14 | 0 | 0 |
| H2 dig/kdig oracle | 36 comparisons per tool | 36 / 36 | 0 | 0 |
| H3 public resolvers, Tranco 100 | 1 | 0 | 0 | 1 |
| H4 loss and delay | 6 | 5 | 0 | 1 (netem) |
| H5 hostile server: `Prober.Query` | 14 | 14 | 0 | 0 |
| H5 hostile server: `dnsrel check` | 14 | 14 | 0 | 0 |
| H5 fuzz seed corpora | 3 | 3 | 0 | 0 |
| **Total** | **52** | **50** | **0** | **2** |

| Bug | Fix | Regression tests (normal suite) |
|---|---|---|
| BUG-1 stale TTL just after expiry | `internal/compare/temporal.go`: a stale-reply TTL above anything handed out fresh, at or near expiry, is stale serving even inside the tolerance | `TestStaleTTLJustAfterExpiryInsideTolerance`, `TestRefetchAtExpiryIsNotStale` |
| BUG-2/3/4 incomplete, padded, QR=0 or wrong-question replies | `internal/probe/exchange.go`: the probe keeps the raw reply and checks QR, the question, the section counts and trailing bytes; a bad reply is an `error` observation with a plain reason ("bad reply from X: it answers a different question ...") | `TestCheckReply` (7 cases) |

BUG-2, BUG-3 and BUG-4 share one root cause (the reply was believed without
checks) and one fix, so they are one PR. Still WAITING: H3 (public DNS is
intercepted here; runs in CI) and real netem (no sch_netem in this kernel; runs in CI).

## GitHub Actions run (ubuntu-24.04), 21 Dec 2026

Workflow `ci`, job `hard`, before the first pre-release. Same suite, installed from Ubuntu packages plus CoreDNS 1.15.0, as
root, AppArmor profiles unloaded for the test daemons.

| Area | Cases | Passed | Failed | Skipped |
|---|---|---|---|---|
| H1 known-answer lab | 14 | 14 | 0 | 0 |
| H2 dig/kdig oracle | 36 comparisons per tool | 36 / 36 | 0 | 0 |
| H4 loss and delay, **including real `tc netem`** | 6 | 6 | 0 | 0 |
| H5 hostile replies (probe and check) | 28 | 28 | 0 | 0 |
| H5 fuzz seed corpora | 3 | 3 | 0 | 0 |
| H3 public resolvers | not in this job (weekly `hard-scheduled` workflow; it can only be started once the workflow is on the default branch) | | | |

Real netem inside a network namespace: 30% loss -> 18 answers, 2 timeouts,
**0 wrong answers**; 1.5 s delay with 1 s timeout -> 20/20 timeouts; with 4 s
timeout -> 20/20 answers; 100% loss -> 20/20 timeouts.

The first CI run found **BUG-5**: when the UDP reply had TC set and the TCP
retry hit a closed connection, the error was a bare "EOF". Fixed on the
phase 7 branch: "the UDP reply was cut short (TC bit) and the retry over TCP
failed: EOF". It also showed that the CI step hid failures (no `pipefail`)
and that AppArmor stopped Unbound, BIND and PowerDNS from reading temp-dir
configs; both fixed in the workflow.

A later CI run made `TestH1_StaleCache` fail once (RESOLVED_TRANSIENT_DIFFERENCE
instead of RESOLVED_STALE_CACHE_LIKELY). Two causes, both fixed on the phase 7
branch:
- Harness: the test started probing before CoreDNS had reloaded the changed
  zone, so the timing changed from run to run. `Auth.Set` now waits until the
  new SOA serial is served.
- **BUG-6** (product): with that timing made exact, the stale copy was last
  seen with TTL 0, exactly at its expiry (3, 1, 0, then the new data with TTL 6).
  `staleVerdict` required the last fresh sighting to be strictly before
  expiry, so this textbook stale-cache sequence came out as transient. Fixed
  (at or before expiry); regression test `TestStaleCacheLastSeenWithTTLZero`.
  The stale and serve-stale hard cases then passed 3 of 3 runs in a row.

## Extra oracles: Technitium DNS Server and DNSViz (21 Dec 2026)

Both tools are used by the tests only; see `docs/DECISIONS.md`.

- **Technitium DNS Server 15.6.2** runs from its official Docker image,
  unpacked by `tools/fetch_technitium.sh` (stdlib, every layer SHA-256
  checked) and started in a chroot inside a private mount namespace, set up
  through its HTTP API (`tests/hard/technitium.go`).
- **DNSViz 0.11.2** (`tools/fetch_dnsviz.sh`, PyPI) checks DNSSEC signatures
  by itself, with no validating resolver in between (`tests/hard/dnsviz.go`).

| Case | What is set up | dnsrel must say | Result |
|---|---|---|---|
| `TestH1_TechnitiumControl` | Technitium forwards to the lab zone | MATCH / ORDER_ONLY, no missing-name finding, dig/kdig agree | pass |
| `TestH1_TechnitiumServeStale` | upstream stopped after TTL 3 expired; Technitium serve-stale (answer TTL 30) next to Unbound serve-expired | SERVING_STALE (LOW) | pass |
| `TestH1_TechnitiumBlockedName` | Technitium blocks `ads.corp.example` (blocking type NXDOMAIN), Unbound returns the real address | OUTCOME_DIFFERENCE (MEDIUM or HIGH), the unblocked name MATCH | pass (MEDIUM) |
| `TestH1_TechnitiumValidationFailure` | Technitium with DNSSEC validation on, forwarding an unsigned zone whose parents it cannot reach | DNSSEC_FAILURE_LIKELY (HIGH) on technitium (SERVFAIL, CD=1 answers) | pass |
| DNSViz in `TestH1_DNSSECFailure` | `dnsviz probe` + `dnsviz grok` on the BIND zones | bad zone's answer RRSIG EXPIRED, good zone VALID, agreeing with dnsrel's DNSSEC_FAILURE_LIKELY / MATCH | pass (`[EXPIRED]` / `[VALID]`) |

The fourth case was not planned: the first run of the other three gave
DNSSEC_FAILURE_LIKELY on every Technitium answer. Root cause: Technitium
validates DNSSEC by default and cannot prove the lab's unsigned zone insecure
(no reachable parents), so it says SERVFAIL, and with CD=1 it answers. That
is what dnsrel reported, so it was a correct verdict, not a product bug. The
lab now turns validation off for the other cases and keeps this one as its
own known-answer test. Other Technitium defaults the lab changes:
`cacheMinimumRecordTtl` 10 -> 0 (it would stretch the 3 s test TTLs).

Whole hard suite, this branch, `make hard` in the cloud machine, 135 s:

| Area | Cases | Passed | Failed | Skipped (WAITING) |
|---|---|---|---|---|
| H1 known-answer lab (incl. 4 Technitium) | 18 | 18 | 0 | 0 |
| H2 dig/kdig oracle | 46 comparisons per tool | 46 / 46 | 0 | 0 |
| DNSViz DNSSEC oracle | 2 signature checks | 2 / 2 | 0 | 0 |
| H3 public resolvers, Tranco 100 | 1 | 0 | 0 | 1 (DNS intercepted here) |
| H4 loss and delay | 6 | 5 | 0 | 1 (no netem here; passes in CI) |
| H5 hostile server (probe and check) | 28 | 28 | 0 | 0 |
| H5 fuzz seed corpora | 3 | 3 | 0 | 0 |
| **Total** | **56** | **54** | **0** | **2** |

Normal suite on the same branch: `go test ./...` 162 top-level tests pass, 0 fail.

## Re-run on 22 December 2026 (new page, stale-answer fix)

`go test -tags hard ./tests/hard/ -run TestH` in the cloud container: 53 tests
and subtests passed, 0 failed, 2 not run (public resolvers: this machine's DNS is
intercepted; real `tc netem`: the kernel module is missing). dig and kdig agreed
with every one of the 46 answers compared. The long fuzz runs were not repeated.

## Re-run on 28 December 2026 (updated libraries, final version)

`make hard` in the cloud container, 138 s: 28 top-level tests passed (81 with their
subtests), 0 failed, 2 not run for the same reasons as above. dig and kdig agreed with
every answer compared. Fuzzing, 50 s per target, 4.9 million runs, no failure:

| Target | Runs |
|---|---|
| `FuzzFromMsg`, `FuzzReadJSONL`, `FuzzPolicyParse` (`-tags hard ./tests/hard/`) | 1.41 million, 865,000, 193,000 |
| `FuzzParseHosts`, `FuzzSplitDoT` (`./internal/probe`) | 802,000, 944,000 |
| `FuzzCheckRequest` (`./internal/gui`) | 684,000 |

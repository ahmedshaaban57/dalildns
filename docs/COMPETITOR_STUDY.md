# Competitor study

> **Read [section 8](#8-update-28-december-2026) first.** It is the newest comparison. Sections 1 to 7 are
> the first study, of 20 December; what they call missing in dnsrel (retries, encrypted DNS, Extended DNS Errors,
> the missing-name check, DNSSEC hints) has been built since.

Date: 2026-12-20.
This study reads other tools to find ideas and gaps. It copies no code and no long text. All "ideas" are our own re-implementations in plain words.

## 1. Method and sources

### 1.1 How this was done

- Open-source tools: shallow clone (`--depth 1`) into `/tmp/competitors`, never into this repo. Code was **read**. Where a tool could run locally, it was also **run** against three tiny fake servers on 127.0.0.1 that always answer SERVFAIL, always answer NXDOMAIN, answer with the TC bit set (and have no TCP listener), or never answer. The fake server was a ten-line script kept in `/tmp`, not in this repo.
- Closed tools: the vendor's own terms were fetched first (WebSearch / WebFetch). Only documented behaviour was studied. See section 1.3.
- Every claim below has evidence: a file and line in a clone at a stated commit, a command we ran, or a URL. Where something could not be verified it says **not verified**.
- Line numbers refer to the commit in the table. Ubuntu's `dig` is 9.18.39 while the BIND clone is the current main branch, so BIND line numbers can differ from what is installed. Behaviour claims about `dig` marked "run" were observed on the installed 9.18.39.

### 1.2 Open-source tools read

| # | Tool | Repo and commit read (all 2026) | License (file in clone) | Done |
|---|---|---|---|---|
| 1a | dig (BIND 9) | github.com/isc-projects/bind9 (mirror), `015acf8cbd` (19 Dec), `bin/dig/` | MPL-2.0 (`COPYING`) | read + run (installed 9.18.39) |
| 1b | kdig (Knot DNS) | github.com/CZ-NIC/knot, `7e5ed9de7b` (18 Dec), `src/utils/kdig/` | GPL-2.0-or-later (`COPYING`) | read + run (installed 3.3.4) |
| 2 | DNSDiag (dnsping, dnseval, dnstraceroute) | github.com/farrokhi/dnsdiag, `5335a90b48` (15 Dec) | BSD-style, redistribution clauses (`LICENSE`) | read + run (pip `dnsdiag` 2.10.1 in `/tmp/venv-dnsdiag`) |
| 3 | DNSViz | github.com/dnsviz/dnsviz, `9368fbbf51` (26 Nov), `src/dnsviz/` | GPL-2.0 (`LICENSE`) | read only |
| 4 | Zonemaster engine | github.com/zonemaster/zonemaster-engine, `c205bb1c90` (1 Oct) | BSD-style (`LICENSE`, "Code license") | read only |
| 5 | dnsperf / resperf | github.com/DNS-OARC/dnsperf, `23622d6982` (4 Feb), `src/` | Apache-2.0 (`LICENSE`) | read only |
| 6 | respdiff | github.com/CZ-NIC/respdiff (the official GitLab `gitlab.nic.cz/knot/resolver-benchmarking` was **not** tried; the earlier study used this GitHub repo), `1ebb5cc0cd` (5 Mar), the same commit as REA F8/F12 | GPL-3.0 (`COPYING`) | read; behaviour taken from `docs/rea-findings.md` F8, F12 |
| 7 | RIPE Atlas tools | github.com/RIPE-NCC/ripe-atlas-tools, `fe6c81f9b8` (22 Oct) | GPL-3.0 (`LICENSE`) | read only. Needs the RIPE Atlas network, so not run |
| 8 | blackbox_exporter | github.com/prometheus/blackbox_exporter, `f3fc9a92b8` (17 Dec). `VERSION` file says 0.30.0, latest tag `v0.30.0` | Apache-2.0 (`LICENSE`) | read; run in earlier study (REA F7/F9) |

GPL and MPL tools were only read for ideas. dnsrel contains none of their code.

### 1.3 Closed tools: license first

| # | Tool | What the vendor's terms say (checked 2026-12-20) | Result |
|---|---|---|---|
| 9 | GRC DNS Benchmark | The product page says version 2 is "$9.95 USD" and has a heading "What about the v1 freeware?". The "why no version 1" page says v1 is no longer offered ("we decided to stop offering any freeware that was wrong") and "For $9.95 one time, you can purchase version 2." The GRC license page ([grc.com/cs/licenseinfo.htm](https://www.grc.com/cs/licenseinfo.htm)) has no clause on reverse engineering. We found no EULA text for DNS Benchmark itself. | **Not freely downloadable any more**, so the plan's "free download" does not hold. Studied from documentation. |
| 10 | Paessler PRTG (DNS v2 sensor) | The Free edition is real: "Free for personal and commercial use", "Allows you to use up to 100 sensors" ([manual](https://www.paessler.com/manuals/prtg/available_licenses)). But the license terms apply to it too. The US terms, section 2.3, prohibit "decompile and reverse engineer" ([US terms PDF](https://hlassets.paessler.com/common/files/pdf/terms/20180921_terms-license-us_en.pdf)). The non-US terms allow decompiling only inside the limits of German copyright law, after a written request for interoperability information and a waiting period (Sec. 3(7), [terms PDF](https://hlassets.paessler.com/common/files/pdf/terms/20190208_terms-license_en.pdf)). | **Documentation only.** Reverse engineering is prohibited or heavily restricted. |
| 11a | UptimeRobot DNS monitoring (planned SaaS) | DNS monitoring "starts at Solo", so it is **not on the free plan** ([DNS monitoring page](https://uptimerobot.com/dns-monitoring/)). Terms ([uptimerobot.com/terms](https://uptimerobot.com/terms), updated 26 May 2026), section 14: "you agree not to reproduce, duplicate, copy, sell, trade, resell, modify, or create derivative works of any portion of the use of the products, or access to the products or the products code." There is no explicit "reverse engineering" word. | **Documentation only.** It is a hosted service, so there is no file to analyse anyway. |
| 11b | DNSChecker.org (free public site) | Terms ([dnschecker.org/terms-of-service.php](https://dnschecker.org/terms-of-service.php), updated 30 Nov 2026): "You may not copy the site itself, and you may not modify, reverse engineer or create derivative works". It also bans scraping or bulk extraction "other than through a paid API plan". | **Documentation only.** |

Honest limit: WebFetch returns a model summary of each page, not the raw page. The quotes above are the ones the fetch returned in quotation marks. The PRTG non-US clause is a paraphrase. Read the originals before relying on them in a legal sense.

## 2. Main table

"dnsrel" evidence is in this repo. Short names: **TO** = timeout, **NX** = NXDOMAIN.

| Tool | What it does | Strengths | Weaknesses | Bugs or gaps found (evidence) | dnsrel better | dnsrel worse |
|---|---|---|---|---|---|---|
| **dig** (BIND) | Sends one query to one server, prints the whole reply | Reference client. Retries: `+tries` default 3, `+retry` 2 (`bin/dig/dig.c:295-298,343-345`); timeouts 5 s UDP, 10 s TCP (`dighost.h:69,71`). Sends EDNS 1232 by default (run: `; EDNS: version: 0 ... udp: 1232`). On TC retries over TCP and says so (`dighost.c:4260-4278`, run: "Truncated, retrying in TCP mode") | One server per run. No comparison. Exit code is 0 for NX and SERVFAIL, 9 for "no servers could be reached" (run: all four fake servers) | **Gap:** a UDP loss and a closed port both end as "no servers could be reached" (`dighost.c:3168,3377,3601,4044`); the run showed "connection refused" as a separate line only for a closed port. **Gap:** when the TCP retry fails the user sees "no servers could be reached", even though the server did answer over UDP (run, TC fake server, exit 9) | Compares many locations, labels each difference, explains it in words | dig has retries and per-try timeouts; dnsrel makes one attempt (`internal/probe/client.go:84-111`). dig can show EDE, NSID and DNSSEC data; dnsrel does not (no match for `EDE`, `NSID`, or CD set in `internal/probe`) |
| **kdig** (Knot) | Same job as dig, DoT/DoH/QUIC too | Retries 2, timeout 5 s (`kdig_params.c:28-29`). TC → TCP retry with a warning (`kdig_exec.c:729-733`). Distinct messages: "response timeout" vs "truncated reply" (run) | One server only. Exit 1 on failure, 0 on any rcode (run) | **Gap (minor, run):** with a dead TCP port after TC, the final line is "failed to query server ... (UDP)", which hides that the UDP server did answer. `kdig_exec.c:1195` also fails with "truncated reply" when TC is seen in a mode where TCP retry is not allowed | Same as dig | Same as dig. Also no DoT/DoH (client uses only UDP/TCP, `client.go:84,103`) |
| **DNSDiag** | `dnsping`, `dnseval` (table over many servers), `dnstraceroute` | Many transports (UDP, TCP, TLS, HTTPS, QUIC; `dnsdiag/dns.py:161-178`). `-m` forces cache misses with a random label (`dns.py:145`). Hijack hint in traceroute: server "next to a private IP address" (`dnstraceroute.py:122-128`). `dnseval` shows flags and rcode per server (run) | **No answer comparison**: `dnseval` prints one row per server (rcode, flags, TTL of first record, loss). No TC handling: no mention of truncation in `dns.py`; run against the TC fake server printed `NOERROR` with a `TC` flag and no TCP retry | **Bug (code reading, not run):** `dns.py:190-191` does `break` on the first timeout, then `r_sent = i + 1` (`:224`). The remaining `count` queries are not sent, so loss % is computed from a shortened run (1 of 1 lost = 100%). **Gap:** timeout and "no server" both shown as "No Response" (run); rcode kept from the last response only (`dns.py:219-220`). **Misleading name:** the "hijack" hints come from the network path (traceroute), not from the DNS answer | Compares answers, handles TC, keeps TO / NX / SERVFAIL apart end to end | Hijack-style evidence: DNSDiag has a path-based hint, dnsrel has nothing that tests for rewritten answers (only a private-address rule for CDN names, `compare.go:469`). It also measures latency spread (min/avg/max/stddev), loss %, and supports encrypted DNS |
| **DNSViz** | Probes authoritative servers, validates DNSSEC, draws the chain | Huge error catalogue: 240 error/warning classes in `analysis/errors.py`, each with a stable code and RFC reference. Server inconsistency checks (`INCONSISTENT_NXDOMAIN`, `errors.py:1857-1868`). Retries with changed flags, and judges the result: SERVFAIL that goes away with CD set is "a reasonable response from a server that couldn't validate" (`analysis/offline.py:1044-1048`). `Timeout` says "tried 3 times" (`errors.py:1215-1226`). `PMTUExceeded`: no answer until the UDP size was reduced (`errors.py:1883-1891`) | Needs authoritative servers; it is not meant for recursive resolvers in an office. Output is large | Not run, so **not verified** how it prints for a resolver | dnsrel compares resolvers at several places and speaks to non-experts | Far deeper on DNSSEC and on explaining protocol errors with codes and RFC references. dnsrel has no DNSSEC logic and no stable error codes |
| **Zonemaster engine** | Tests a whole zone (delegation, consistency, DNSSEC, syntax) | Six consistency tests: SOA serial, SOA contact, SOA timers, NS set, glue, SOA primary (`Test/Consistency.pm`: `consistency01`…`06`, lines 459-1157). Clear levels INFO=1 NOTICE=2 WARNING=3 ERROR=4 CRITICAL=5 (`Logger/Entry.pm:20-28`). Serial variation is only a NOTICE; several serials a WARNING (`share/profile.json:145,158`) | Written for zone operators, not for "why is my office different from my VPN". Perl, heavy | **Gap vs reality (idea, not a bug):** it asks authoritative servers, so it cannot see what a caching resolver in the middle hands to clients | Resolver-level and location-level. dnsrel also reasons about caches | Zonemaster has a mature level scale and message catalogue; dnsrel has a smaller severity set. Zonemaster checks the zone itself (delegation, glue) which dnsrel does not touch |
| **dnsperf / resperf** | Load generator for DNS servers | Clear accounting: `num_sent`, `num_completed`, `num_timedout` (`dnsperf.c:121-122,378-382`), per-rcode counts from the header (`:1252,1364`), "unexpected id" counter for late replies (`:1342-1349`). Also DoT/DoH | A reply of any rcode counts as "completed" (`:1362`), so SERVFAIL counts as success of the exchange. No TC handling (no match for truncation in `dnsperf.c`). Not a correctness tool | By design: answers are not inspected. Same-ID late replies are counted separately, a good detail | Looks at answer contents, TC and TCP | Scale (millions of queries), precise loss accounting and rcode histogram. dnsrel does not count late replies after a timeout |
| **respdiff** | Replays queries at several resolvers, diffs per field | See REA F8, F12 (already studied). Today's code agrees: `timeout` and `malformed` are the first two field weights (`respdiff.cfg:50`) and a timeout on one side is its own mismatch (`respdiff/match.py:203-207`). `get_significant_field` returns only the first mismatching field (`respdiff/dataformat.py:121-127`) | One field per query. Drops anything not reproduced every time (`dataformat.py:328-333`) | Same as REA F8 / F12; not re-verified by a new run this time | Per-name verdict with a reason, intermittent differences kept | Scale and speed. Only one re-ask. dnsrel does not store millions of answers |
| **RIPE Atlas tools** (Magellan) | Reads results from the RIPE Atlas probe network | `report --aggregate-by` buckets results by country, ASN, prefix etc. (`aggregators/base.py`, `commands/report.py:98-103,210`). Colours a response red when it is an error (`renderers/dns.py:125`) | A reporting tool for existing measurements, no verdicts | **Gap:** no NXDOMAIN-rewrite or hijack logic: a search of the whole `ripe/atlas/tools` tree for `nxdomain`, `hijack` and `rewrit` found nothing. (The probes' raw results may support it; not checked.) | Verdicts per name. Works on private resolvers | Atlas has thousands of real vantage points. dnsrel sees only the places you run it. Its "group results by key" idea is something dnsrel lacks |
| **blackbox_exporter** | Prometheus prober, DNS module | Distinct metric `probe_dns_query_succeeded` for "a reply came" (`prober/dns.go:280`), rcode allow-list `valid_rcodes` defaulting to NOERROR only (`config/config.go:403`, `prober/dns.go:101-108`), regex rules on records (`dns.go:35-100`), `probe_dns_serial` for SOA (`dns.go:284`) | One resolver per probe. A timeout and a wrong rcode both give `probe_success 0` | **Still present at the current commit:** the DNS prober sends a plain message with no EDNS and never checks the TC bit (`dns.go:253-264`, the client `Exchange` call is at line 264; no match for `Truncated` or `SetEdns0` in the file), so truncated answers pass. Same as upstream issues #1258 and #1259 cited in REA F7. **Gap:** NXDOMAIN fails by default because only NOERROR is valid (`dns.go:101-108`), so a name that should not exist needs config | Complete-answer success, cross-location verdict | Many probe types, mature ecosystem. Per-module rcode and regex validation that dnsrel does not offer |
| **GRC DNS Benchmark** (docs only) | Windows tool that benchmarks resolvers | Per [operation page](https://www.grc.com/dns/operation.htm): three NXDOMAIN-redirect tests (any bad name, bad `.com` names, bad `www.` names); a separate state "Nameserver never replies to bad domains"; "actively rejected" (REFUSED); "invalid replies"; red = never replies | Closed, Windows, v2 is paid | Cannot verify the internals. **Not verified:** retry count, timeout, TCP behaviour (the page does not say) | Compares answers over time, explains cache vs config | It tests for **rewritten NXDOMAIN** and "silent on bad names". dnsrel does neither today |
| **PRTG DNS v2** (docs only) | Sensor: resolve a name, optional filter on the result | Per [manual](https://www.paessler.com/manuals/prtg/dns_v2_sensor): record type choice, timeout (max 900 s, must be shorter than the scan interval), filter by wildcard or exact match, channels "Records Resolved" and "Record Count" | The manual does not mention rcode checks, retries, TCP/UDP, EDNS, DNSSEC or comparing servers (not verified in the product) | Nothing verifiable | Compares locations, labels differences | PRTG is an all-in-one monitoring suite with alerts, dashboards, other sensors |
| **UptimeRobot / DNSChecker** (docs only) | SaaS DNS checks from public locations | UptimeRobot: re-checks a failed lookup "up to 3 times before we alert you" but not a mismatch, "because the lookup itself worked" ([page](https://uptimerobot.com/dns-monitoring/)). DNSChecker: lookup through Google, Cloudflare, OpenDNS, Quad9, Yandex or the authoritative server ([page](https://dnschecker.org/all-dns-records-of-domain.php)) | Public vantages only, so no internal split horizon. UptimeRobot does not say how it separates NXDOMAIN, SERVFAIL and timeout. DNSChecker states it "doesn't diagnose DNS issues" | Nothing verifiable | Sees internal resolvers, explains the difference | They give public global views and alert delivery; dnsrel does not |

## 3. Per-problem comparison

How does each tool deal with the thing, and what does dnsrel do today?

### 3.1 Timeout vs negative answer
- **dig / kdig:** both keep them apart (run). dig exit 9 for no answer vs 0 for NX/SERVFAIL; kdig exit 1 vs 0. dig's message for a lost packet and for a failed TCP retry is the same ("no servers could be reached").
- **dnsperf:** timeout is its own counter (`num_timedout`), rcodes are counted from replies (`dnsperf.c:1364`).
- **respdiff:** timeout is a separate field with top weight (`respdiff.cfg:50`).
- **dnseval:** "No Response" vs rcode text (run). Loss % has the early-break flaw above.
- **blackbox:** one flag `probe_success`, plus `probe_dns_query_succeeded` for "got a reply".
- **dnsrel:** timeout is INCONCLUSIVE and never negative (`internal/compare/compare.go` `inconclusive`, README). This is as good as the best tool here. The weak spot is tries: one attempt only, so a single lost UDP packet is a timeout (see improvement 3).

### 3.2 NXDOMAIN rewriting
- **GRC** (docs): three tests with random bad names; also reports "never replies to bad domains".
- **DNSDiag:** the random-label option (`-m`) is built for cache misses, and its hijack hints come from the network path, not the answer. A rewriting resolver would not be flagged by either (code reading).
- **RIPE Atlas tools:** nothing in the tool (search above).
- **dnsrel:** no check. It only notices a private or reserved address on a CDN name (`compare.go:469`). A router that turns every missing name into an address is invisible unless the real names differ too.

### 3.3 SERVFAIL and DNSSEC failure
- **dig:** by default SERVFAIL ends the lookup (`dighost.c:586`, `servfail_stops = true`). With the option off and more than one server, dig tries the next server and prints "Got SERVFAIL reply ... trying next server" (`dighost.c:4306-4320`).
- **DNSViz:** retries with CD set and treats "SERVFAIL until CD was set" as expected for a validating server (`offline.py:1044-1048`). It reports typed errors such as `INVALID_RCODE:SERVFAIL` (`errors.py:1245-1249`).
- **dnsperf:** SERVFAIL is a completed query with an rcode count.
- **dnsrel:** SERVFAIL is its own outcome (`result.go` `OutcomeServFail`) but lands in INCONCLUSIVE with the timeout (README). It never asks again with CD=1, so "this is a DNSSEC problem" cannot be said. Probe code only reads the CD flag from replies (`client.go:134`).

### 3.4 Truncation and TCP fallback
- **dig, kdig:** retry over TCP and print a line saying so. Both are reported as failure when that TCP step fails (run), which hides that UDP answered.
- **DNSDiag:** no handling (run: TC shown, no retry). **dnsperf:** none. **blackbox:** none at the current commit.
- **dnsrel:** EDNS 1232, TCP retry, `udp_truncated` and `udp_answer_count` kept as evidence (`client.go:99-111`). Best of the group for evidence. The code sets `UDPTruncated` before the TCP attempt (`client.go:100-102`), so the truncation is kept even if TCP then fails. **Not verified by a test.** Improvement 14 covers the wording.

### 3.5 CNAME order
- No competitor checks it. REA F11 already showed that blackbox and respdiff miss it. DNSViz and Zonemaster ask authoritative servers, so a resolver that reorders is out of scope for them. (Reading only; neither was searched for "CNAME order" beyond their error lists.) dnsrel leads here.

### 3.6 Comparing several resolvers
- **dnseval** puts servers in rows but does not compare answers (code and run).
- **respdiff** is the strong tool (scale, per field) with the flag-noise weakness (REA F8).
- **RIPE Atlas tools** group many probes by a key (`--aggregate-by`).
- **dnsrel** gives a verdict per name per pair, with BY LOCATION blame (REA F17).

### 3.7 CDN address differences
- No competitor has a "this is normal for a CDN" notion. dnsrel has the `cdn` policy list and flags private addresses on CDN names (`compare.go:448-469`).

### 3.8 Stale cache
- No competitor reasons about cache state. dnsrel's TTL timeline, SERVING_STALE, OPTIMISTIC_CACHE and snoop verdicts are unique (REA F3, F4, F5, F18, F19).

### 3.9 Results for non-experts
- **GRC:** colour-coded states in plain words; the best example found.
- **Zonemaster:** five levels plus a message per tag.
- **DNSViz:** each error has a human sentence and an RFC reference (`errors.py`).
- **dig, kdig, dnsperf, DNSDiag:** expert output.
- **dnsrel:** plain-English interpretation and next steps per finding. A gap: SERVFAIL, REFUSED and timeouts share a generic "check the resolver" text path (INCONCLUSIVE), which is exactly where DNSViz and GRC are more specific.

## 4. Improvements for dnsrel

Ideas only. "From" names the tool that inspired it. Must-haves can be built in one evening with the existing `miekg/dns` dependency.

| # | Priority | Improvement | From |
|---|---|---|---|
| 1 | **MUST-HAVE** | **NXDOMAIN-rewriting check.** Per vantage, ask one random never-existing name (and, optionally, a random `www.` name and a random `.com` name, like GRC's three tests). If any address comes back, new class `NXDOMAIN_REWRITING` (HIGH). If the server stays silent on that name but answers real names, say "does not answer names that do not exist" (GRC's state "never replies to bad domains"). This is B1 in the plan. | GRC DNS Benchmark (docs), DNSDiag `-m` random label |
| 2 | **MUST-HAVE** | **SERVFAIL kept apart from timeout and NX in classes and plain-English text.** When SERVFAIL appears, re-ask once with CD=1. If it then answers, say "likely a DNSSEC validation failure at this resolver, not an outage". Keep the CD=1 re-ask in the evidence (mode tag like `recheck`). This is B2. | DNSViz (`offline.py:1044-1048`), dig |
| 3 | **MUST-HAVE** | **Retry policy shown in the evidence.** Record `tries`, per-try timeout and whether TCP was tried, in each observation and in the finding text ("1 of 3 tries answered"). Allow `-tries N` (default stays small). A timeout that took 3 tries is stronger evidence than one that took 1. This is B3. | dig `+tries/+timeout`, DNSViz "tried 3 times", dnsperf lost-query counting |
| 4 | **MUST-HAVE** | **Timeout with EDNS vs without.** When a UDP query times out, try once without EDNS (and, if EDNS size is large, a smaller size). If the retry answers, say "this resolver or the path drops EDNS / large UDP replies", not "resolver down". It changes a verdict (INCONCLUSIVE to a concrete cause) and costs one extra query only on failures. | DNSViz (`ResponseErrorWithEDNS` `errors.py:1346`, `PMTUExceeded` `errors.py:1883`) |
| 5 | NICE-TO-HAVE | Parse and show Extended DNS Errors from SERVFAIL/REFUSED replies, with plain-English text. | dig, DNSViz |
| 6 | NICE-TO-HAVE | Show NSID (server identity) when a resolver gives it, so a pool difference can be tied to one backend. | dig `+nsid`, DNSDiag NSID option |
| 7 | NICE-TO-HAVE | Late-reply counter: a reply that arrives after our timeout is evidence of a slow, not a dead, resolver. | dnsperf (`num_unexpected`, `dnsperf.c:1342-1349`) |
| 8 | NICE-TO-HAVE | Stable machine-readable code and RFC reference per class (for example `OUTCOME_DIFFERENCE` → RFC 1034 §4.3.2) in JSON. | DNSViz error codes |
| 9 | NICE-TO-HAVE | Per-type check inside one vantage: NXDOMAIN for one type but NOERROR for another type of the same name is a resolver bug. | DNSViz `INCONSISTENT_NXDOMAIN` (`errors.py:1857`) |
| 10 | NICE-TO-HAVE | Group vantages that give identical answers in the report ("office, branch-1, branch-2 agree; vpn differs"). | RIPE Atlas tools `--aggregate-by` |
| 11 | NICE-TO-HAVE | Cache-miss latency: random label under a known zone, to tell a slow upstream from a slow resolver. | DNSDiag `-m`, GRC (cached / uncached / dotcom timings) |
| 12 | NICE-TO-HAVE | Same-zone serial lag: serials that differ for the same view and zone, shown as a NOTICE with a tolerance. | Zonemaster `SOA_SERIAL_VARIATION` |
| 13 | NICE-TO-HAVE | Exit codes and a one-line summary that distinguish "no answer" from "answered with an error rcode" for scripts. | dig / kdig (run) |
| 14 | NICE-TO-HAVE | When a TCP retry fails after TC, say "UDP answered but was truncated; TCP failed", not just a timeout. The tools we ran print misleading final lines here (dig, kdig). Add a test. | dig, kdig (run) |

Where dnsrel is **worse**, in one place: single attempt per query (`client.go:84-111`); no DoT/DoH/QUIC (dnsdiag, kdig, dnsperf have them); no DNSSEC logic (DNSViz); no zone or delegation checks (Zonemaster); no real-world probe network (RIPE Atlas); no latency benchmarking (GRC, dnseval); no EDE or NSID; hand-written metrics (blackbox).

## 5. Future work (bigger, Beta stage)

- DNSSEC awareness beyond the CD=1 hint: ask for DO, report AD flag differences between vantages, add error codes. (DNSViz is the model; GPL, so ideas only.)
- Encrypted transports (DoT, DoH) as vantage options, because many clients and VPNs now use them (dnsdiag, kdig, dnsperf all support them).
- Bulk mode: many thousands of names with stored answers (respdiff / dnsperf scale). Would need a store; JSONL will not do.
- Zone-level checks for a name's authoritative servers (delegation, NS set consistency) as a separate command, modelled on Zonemaster's consistency tests.
- Optional use of RIPE Atlas (or another probe network) as extra vantages for public names. Needs their API and terms; **not examined here**.
- Alert delivery and dashboards beyond Prometheus metrics (PRTG, UptimeRobot show what users expect).

## 6. Local tools as independent oracles for Phase 3

An oracle here means: a tool that is not ours, run against the same local test server, whose output we compare with what dnsrel recorded. Disagreement is a bug in one of the two.

| Tool | Can it run here? | How to use it as an oracle |
|---|---|---|
| **dig 9.18.39** (installed) | Yes. Run in this study | Ask the same name of the same simulator or lab server with `+tries=1 +timeout=2` (and `+noedns`/`+bufsize` variants). Compare rcode, answer set and order, TC, and "timeout" against dnsrel's `outcome`, `answers`, `udp_truncated`. For CNAME order, dig prints the answer section in wire order. |
| **kdig 3.3.4** (installed) | Yes. Run in this study | Same checks as dig, as a second implementation. Its distinct messages ("response timeout", "truncated reply") help confirm dnsrel's TO vs TC classification. `+tcp` and `+ignore` variants. (`+tries` is not a kdig option; use `+retry`.) |
| **dnsdiag 2.10.1** (`pip install dnsdiag` into a venv; installed under `/tmp/venv-dnsdiag` and run here) | Yes (`dnsping` and `dnseval -f servers.txt -p PORT`; note that `dnseval` takes servers from `-f`, not as arguments) | Loss % and rcode per server against a simulator with known drop rate. Use with care: it does not handle TC and has the early-break loss behaviour in section 2. Good as a **negative** oracle ("a tool that disagrees with dnsrel for a known reason"). |
| **blackbox_exporter 0.30.0 release binary** | Yes. Release asset download from github.com works (sha256sums fetch returned 200 for an older tag); used in REA F7/F9/F11 | Run against the lab; compare `probe_dns_answer_rrs`, `probe_dns_query_succeeded` and `probe_success` with dnsrel's counts. Already a known negative oracle for truncation and CNAME order. |
| **respdiff** (`1ebb5cc`, venv) | Yes (used before, F8/F12) | Compare which names it files as different with dnsrel's classes, run as an external program (GPL). Useful for "no answer difference" confirmation on large name lists. |
| **dnsperf 2.x** (build from source, Apache-2.0) | Probably; **not built here** | Fire a known drop-rate server at dnsperf and dnsrel; compare completed / lost counts to dnsrel's timeout counts. Not verified that it builds in this container. |
| **DNSViz** (pip, GPL) | Not tried. It needs authoritative servers and extra packages | Could judge a local signed zone with a broken signature, to compare with dnsrel's CD=1 hint (improvement 2). **Not verified.** |
| Zonemaster, RIPE Atlas tools, GRC, PRTG, SaaS | No | Zonemaster is a heavy Perl stack for zones, not resolvers. RIPE Atlas needs their network. The others are closed or hosted. Not oracles. |

## 7. Things not done

- No closed binary was downloaded or analysed.
- DNSViz, Zonemaster, dnsperf and RIPE Atlas tools were read, not run.
- The respdiff entry relies on the earlier REA study; the code was re-read, the tool was not re-run.
- The `dnseval` early-break loss problem comes from reading `dnsdiag/dns.py`; we ran dnseval only against steady servers (always silent, always NX, always TC), which cannot show it.
- GitLab `gitlab.nic.cz/knot/resolver-benchmarking` was not tried.

## 8. Update, 28 December 2026

### 8.1 Same faults, different tools (run)

`lab/planted_faults.py` starts two DNS servers on this machine. The first is right; the second has one
fault per name. Each tool was run against both.

| Fault on the second server | dig 9.18, q, dnslookup (one server per run) | doggo (both at once) | dnseval, DNSDiag 2.10.1 | dnsrel |
|---|---|---|---|---|
| Wrong address | Shown; you compare by eye | Both addresses, side by side | Not visible: NOERROR for both | UNEXPECTED_DIFFERENCE, HIGH |
| Existing name "does not exist" | NXDOMAIN | The server is missing from the table, exit code 0 | NXDOMAIN | OUTCOME_DIFFERENCE, MEDIUM |
| Name blocked with 0.0.0.0 | Shown | Shown | Not visible | BLOCKED_NAME, LOW |
| No reply | Timeout | Error message, exit code 2 | No Response, 100% lost | INCONCLUSIVE, MEDIUM, never "does not exist" |
| SERVFAIL | Shown (dig) | The server is missing from the table, exit code 0 | SERVFAIL | OUTCOME_DIFFERENCE, MEDIUM |
| Wrong answer for IPv6 only | Shown if you ask for AAAA | The server is missing from the table | NXDOMAIN | OUTCOME_DIFFERENCE, MEDIUM |
| Invents addresses for missing names | If you think of asking | If you think of asking | If you think of asking | NXDOMAIN_REWRITING, HIGH, without being asked |

### 8.2 Where dnsrel stands

"Run" means that we ran it ourselves, in this study or in the earlier ones; "read" means its own documentation only.

| Product | How we know it | dnsrel against it |
|---|---|---|
| dig, kdig | run | Better at comparing and explaining, equal at reading a reply (they are our judges), behind in options for one query |
| doggo, q, dnslookup | run | Better at the verdict; behind in transports (they speak DNS over QUIC) |
| DNSDiag | run | Better at comparing answers; behind in latency statistics and tracing |
| DNSViz | run in the hard tests | Far behind in DNSSEC, on purpose |
| respdiff, blackbox_exporter | run (F7, F8, F12) | Better at intermittent differences, cut-off answers and explanations; behind in volume and in monitoring other services |
| [Digger](https://github.com/tobagin/digger) 2.10 (GNOME) | read | The closest one: it shows several resolvers side by side. Its page mentions no verdict |
| Zonemaster | read | Not competing: it tests how a domain is set up |
| [OONI Probe](https://ooni.org/nettest/web-connectivity/) | read | Similar idea (compare with a control), other purpose: measuring censorship and publishing it |
| [GRC DNS Benchmark](https://www.grc.com/dns/benchmark.htm) 2 (paid, Windows) | read | Not competing in speed measurements |
| [ThousandEyes](https://www.thousandeyes.com/solutions/dns-monitoring), Catchpoint, Datadog (paid) | read | Behind: they measure from many places in the world, all the time, with support. dnsrel is free and sees your own network without an account |
| [DNS Spy](https://dnsspy.io), Site24x7, PRTG, Uptrends, Better Stack (paid) | read | Different: they watch your domain; dnsrel looks at what your computer is told |

No tool that we ran judges old cached answers, separates normal differences of big sites from wrong ones by
certificate, or says what to do in plain words.

### 8.3 Left out on purpose

Speed benchmarks, DNS over QUIC, WHOIS, block lists, zone checks and monitoring from other countries. Each is a
product of its own, and none is needed to answer "why do I get a different answer?".

# REA findings: how real resolvers behave, and what dnsrel does about it

Everything labelled **REA** below came from real MCP tool calls to REA
(`rea-agents`, 7.1.0 for F1 to F24 and 7.2.0 for F25, morluto/rea, MIT) made through `tools/rea_mcp.py`. The raw
tool results are saved in `docs/evidence/rea/*.json`, and the facts derived from them
are in `docs/evidence/rea/findings.json` (written by `tools/rea_analyze_lab.py`, which
reads only REA's results). Anything labelled **non-REA** comes from somewhere
else: dnsrel's own probe, upstream docs, or reasoning.

## How REA is run here

REA is not a claude.ai connector, so it doesn't show up as a built-in tool in a
Claude session. It's installed inside the project and started as a local stdio
MCP server:

```
cd tools/rea && npm ci            # rea-agents 7.2.0, pinned in package.json + lock
python3 tools/rea_mcp.py list     # tools/list: 285 tools
python3 tools/rea_mcp.py call search_guidance '{"query":"packet capture DNS","limit":3}'
```

Connectivity check (2026-12-12, 01:3x UTC): `initialize` reported server
`rea 7.1.0`, protocol `2025-06-18`. `tools/list` returned 285 tools.
`search_guidance` (read-only) returned status `matches` from package
`rea-agents@7.1.0`, guidance bundle sha256 `9a338e50…c8488`. The saved result is
`docs/evidence/rea/00-search_guidance.json`. REA's pcap tools need TShark and
Capinfos; `inspect_pcap_client` reported TShark 4.2.2 with a verified identity.

## Upstream artifacts

| Product | Version / artifact | License | Identity |
|---|---|---|---|
| CoreDNS | 1.15.0, official release `coredns_1.15.0_linux_amd64.tgz` | Apache-2.0 | tgz sha256 `2495c5b8…6ab8cd` (matches the published `.sha256`). **REA** `inspect_go_binary` (ev_32a03106…): binary sha256 `190dccd1…2f59`, go1.27.3, `vcs.revision=a6fde3fe339c6ec848447e11cc9796be8c97b4e0` (the v1.15.0 tag, checked with `git ls-remote`), `vcs.modified=false`, 195 deps including `expr-lang/expr`, which the `view` plugin uses |
| Unbound | 1.19.2, Ubuntu 24.04 package `1.19.2-1ubuntu3.12`, `/usr/sbin/unbound` | BSD-3-Clause | sha256 `86b0ed77…2b6b`. **REA** `inspect_elf_notes` (ev_3c34010d…) |
| respdiff | git `1ebb5cc0…f908` (2026-03-05) | GPL-3.0 | run only as an external tool; no code copied |
| blackbox_exporter | 0.30.0 release tgz, sha256 `91a606bb…845c` | Apache-2.0 | **REA** `inspect_go_binary` (ev_2534c577…), revision `7e14eb2d…` |
| Tools capture | `docs/evidence/tools-run/tools.pcap` (`lab/compare-tools.sh`) | ours | **REA** `inspect_packet_capture` (ev_92e73e54…) |
| dnsmasq | 2.91, Ubuntu 24.04 `dnsmasq-base 2.91-0ubuntu0.24.04.2`, `/usr/sbin/dnsmasq` | GPL-2.0/3.0 | sha256 `c3104fc7…efe2`. **REA** `inspect_elf_notes` (ev_379b48cd…) |
| Blocky | 0.38.0 release `blocky_v0.38.0_Linux_x86_64.tar.gz` | Apache-2.0 | tgz sha256 `22811303…9536` (matches `blocky_checksums.txt`). **REA** `inspect_go_binary` (ev_81ec5e53…): go1.27.1, `vcs.revision=b8176d2c…` (the v0.38.0 tag, checked with `git ls-remote`) |
| Lab capture | `docs/evidence/lab-run/lab.pcap`, written by tcpdump while both products ran (`lab/run-lab.sh`) | ours | sha256 `e8b9a814…ea99`. **REA** `inspect_pcap_capture` (ev_fe5281eb…) |

The lab has three servers on loopback only, with no public DNS: CoreDNS as the
split-horizon authoritative server (port 5301), CoreDNS as the "office" caching
forwarder (5320, asking from 127.0.0.1), and Unbound as the "VPN" caching
forwarder (5310, asking from 127.0.0.2). Configs are in `lab/` and the run's
copies are in `docs/evidence/lab-run/work/`.

## Findings

### F1. CoreDNS `view`: the answer depends on the client's address
- **Question:** when one server does split horizon, what decides the answer, and can a client tell which view it got?
- **REA:** `inspect_packet_capture`, filter `dns.flags.response == 1 && udp.srcport == 5301` for intranet/git (ev_b1b807e9…). Responses to 127.0.0.1 carried intranet 10.10.0.20 and git 10.10.0.30. Responses to 127.0.0.2 carried 172.16.0.20 and 10.99.0.30. That's 10 responses.
- **Direct observation:** the same server and the same question gave different answers depending on the destination (client) address.
- **Inference, not proven:** nothing in the fields we extracted says which view answered. REA notes that no matches doesn't prove absence, and we didn't inspect every field.
- **Decision:** the probe records `source` (new `-source` flag) and `vantage` for every observation. The policy declares split horizon per vantage. The report always shows vantage, resolver and source, never the answer alone.
- **Test:** `TestREA_F1_SplitHorizonByClientAddress`. dnsrel's per-source addresses equal REA's, intranet is DECLARED_SPLIT_HORIZON and git is UNEXPECTED_DIFFERENCE. **Passes.**

### F2. Answer order: CoreDNS keeps it fixed, Unbound rotates it
- **Question:** is record order stable enough to compare?
- **REA:** `inspect_packet_capture` on `api.corp.example` responses. CoreDNS on 5320 (ev_6271799f…) gave 9 responses in 1 order. Unbound on 5310 (ev_a266ca8c…) gave 9 responses in 3 different orders of one 3-record set.
- **Non-REA context:** Unbound's `rrset-roundrobin` defaults to `yes` (`unbound-checkconf -o rrset-roundrobin`). CoreDNS only rotates with its `loadbalance` plugin.
- **Decision:** answers are always compared after sorting and de-duplicating, ignoring TTLs. A name is ORDER_ONLY (INFO) when any pair differs only in order, not just the latest pair. The report counts the distinct orders per vantage and says when a resolver rotates.
- **Test:** `TestREA_F2_OrderRotation`. dnsrel counts 1 order at the office and 3 at the VPN, the same as REA, and classifies the name ORDER_ONLY with the rotation noted. **Passes.**

### F3. Unbound serve-expired: one old answer with TTL 30 after expiry
- **Question:** after a record changes, what does a caching resolver return when its copy expires?
- **REA:** `inspect_packet_capture` with filter `dns.qry.name == "wiki.corp.example"` (ev_ce8795cb…). Unbound's answers counted down 20→17→12→7→2 for 10.10.0.50. Then at epoch 1797039661.122 it sent 10.10.0.50 again with TTL 30, in the same millisecond as its upstream query from 127.0.0.2. The next answer, 5 s later, was 10.10.0.51 with TTL 15.
- **Direct observation:** Unbound answered from the expired copy and refreshed in the background. In 1.19.2, `serve-expired-client-timeout` is 0 and `serve-expired-reply-ttl` is 30.
- **Why it matters:** the earlier analyzer treated "same data after expiry with a new TTL" as a re-fetch and concluded "survives re-fetching, so it's config". On this real sequence it reported a transient difference instead of a stale cache. That was wrong.
- **Decision:** a new stale-serving step. Old data after the predicted expiry, with a TTL from `stale_reply_ttls`, counts as stale when the TTL is 0 or larger than any TTL seen for that data, because a fresh fetch can't exceed the published TTL. When the stale TTL could also be a fresh TTL, the report says it's ambiguous and makes no config claim.
- **Test:** `TestREA_F3_StaleServeAfterChange`. dnsrel classifies wiki RESOLVED_STALE_CACHE_LIKELY, explains the stale-serving step, and its old-answer observation matches REA's (same address, TTL 30, within 1 s). **Passes.**

### F4. The products disagree: stale TTL 0 (CoreDNS) vs 30 (Unbound)
- **Question:** with the upstream down, what TTL goes on stale answers?
- **REA:** `inspect_packet_capture` over wiki and mail (ev_ce8795cb…, ev_90496195…) plus all authoritative responses (ev_96aa77d0…). We kept only answers sent more than the published TTL after the authoritative server's last response. CoreDNS returned 6 responses, all TTL 0. Unbound returned 6 responses, all TTL 30.
- **Decision:** we accept both. `stale_reply_ttls` defaults to `[0, 30]`, and the policy can change it. A new class, SERVING_STALE (LOW), says the locations agree but at least one is serving past expiry, so its upstream is probably unreachable.
- **Test:** `TestREA_F4_StaleTTLDisagreement`. dnsrel sees the same TTL sets as REA, mail is SERVING_STALE, and the wiki finding mentions the current stale serving. **Passes.**

### F5. Cache snooping (RD=0): CoreDNS forwards, Unbound refuses or answers from cache
- **Question:** can a non-recursive (RD=0) query show what each resolver already has cached, so cache and config can be told apart without waiting for expiry?
- **REA:** `inspect_packet_capture` on the lab capture (see `docs/evidence/rea/findings.json`, key `snoop_rd0`). CoreDNS `forward` passed RD=0 queries upstream, **including the random control name** `dnsrel-snoop-control-3ccb4f54.corp.example`, which came back NXDOMAIN with RA=false. Unbound under `access-control: allow` answered rcode 5 (REFUSED). Under `allow_snoop` (client 127.0.0.3) it answered cached names and gave SERVFAIL for the control name.
- **Decision:** `dnsrel probe -snoop` always adds a random control name. Snoop results are evidence only, never a class. The verdict is `refused`, `recurses` (the control name got an answer or NXDOMAIN, so RD=0 answers say nothing about the cache) or `cache-only` (the control name failed, so cached answers are meaningful).
- **Test:** `TestREA_F5_CacheSnoopVerdicts`. dnsrel says CoreDNS `recurses`, Unbound `refused`, and Unbound with allow_snoop `cache-only`, as REA saw. **Passes.**

### F6. Zone serials differ per view
- **Question:** when two locations disagree, are they looking at different versions of the zone?
- **REA:** SOA serial numbers in the capture (`soa_serials`): the authoritative server gave 2026121202 to 127.0.0.1 and 2026120802 to 127.0.0.2, and the office and VPN resolvers relayed the same serials.
- **Decision:** a `corp.example SOA` query is part of every check. Serials are shown per vantage in the report header and on each finding, as evidence. A serial difference is not a finding by itself, because split-horizon views legitimately have separate serials.
- **Test:** `TestREA_F6_ZoneSerials`. **Passes.**

### F7. blackbox_exporter 0.30.0 accepts truncated answers as success
- **Question (same task for all three tools):** "Does `huge.corp.example` (100 A records) resolve completely from both locations?"
- **Artifact:** `blackbox_exporter-0.30.0.linux-amd64.tar.gz` (Apache-2.0, sha256 `91a606bb…845c`, checked against the release `sha256sums.txt`). **REA** `inspect_go_binary` (ev_2534c577…): main module v0.30.0, `vcs.revision=7e14eb2d…`, go1.27.4, miekg/dns v1.1.74.
- **REA:** `inspect_packet_capture` over `docs/evidence/tools-run/tools.pcap`, with `decode_as` for TCP and UDP on 5310 and 5320 (ev_92e73e54…). blackbox sent its queries over UDP **without EDNS**. CoreDNS returned TC with 29 of 100 records and Unbound returned TC with 0. blackbox made **no TCP retry**, yet its `/probe` debug output reported `probe_success 1` for both. dnsrel sent EDNS 1232. `big` (40 records) fit in UDP. For `huge`, it got TC (74 records from CoreDNS, 0 from Unbound) and retried over TCP, getting all 100 from both.
- **Non-REA context:** prometheus/blackbox_exporter issues #1258 and #1259 (June 2024) report the same missing TCP fallback and missing EDNS. The v0.30.0 source (`prober/dns.go`) still has neither.
- **Decision:** EDNS 1232 by default (the DNS Flag Day 2020 size), TCP retry on TC, with `udp_truncated` and `udp_answer_count` recorded. The report adds a truncation line to the finding.
- **Test:** `TestREA_F7_TruncationHandledUnlikeBlackbox` (dnsrel's answer counts per transport equal REA's) and `TestTruncatedUDPIsRetriedOverTCP` (simulator, with and without EDNS). **Passes.**

### F8. respdiff reports one field per query, so flag noise hides answer differences
- **Artifact:** CZ-NIC respdiff, git commit `1ebb5cc0cda1bbbd3d4f95761c1c5fef79356908` (2026-03-05), GPL-3.0, in a venv with its `requirements.txt` (dnspython 2.9.2).
- **REA:** `capture_process_scenario` running `diffsum.py` on the respdiff run (ev_97779771…, saved as `docs/evidence/rea-tools/72-respdiff-diffsum-run.normalized.json`). All 7 queries were counted as disagreeing. Six were filed under `flags` ("QR AA RD" vs "QR RD RA", plus TC for huge) and one under `rcode` (printer AAAA). git (a real address difference), intranet (a declared split horizon), mail and api (the same data) and big were all in the same `flags` bucket.
- **Non-REA context:** respdiff's `get_significant_field` keeps only the highest-weighted mismatching field for each query, and the default `field_weights` rank `flags` above `answer`. The office path relays CoreDNS's AA bit and Unbound does not, so every query differs in flags first. Removing `flags` from the criteria would show the answers, but then the TC on huge is lost too.
- **Decision:** dnsrel records header flags but never classifies on them. A flags difference is a note on the finding. Answers are compared per name after normalization, so git is UNEXPECTED_DIFFERENCE, intranet DECLARED_SPLIT_HORIZON, api, big and huge ORDER_ONLY (Unbound rotates), mail MATCH with a flags note, and printer OUTCOME_DIFFERENCE.
- **Test:** `TestREA_F8_FlagNoiseDoesNotHideDifferences`. **Passes.**
- **Where respdiff did better (same run):** it sends EDNS 4096, so CoreDNS returned all 100 records of huge in one UDP packet, where dnsrel needed a TCP retry. It is built for millions of queries (LMDB, parallel jobs), and its `diffrepro` step re-asks disagreeing queries to drop unstable ones. It still did not retry Unbound's TC answer (0 records) over TCP.

### F9. Live metrics: dnsrel's match the wire, blackbox_exporter's success does not
- **Question:** when both monitors run continuously against the same resolvers, do their exported metrics tell the truth about what came back?
- **Run:** `CAPTURE=1 SCRAPE_AFTER=4 lab/serve-lab.sh` ran `dnsrel serve` for 4 rounds, then scraped blackbox_exporter 0.30.0 for the same names, all under tcpdump (`docs/evidence/serve-run/`).
- **REA:** `inspect_packet_capture` on `serve.pcap` (`docs/evidence/rea-serve/serve-findings.json`, call `80-serve-client-dns`). For dnsrel, huge got 4 TC UDP responses and 4 TCP responses from each resolver, and the last response carried 100 answers over TCP. For blackbox, there was one UDP response per resolver with TC set and no TCP: 29 answers (CoreDNS) and 0 (Unbound).
- **Scraped metrics:** dnsrel `dnsrel_probe_answers` was 100, `dnsrel_probe_udp_truncated` 1 and `dnsrel_probe_success` 1. blackbox `probe_dns_answer_rrs` was 29 and 0, with `probe_success 1` for both.
- **Decision:** `dnsrel_probe_success` means a definitive and complete answer. Truncation stays visible as its own metric. The alertable signal is `dnsrel_worst_severity`, which is about the cross-location comparison. blackbox has no equivalent.
- **Test:** `TestREA_F9_LiveMetricsMatchWire` checks, for all 14 vantage/name pairs, that dnsrel's answer counts equal REA's and that truncated equals REA's TC; it also checks that blackbox's counts equal REA's while its success is 1. `TestServeMetricsAndReport` covers the endpoints, window pruning and classes on simulators. **Both pass.**
- **Where blackbox is still better:** it is a mature, widely deployed exporter with many probe types (HTTP, TCP, ICMP, gRPC), multi-target configs, TLS and auth options, and a metrics library. dnsrel's exporter is hand-written text output covering DNS only.

### F10. Answer order through resolvers: CoreDNS passes a CNAME-last answer through, Unbound rebuilds it
- **Question:** if one resolver on the path puts CNAMEs after the records they point to (as 1.1.1.1 did on 7–8 Jan 2026), do the resolvers behind it pass that order on to clients?
- **Run:** `lab/cname-lab.sh` (`docs/evidence/cname-run/`) uses simulated upstreams on 127.0.0.30:53 (CNAME first) and 127.0.0.31:53 (CNAME last), with CoreDNS 1.15.0 forward+cache (127.0.0.32:53) and Unbound 1.19.2 forward (127.0.0.33:53) in front of the CNAME-last one. It is loopback only.
- **REA:** `inspect_packet_capture` on `cname.pcap` (call `91-cname-answer-order`). CoreDNS answered `app` as [A, A, CNAME] and `chain` as [A, A, CNAME, CNAME]: the upstream's order, unchanged. Unbound answered [CNAME, A, A] and [CNAME, CNAME, A, A]. It also queried `hop` and `app-lb` separately, so it rebuilds the chain itself instead of relaying the message.
- **Decision:** order is checked per vantage on the raw answer section, as well as compared across vantages. A resolver that relays answers (like CoreDNS forward) does not protect its clients.
- **Test:** `TestREA_F10_F11_CNAMEOrderBreaksGlibc`. **Passes.**

### F11. glibc 2.39 getaddrinfo fails on CNAME-last answers
- **Question:** what does a real glibc client get from each resolver?
- **REA:** `capture_process_scenario` ran `lab/cname/gai` (`getaddrinfo(app.corp.example, AF_INET)`). It ran in a private mount namespace whose `/etc/resolv.conf` names one lab resolver; the host's files are not changed (calls `90-glibc-gai-*`). Results: ordered got 2 addresses, exit 0; **reordering got `error -5 (No address associated with hostname)`, exit 2; CoreDNS got the same error, exit 2**; Unbound got 2 addresses, exit 0. `getent ahostsv4` behaved the same (`glibc.txt`, non-REA).
- **Non-REA context:** the Cloudflare write-up says glibc's `getanswer_r` expects the CNAME before the records it points to, and ignores records whose owner isn't the expected name.
- **Decision:** `probe.GlibcVisible` models that parser (it walks in order, follows a CNAME only from the expected owner, and ignores other owners). `CNAMEOrderRisk` is true when it sees fewer records than are present. It is a new class, **CNAME_ORDER_RISK (HIGH)**, raised from MATCH, ORDER_ONLY or DECLARED; worse classes keep their class and get a note. There is also a metric, `dnsrel_probe_cname_order_risk`.
- **Agreement:** for all 4 resolvers, dnsrel's `CNAMEOrderRisk` equals "real glibc failed". The comparison raises exactly the pairs that involve the reordering upstream or CoreDNS; ordered vs Unbound is ORDER_ONLY (Unbound rotates the A records); `direct` is MATCH everywhere.
- **Upstreams, same scenario (run, non-REA):** blackbox_exporter 0.30.0 reported `probe_success 1` with 3 or 4 answer records from every resolver, including the two where glibc fails. respdiff (criteria `answer, answertypes, rcode`, no flags) reported `target disagrees 0` for CoreDNS against the CNAME-first reference. Its `compare_rrs` checks membership, not order. Test: `TestCNAMEOrderInvisibleToUpstreams`.
- **Limits:** the faulty upstream is our simulator, not 1.1.1.1. The client matrix (F13) covers glibc, musl and Go. Windows, macOS, Java and embedded stubs such as Cisco switches were not tested.

### F12. respdiff's diffrepro drops intermittent differences together with one-offs
- **Question:** a difference shows up once. Is it real, intermittent, or a blip? What does each tool conclude?
- **Run:** `lab/recheck-lab.sh` (`docs/evidence/recheck-run/`) uses two simulated resolvers on loopback. `git` differs every time. `pool` alternates between a wrong and a right answer, like a VPN resolver pool with one stale member. `blip` is wrong once and then right. `mail` is identical. The simulators restart before each tool, so both tools see the same sequence.
- **REA:** `capture_process_scenario` ran respdiff's `diffrepro.py` and then `diffsum.py` (calls `100-…`, `101-…`). diffsum reported **`not 100% reproducible 2`** and **`target disagrees 1`**, and listed only `git`. `pool`, which is wrong half the time, was set aside together with the one-off `blip`, and neither was named. `inspect_packet_capture` (call `102-…`) showed that respdiff asked each name twice (the query plus one re-ask). dnsrel asked four times (the round plus 3 re-asks). The VPN answered `pool` as .99, .95, .99, .95 and `blip` as .99, .96, .96, .96.
- **Non-REA context:** `respdiff/dataformat.py` skips a disagreement when `verified/retries` is below the threshold (default 1), so anything not reproduced every time is counted, but not shown.
- **Decision:** `check`, `serve` and `demo` re-ask every disagreeing name N times (`-recheck`, default 3) right after the round. Reproduced N/N keeps the class. Reproduced 1..N-1 times becomes **INTERMITTENT_DIFFERENCE (MEDIUM)**, with the answers seen. Reproduced 0 times becomes RESOLVED_TRANSIENT_DIFFERENCE (LOW). Re-asks are tagged `mode: recheck` and never paired as rounds.
- **Agreement:** `TestREA_F12_RecheckSeparatesIntermittentFromOneOff`. The reproduction counts dnsrel reports (git 3/3, pool 1/3, blip 0/3) equal the counts derived from REA's wire view, and the three names get three different classes. **Passes.**
- **Where respdiff is better:** it spends fewer queries (one re-ask instead of three) and re-asks in parallel across millions of queries. For bulk resolver-upgrade testing, dropping unstable answers is the right default. dnsrel's default favours not hiding intermittent problems for a short list of names.
- **Limits:** the intermittent resolver is our simulator, not a real resolver pool. With 3 re-asks, a pool where 1 of 10 members is wrong is likely to look like a one-off. More re-asks (`-recheck`) or more rounds are needed for that.

### F13. Client matrix: only glibc fails on CNAME-last answers
- **Question:** who is affected when a resolver sends the CNAME last? Which clients should an operator worry about?
- **Run:** the same `lab/cname/gai.c` lookup built three ways: glibc 2.39 (dynamic), musl 1.2.4 (`musl-gcc -static`, Alpine's C library), and Go's pure-Go resolver (`lab/cname/goresolve`, `CGO_ENABLED=0`). Each ran against the 4 lab resolvers in a private mount namespace.
- **REA:** 12 `capture_process_scenario` calls (`90-glibc-*`, `92-musl-*`, `93-go-resolver-*`, summary in `client_matrix`). **glibc** failed (exit 2, `error -5`) via the reordering upstream and via CoreDNS. **musl** and **Go** returned both addresses (exit 0) via all 4 resolvers.
- **Decision:** the CNAME_ORDER_RISK finding says who is affected: glibc-based hosts are, Alpine containers and pure-Go services are not. Severity stays HIGH, because most servers and desktops use glibc.
- **Test:** `TestREA_F13_ClientMatrix`. **Passes.**
- **Limits:** one version of each library. Windows, macOS, Java and embedded stubs were not tested.

### F14. dnsmasq breaks CNAME order only on a cache miss; Blocky always
- **Question:** many offices and home routers put a small forwarder in front of the real resolver. If the upstream sends the CNAME last, what reaches clients?
- **Run:** `lab/forwarders-lab.sh` (`docs/evidence/forwarders-run/`), loopback only. dnsmasq 2.91 (Ubuntu `2.91-0ubuntu0.24.04.2`, sha256 `c3104fc7…efe2`, **REA** `inspect_elf_notes` ev_379b48cd…) and Blocky 0.38.0 (release tgz sha256 `22811303…9536`; **REA** `inspect_go_binary` ev_81ec5e53…: go1.27.1, `vcs.revision=b8176d2c…` = the v0.38.0 tag, `vcs.modified=false`, CGO off) both forward to a simulated CNAME-last upstream.
- **REA:** `inspect_packet_capture` on the responses each forwarder sent its clients (ev_4cee2553…). **dnsmasq:** the first answer for `app` and `chain` (cache miss) was CNAME-last, every later answer (from its cache) was CNAME-first. **Blocky:** CNAME-last every time, also from its cache.
- **Lab, non-REA:** glibc `getaddrinfo` through dnsmasq failed on the miss (`error -5`) and worked on the hit; through Blocky it failed both times (`glibc.txt`).
- **Gap found in dnsrel:** CNAME_ORDER_RISK looked only at each vantage's latest answer, so dnsmasq's broken first answer was never reported once the cache was warm (`q1-dnsrel-report-before-fix.txt`).
- **Decision:** the check looks at every observation in the window and says "k of n answers had this order (not the latest one)", naming the cache-miss pattern.
- **Test:** `TestREA_F14_CNAMEOrderOnCacheMissOnly`. **Passes.**

### F15. A forwarder with disagreeing upstreams flaps; dnsrel called it a stale cache
- **Question:** two upstreams disagree on `pool.corp.example` (one stale member). What do clients of each forwarder get?
- **REA:** `inspect_packet_capture` (ev_2fc07161…), 48 responses each. **Blocky** (default `parallel_best`) switched answers 27 times (27 × .95, 21 × .99.95). **dnsmasq** stayed on one upstream for the whole run (48 × 10.99.0.95, 0 switches).
- **Gap found in dnsrel:** Blocky's flapping was classed RESOLVED_STALE_CACHE_LIKELY ("TTL counted down … since then both agree"), which is wrong: an expiring cache explains one change, not a return to the old answer (`q2-dnsrel-report-before-fix.txt`).
- **Decision:** new check `checkFlapping`: when a vantage's own answer goes X → Y → X in the window, stale-cache, transient, unexpected and inconclusive findings become **INTERMITTENT_DIFFERENCE**, the misleading TTL timeline is dropped, and the next step says to probe each upstream of that forwarder. dnsmasq's steady wrong answer stays UNEXPECTED_DIFFERENCE (it really is steady while dnsmasq sticks to that server).
- **Tests:** `TestREA_F15_FlappingForwarderIsIntermittent`, `TestFlappingVsOneChange`. **Pass.**
- **Limits:** one 30 s run. dnsmasq does re-probe its servers over longer periods; we did not observe a switch.

### F16. Upstream down: dnsmasq serves stale with TTL 0, Blocky answers SERVFAIL
- **REA:** `inspect_packet_capture` (ev_80c83d7e…). After the upstream stopped and the 3 s TTL ran out, dnsmasq (`--use-stale-cache`) answered NOERROR with the old address and **TTL 0** at +5, +6 and +7 s. Blocky (defaults) answered **SERVFAIL** (rcode 2).
- **Decision:** dnsrel's default `stale_reply_ttls` already holds 0 (from CoreDNS, F4), so dnsmasq serving stale is recognised as SERVING_STALE without configuration. The test pins that.
- **Test:** `TestREA_F16_UpstreamDownStaleTTL`. **Passes.**

### Resolvers lab (2026-12-15): F17-F19
`lab/resolvers-lab.sh` (`docs/evidence/resolvers-run/`, REA results in `docs/evidence/rea-resolvers/`, script `tools/rea_analyze_resolvers.py`). Five more servers that sit between clients and their upstreams, each forwarding to the same simulated upstreams as the forwarders lab, loopback only:

| Product | Version | License | How obtained | REA identity call |
|---|---|---|---|---|
| Pi-hole FTL (dnsmasq fork inside) | v6.9 (dnsmasq pi-hole-v2.93+42), sha256 `8203d625…865d` | EUPL-1.2 | official `pihole/pihole:2026.11.0` image, manifest `sha256:52762e16…a9fb` (`tools/fetch_oci.py`) | `inspect_elf_notes` ev_8992a4e0…, build-id `56ea379c…` |
| AdGuard Home | v0.107.80, sha256 `6943f049…f0f1` | GPL-3.0 | official `adguard/adguardhome:v0.107.80` image, manifest `sha256:8224eeda…a763` | `inspect_go_binary` ev_8fdf2e6a…: go1.27.3, CGO off, trimpath, dnsproxy v0.83.2 (no vcs stamp in the image build) |
| systemd-resolved | 255 (Ubuntu `255.4-1ubuntu8.19`) | LGPL-2.1 | apt | `inspect_elf_notes` ev_99410d5e…, FDO package note `systemd 255.4-1ubuntu8.19` |
| Knot Resolver | 5.7.2 (Ubuntu `5.7.2-1`) | GPL-3.0 | apt | `inspect_elf_notes` ev_2c9f96db… |
| BIND 9 | 9.18.39 (Ubuntu `9.18.39-0ubuntu0.24.04.9`) | MPL-2.0 | apt | `inspect_elf_notes` ev_fd126d70… |

Each product ran with its defaults plus: per-domain forwarding (`stale.` and `pool.`/`same.` to their own upstreams), serve-stale switched on (Pi-hole default `dns.cache.optimizer`, AdGuard `cache_optimistic`, Knot `serve_stale`, BIND `stale-answer-enable`, resolved `StaleRetentionSec=60`), DNSSEC validation off (unsigned lab zone). Configs are in `lab/resolvers/`.

### F17. CNAME-last upstream: AdGuard Home passes it through always, Pi-hole on cache misses, the rest rebuild it
- **REA:** `inspect_packet_capture` (ev_d4b4c73a…). **AdGuard Home:** CNAME-last on every answer for `app` and `chain`, also from cache. **Pi-hole FTL:** CNAME-last on the first answer (cache miss), CNAME-first after, exactly like dnsmasq 2.91 (F14). **Knot Resolver, BIND, systemd-resolved:** CNAME-first every time.
- **Lab, non-REA:** glibc `getaddrinfo` failed (`error -5`) through AdGuard Home both times and through Pi-hole on the miss; it worked through Knot, BIND and resolved (`glibc.txt`).
- **Gap found in dnsrel:** detection was right, but with six vantages the report listed **12 HIGH pairwise CNAME findings** for three sources (the upstream, AdGuard, Pi-hole), and every finding blamed a pair (`q1-dnsrel-report-before-fix.txt`). The next step only said "find which resolver reorders".
- **Decision:** findings now carry **causes** (the vantage whose own behaviour explains them) and every report (text, Markdown, HTML, JSON `by_location`) has a **BY LOCATION** section: "adguard: sends the CNAME after the records it points to … findings 1-5". The CNAME next steps name which products pass the order through and which rebuild it, so the operator can work around a bad upstream.
- **Tests:** `TestREA_F17_CNAMEOrderByProduct`, `TestByLocationAndFindingList`. **Pass.**

### F18. Optimistic caching looked like an outage
- **REA:** `inspect_packet_capture` (ev_50b0795f…), healthy upstreams publishing TTL 1. **AdGuard Home** (`cache_optimistic`) answered expired entries with **TTL 30** and a moment later with a fresh TTL 1; **Pi-hole FTL** (default `dns.cache.optimizer` 3600) did the same with **TTL 0**. Both refreshed in the background: AdGuard's pool answers kept changing while the TTL stayed at 30.
- **Gap found in dnsrel:** these were SERVING_STALE (LOW) with "the resolver tried to refresh it and could not … if the record changes upstream, this location will not see it", which is wrong (`q2-dnsrel-report-before-fix.txt`, `same.corp.example`).
- **Decision:** (1) `check`/`serve` also re-ask a name when any answer has TTL 0 (`compare.LooksExpired`); (2) new class **OPTIMISTIC_CACHE** (INFO): when the latest stale-signature answer is followed within 10 s by the same data with a fresh TTL, the resolver did refresh. An outage that starts after earlier refreshes stays SERVING_STALE (the reference lab's CoreDNS/Unbound case, F4). (3) SERVING_STALE now explains both readings and says how to tell them apart (`-recheck 2`).
- **Tests:** `TestREA_F18_OptimisticCacheIsNotAnOutage`, `TestOptimisticCacheWithReask`, `TestServingStaleAfterEarlierRefreshes`, `TestRoundReasksTTLZeroAnswers`. **Pass.**
- **Limit:** with no TTL-0 answer and no disagreement nothing triggers a re-ask, so AdGuard alone (TTL 30) on an agreeing name still reads SERVING_STALE with both explanations.

### F19. Upstream down: five products, five behaviours
- **REA:** `inspect_packet_capture` (ev_e12f886a…), the upstream first refused (port closed), then went silent (`lab/resolvers/blackhole.py`). Answers after the 3 s TTL ran out:

| Product | Refused | Silent |
|---|---|---|
| Pi-hole FTL v6.9 | NOERROR, TTL 0, at once | same |
| AdGuard Home v0.107.80 | NOERROR, TTL 30, at once | same |
| Knot Resolver 5.7.2 | NOERROR, **TTL 1**, after ~4 s | NOERROR, TTL 1, after ~2 s |
| BIND 9.18 | NOERROR, TTL 30, at once | first query answered after **~10 s** (the 6 s client had given up), then TTL 30 at once |
| systemd-resolved 255 | **SERVFAIL** | **no answer** within 6 s (it keeps retrying; `StaleRetentionSec` did not help in time) |

- **Gap found in dnsrel:** Knot's TTL 1 is not in the default `stale_reply_ttls` [0, 30]. Adding 1 was tried and rejected: every source that publishes TTL 1 (the pool members, resolved passing it through) then looked stale.
- **Decision:** the TTL timeline now treats a TTL **held below the TTL the same resolver handed out fresh** (Knot: 5 fresh, then 1, 1, 1) as an expired copy ("likely": the other reading is that the source lowered the TTL). Defaults stay [0, 30]. The SERVING_STALE text lists the measured TTL per product.
- **Tests:** `TestREA_F19_UpstreamDownByProduct`, `TestHeldBelowFreshTTLIsStale`. **Pass.**
- **Limits:** one run; Knot's timing comes from its own timeouts. After a client timeout the TTL timeline starts a new run, so BIND's TTL 30 after its slow first answer is not flagged as stale. Ubuntu desktops behind resolved see SERVFAIL or timeouts during an outage, not stale data.

### F15 seen again
AdGuard Home's default `load_balance` switched between the disagreeing pool members (10 switches in 48 answers); BIND and Knot switched 1-3 times per run; Pi-hole and resolved stayed on one. dnsrel's flapping check (F15) caught AdGuard; the flapping note now names the measured products (`TestREA_F15b_AdGuardLoadBalanceFlaps`).

### Verdicts lab (2026-12-23): F20-F22
`lab/verdicts-lab.sh` (`docs/evidence/verdicts-run/`, REA results in `docs/evidence/rea-verdicts/`, script `tools/rea_analyze_verdicts.py`), loopback only. It checks the verdicts that are new in v0.9.0-rc3 (blocked name, slow "not found", encrypted DNS) against what real DNS software sends. The upstream answers real names at once and says NXDOMAIN after 3 s.

| Product | Version | License | How obtained | REA identity call |
|---|---|---|---|---|
| dnsmasq | 2.91 (Ubuntu `2.91-0ubuntu0.24.04.2`) | GPL-2.0/3.0 | apt | `inspect_elf_notes` ev_379b48cd… |
| Blocky | 0.38.0 | Apache-2.0 | GitHub release, SHA-256 checked | `inspect_go_binary` ev_2b1281c9…: go1.27.1, `vcs.revision=b8176d2c…` |
| AdGuard Home | v0.107.80 | GPL-3.0 | official image (`tools/fetch_oci.py`) | `inspect_go_binary` ev_8fdf2e6a… |
| Unbound | 1.19.2 | BSD-3-Clause | apt | `inspect_elf_notes` ev_3c34010d… |
| BIND 9 | 9.18.39 (Ubuntu `9.18.39-0ubuntu0.24.04.9`) | MPL-2.0 | apt | `inspect_elf_notes` ev_fd126d70… |

### F20. A blocked name: 0.0.0.0 with five different TTLs, or NXDOMAIN
- **REA:** `inspect_packet_capture` (ev_eb1eb95b…). dnsmasq, Blocky, AdGuard Home and Unbound (`always_null`) answer `0.0.0.0` for A and `::` for AAAA, with TTL 0, 21600, 10 and 3600. BIND's response policy zone (`CNAME .`) answers NXDOMAIN.
- **Gaps found in dnsrel** (`plain-report-before-fix.txt`): when two servers blocked a name and one of them was dnsmasq, its TTL 0 was read as SERVING_STALE ("serves answers past their expiry"). A server that blocks with 0.0.0.0 next to one that blocks with NXDOMAIN was OUTCOME_DIFFERENCE, MEDIUM.
- **Decision:** a dead-end answer is never stale, and a dead-end answer next to "does not exist" is BLOCKED_NAME. NXDOMAIN next to a public address stays OUTCOME_DIFFERENCE, because it can also be a missing record; the text now names a filter as a possible reason.
- **Tests:** `TestREA_F20_BlockedNameByProduct`, `TestBlockedNameIsNotStale`. **Pass.**

### F21. A slow "not found" looks fine when the server answers the repeated question too
- **REA:** `inspect_packet_capture` (ev_6976c39a…), dnsrel asking at 0 s and again at 2 s. dnsmasq, AdGuard Home and (in one of two rounds) Unbound answered at 3.0 s, while the second try was waiting. BIND answered NXDOMAIN after 8.2 s. Blocky answered SERVFAIL 6.0 s after each question. In the other round Unbound sent no reply at all.
- **Gap found in dnsrel:** dnsmasq and AdGuard Home were "missing-name check: OK" although a client waits 3 s. Only a server that lets both tries time out was called slow.
- **Decision:** "not found" that arrives during a later try, at least 0.5 s into it, counts as slow. A quick reply to the second try still means a lost packet.
- **Tests:** `TestREA_F21_SlowNotFoundByProduct`, `TestSlowNotFoundDuringLaterTry`. **Pass.**
- **Limits:** dnsrel stops after 6 s, so BIND's 8.2 s and Blocky's late SERVFAIL are both reported as no answer.

### F22. DNS over HTTPS against BIND and Unbound
- **REA:** `inspect_packet_capture` (ev_d8f9b157…, ev_df4c5b42…). BIND's session keys are stored in the capture, so its HTTPS is readable: `POST /dns-query`, `application/dns-message`, HTTP/2, DNS id 0 (RFC 8484 section 4.1), status 200 with the right address. For Unbound REA sees only the TLS handshake (it has no key log); dnsrel's own report shows its answers.
- **Gap found in dnsrel:** a timeout over HTTPS was described as "over UDP". Fixed.
- **Tests:** `TestREA_F22_DoHRequest`, `TestNoReplyTextNamesHTTPS`. **Pass.**
- **Limits:** a lab certificate and loopback. Public encrypted DNS was checked on a Windows laptop, not with REA. The website certificate check (`probe.CheckSite`) has no REA evidence.

### F23. An expired alias next to a valid address: only the alias gets the stale TTL
- **Question:** `www.baidu.com` was called "old answer" on a laptop, because its alias is published with TTL 30, a known stale TTL. Would it be right to require that TTL on every record of the answer?
- **Run:** `lab/stale-chain-lab.sh` (`docs/evidence/stale-chain-run/`), loopback only. Published: alias 3 s, address 300 s. The upstream then stops.
- **REA:** `inspect_go_binary` (AdGuard Home v0.107.80, ev_8fdf2e6a…), `inspect_elf_notes` (dnsmasq 2.91 ev_379b48cd…, Unbound 1.19.2 ev_3c34010d…, BIND 9.18.39 ev_fd126d70…), `inspect_packet_capture` (ev_c083ee91…). Results in `docs/evidence/rea-stale-chain/`, script `tools/rea_analyze_stale_chain.py`.

| Product | Alias, expired | Address, still valid |
|---|---|---|
| Unbound, BIND | 30 | 292, 289, 286 (counts down) |
| AdGuard Home | 30 | 30 |
| dnsmasq | 0 | 0 |

- **Decision:** no. That rule would hide real stale answers from Unbound and BIND. Instead, an answer in which another record does not count down was fetched just now, so it is not stale.
- **Tests:** `TestREA_F23_StaleTTLIsPerRecord`, `TestShortAliasIsNotStale`. **Pass.**
- **Limit:** a resolver that fetches only the alias again and keeps the address in its cache looks exactly like Unbound serving a stale alias, so such a name can still get this LOW note.

### F24. A company VPN: local names have TTL 0, and "1.1.1.1" can know them
- **Question:** a laptop on a company VPN got red and yellow verdicts for ordinary company names. What do real programs send there, and can the TTL or the answering address tell a fault from a normal company network?
- **Run:** `CAPTURE=1 lab/vpn-lab.sh full-redirect` (`docs/evidence/vpn-run/`): WireGuard (userspace, b3bc704ef0ee), dnsmasq 2.91 as company DNS, Unbound 1.19.2 as 1.1.1.1 and 8.8.8.8, all in network namespaces. The company answers every DNS question itself.
- **REA:** `inspect_go_binary` (WireGuard, ev_8c04447f…), `inspect_elf_notes` (dnsmasq ev_379b48cd…, Unbound ev_3c34010d…), `inspect_packet_capture` (inside the VPN ev_6f634b76…, internet line ev_cec67f5e…). Results in `docs/evidence/rea-vpn/`, script `tools/rea_analyze_vpn.py`.
- **Found:** dnsmasq sent its own records (`intranet`, `portal`) with TTL 0 every time, and forwarded ones with a TTL that counts down from 300. Questions to 1.1.1.1 were answered as 1.1.1.1 with the inside address 10.20.0.80. The company's internet line showed only WireGuard packets and questions about public names; no inside name left in plain DNS.
- **Decision:** TTL 0 on an internal name is not a stale copy. A private address is judged by whether servers outside know the name and by the certificate at the inside address, not by which server gave it.
- **Tests:** `TestREA_F24_LocalNamesOnAVPN`, `TestInternalName`, `TestInternalNameWithTTLZeroIsNotStale`, `TestCompanyNamesOnAVPN`.
- **Limit:** simulated company on Linux. Windows' choice of DNS server with a commercial VPN client is not covered.

### F25. Few programs say why they give no address
- **Question:** a server can add its own reason to a reply (EDE, RFC 8914), for example "blocked". Which programs really do, how do they answer the IPv6 question for a name with only an IPv4 address, and does dnsrel's DNS over TLS work with them?
- **Run:** `lab/reasons-lab.sh` (`docs/evidence/reasons-run/`), loopback only, EDNS on. Reasons are turned on where the program has a setting for it (Blocky `ede.enable`, Unbound `ede: yes`).
- **REA:** `inspect_go_binary` (Blocky 0.38.0 ev_2b1281c9…, AdGuard Home v0.107.80 ev_8fdf2e6a…), `inspect_elf_notes` (dnsmasq 2.91 ev_379b48cd…, Unbound 1.19.2 ev_3c34010d…, BIND 9.18.39 ev_fd126d70…), `inspect_packet_capture` (blocked ev_0ddc6816…, dead source ev_ae232453…, IPv6 question ev_f7ee34f4…, TLS ev_9fea0317…, plain ev_ebe1a725…). Results in `docs/evidence/rea-reasons/`, script `tools/rea_analyze_reasons.py`.

| Product | Blocked name, answered NXDOMAIN | Source of the name is dead | IPv6 question, IPv4-only name |
|---|---|---|---|
| Blocky | reason 15 "BLOCKED (lab: ads.corp.example)" | SERVFAIL, no reason | empty answer |
| Unbound | no reason | SERVFAIL, once with reason 0 "other error" without text | empty answer |
| AdGuard Home, BIND | no reason | SERVFAIL, no reason | empty answer |
| dnsmasq | no reason | no reply | empty answer |

- **Gap found in dnsrel:** Unbound's reason 0 without text was shown as "the server's own reason", which tells nobody anything. It is ignored now.
- **Decision:** a reason 15, 16 or 17 together with no public address is BLOCKED_NAME. Without a reason, NXDOMAIN next to a public address stays OUTCOME_DIFFERENCE: silence proves nothing. "Does not exist" for the IPv6 question of a name that has an IPv4 address is a server fault, because every product sends an empty answer.
- **DNS over TLS:** BIND's session keys are stored in the capture. It received both questions over TLS and answered; no plain DNS question reached the TLS servers after that.
- **Tests:** `TestREA_F25_ServerReasons`, `TestServerSaysItBlocks`, `TestEDE`, `TestDoTQuery`, `TestIPv6`. **Pass.**
- **Limits:** a lab certificate and loopback. Other settings and versions can send other reasons.

## Limits of this evidence
- One lab run on loopback with short TTLs (10–30 s). Rotation counts and stale timing depend on timing, so re-running the lab gives different numbers. The acceptance tests compare the two channels on the same committed run.
- Unbound and CoreDNS ran with the settings in `lab/`. Other settings (for example `serve-expired-client-timeout`, `prefetch`, `cache-min-ttl`) change what you'd see.
- REA's pcap view is TShark's dissection of the capture. It shows what was on the wire, not why. The "why" (background refresh, round robin) comes from upstream docs and config defaults, and is labelled non-REA above.

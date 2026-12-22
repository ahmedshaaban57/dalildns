# REA ANALYSIS REPORT (Reverse Engineer Anything)

**Audit date:** 2026-12-12 · **Audited commit:** `22b2047` · **REA:** `rea-agents` 7.1.0 (github.com/morluto/rea, npm `rea-agents`, MIT)

**Labels.** **[REA-NOW]** = a call I made during this audit. **[REA-SAVED]** = a call made by earlier sessions, saved under `evidence/rea*/` with an REA evidence ID. **[REPRO]** = an earlier analysis I re-ran during this audit with the same result. **[NON-REA]** = source inspection, docs, our own runs without REA. Nothing in this file is simulated or invented. If something was not done with REA, it says so.

## 1. Status answers

| Question | Answer |
|---|---|
| Was REA installed? | **Yes.** `tools/rea/package.json` pins `rea-agents` 7.1.0 with a lockfile. [REA-NOW] `npm ci` installed it in the audit copy; `rea.mjs --version` → `7.1.0`. Not installed globally. |
| Connected to the session? | **Not as a claude.ai connector.** It runs as a local stdio MCP server, started by `tools/rea_mcp.py` (Python stdlib, no SDK). [REA-NOW] `initialize` → server `rea 7.1.0`, protocol `2025-06-18`; `tools/list` → **285 tools**. |
| Actually used? | **Yes.** 21 saved analysis calls + `search_guidance` from earlier sessions, 2 new calls in this audit, and 3 analyses re-run with the same results. |
| REA tools called (all sessions) | `search_guidance`, `inspect_packet_capture`, `inspect_pcap_capture`, `inspect_go_binary`, `inspect_elf_notes`, `capture_process_scenario` |
| Engines available | REA's TShark capture adapter (TShark 4.2.2 with `prlimit` sandboxing), Go build-info parser, ELF note parser, process-scenario runner (pseudo-terminal capture), analysis-view projections. 285 tools are listed; only the six above were used. |

## 2. What was analysed

| Artifact | Version / identity | License | How obtained |
|---|---|---|---|
| CoreDNS | 1.15.0 official release tgz, sha256 `2495c5b8…6ab8cd`; binary sha256 `190dccd1…2f59`; vcs.revision `a6fde3fe339c…` | Apache-2.0 | GitHub release, checksum verified (again in this audit) |
| Unbound | 1.19.2 (Ubuntu 24.04 `1.19.2-1ubuntu3.12`) | BSD-3-Clause | apt |
| blackbox_exporter | 0.30.0 release tgz, sha256 `91a606bb…845c`, revision `7e14eb2d…` | Apache-2.0 | GitHub release, checksum verified |
| respdiff | git `1ebb5cc0cda1…f908` (2026-03-05) | GPL-3.0 | git clone, run as an external program |
| glibc | 2.39 (Ubuntu 24.04), via a small `getaddrinfo` test program | LGPL-2.1 | system library |
| Captures | `evidence/lab-run/lab.pcap`, `tools-run/tools.pcap`, `serve-run/serve.pcap`, `cname-run/cname.pcap` (sha256 `a1c38942…f29e`) | ours | tcpdump during our labs |

## 3. Main table

| Application | Version | REA Tool | Analysis Performed | Findings | Feature Implemented | Evidence |
|---|---|---|---|---|---|---|
| CoreDNS (view plugin, authoritative) | 1.15.0 | `inspect_packet_capture` | Answers per client address for intranet/git, port 5301 | **F1** answer depends on client address; 10 responses | `-source`, vantage recorded, split-horizon policy | ev_b1b807e9…, `TestREA_F1_…` [REA-SAVED, REPRO] |
| CoreDNS vs Unbound (caches) | 1.15.0 / 1.19.2 | `inspect_packet_capture` | Order of api's 3 A records over 9 responses each | **F2** CoreDNS 1 order, Unbound 3 orders | ORDER_ONLY + rotation count | ev_6271799f…, ev_a266ca8c… [REA-SAVED, REPRO: `{'coredns': 1, 'unbound': 3}`] |
| Unbound serve-expired | 1.19.2 | `inspect_packet_capture` | wiki TTL sequence around a record change | **F3** one old answer, TTL 30, after expiry; then new data | Stale-serve step (fixed a real misclassification bug) | ev_ce8795cb… [REA-SAVED, REPRO] |
| CoreDNS serve_stale vs Unbound | 1.15.0 / 1.19.2 | `inspect_packet_capture` | TTL on answers with upstream down | **F4** CoreDNS TTL 0, Unbound TTL 30 | `stale_reply_ttls: [0,30]`, SERVING_STALE | ev_90496195…, ev_96aa77d0… [REA-SAVED, REPRO: `{'coredns': [0], 'unbound': [30]}`] |
| CoreDNS forward / Unbound | 1.15.0 / 1.19.2 | `inspect_packet_capture` | RD=0 queries incl. random control name | **F5** CoreDNS recurses even on control name; Unbound REFUSED or cache-only | `probe -snoop` with control name, verdicts | `evidence/rea/50-*.json`, `51-*.json` [REA-SAVED] |
| CoreDNS views | 1.15.0 | `inspect_packet_capture` | SOA serials per client | **F6** serial per view differs | SOA evidence per vantage | `60-soa-serials.json` [REA-SAVED] |
| CoreDNS binary | 1.15.0 | `inspect_go_binary` | Build metadata | go1.27.3, revision a6fde3fe (= v1.15.0 tag), 195 deps | Version pinning/identity | ev_32a03106… [REA-SAVED]; **ev_4d80acc9… [REA-NOW]** same revision, same 195 deps |
| Unbound binary | 1.19.2 | `inspect_elf_notes` | ELF notes/identity | Build identity | Identity only | ev_3c34010d… [REA-SAVED] |
| blackbox_exporter | 0.30.0 | `inspect_go_binary` + `inspect_packet_capture` | Build info; huge (100 A) probes on the wire | **F7** no EDNS, accepts TC with 29/0 records, no TCP retry, `probe_success 1` | EDNS 1232 + TCP retry, truncation recorded | ev_2534c577…, ev_92e73e54… [REA-SAVED] |
| respdiff | 1ebb5cc0 | `capture_process_scenario` | Ran `diffsum.py` on our run | **F8** 6/7 queries in `flags` bucket hiding real answer differences | Flags are notes, never decide class | ev_97779771… [REA-SAVED] |
| dnsrel serve vs blackbox (live) | — / 0.30.0 | `inspect_packet_capture` | Wire view vs exported metrics | **F9** dnsrel metrics match wire; blackbox success=1 with 29/0 | Completeness-aware `dnsrel_probe_success` | `80-serve-client-dns.json` [REA-SAVED, REPRO: dnsrel 100 answers via TCP; blackbox 29 and 0 with TC] |
| CoreDNS forward vs Unbound, CNAME-last upstream | 1.15.0 / 1.19.2 | `inspect_packet_capture` | Raw answer order through each resolver | **F10** CoreDNS relays [A,A,CNAME]; Unbound rebuilds [CNAME,A,A] | Per-vantage raw-order check | `91-cname-answer-order.json` [REA-SAVED, REPRO]; **ev_f58caca3… [REA-NOW]** 87 responses, same orders |
| glibc getaddrinfo | 2.39 | `capture_process_scenario` | Ran test program against each resolver in a private mount namespace | **F11** CNAME-last → `error -5`, exit 2 (reordering upstream and CoreDNS); OK via Unbound | `GlibcVisible` model, CNAME_ORDER_RISK, metric | `90-glibc-gai-*.json` [REA-SAVED] |

## 4. The two calls I made in this audit [REA-NOW]

Saved in project files at `audit-2026-12-12/rea/` (outside the repo, so implementation files stay untouched).

**A1. `inspect_packet_capture`** on `evidence/cname-run/cname.pcap` (sha256 `a1c389428212774f5431d5be5ac74b3ddd69a39b09f8d5ddd61840c691c6f29e`), fields frame/ip.src/qry.name/resp.type/resp.name/dns.a, filter `dns.flags.response == 1 && udp.srcport == 53 && ip.src in {127.0.0.30..33}`.
Result: evidence `ev_f58caca353026191f5052aa465724557870b0a2f07cf462b4a6f0fe7547d8b93`, **87 matching responses**, TShark 4.2.2 under prlimit. For `app.corp.example`: 127.0.0.30 (ordered upstream) `[5,1,1]` = CNAME first; 127.0.0.31 (reordering upstream) `[1,1,5]`; **127.0.0.32 (CoreDNS) `[1,1,5]`, the bad order passed through**; **127.0.0.33 (Unbound) `[5,1,1]`, rebuilt**. This independently confirms F10.

**A2. `inspect_go_binary`** on the official CoreDNS 1.15.0 binary I downloaded in this audit (tgz sha256 matched the pinned value).
Result: evidence `ev_4d80acc91120778934b5ec4b9cb11f44d0bf9f6fd0444e6a97b2820376d5b8b9` (view of parent `ev_ba040b22…`), binary sha256 `190dccd1…2f59` (same as the saved finding), ELF x86_64, Go `go1.27.3`, main module `github.com/coredns/coredns` pseudo-version `v0.0.0-20261021021732-a6fde3fe339c`, 195 dependencies, 13 build settings. REA's own limits say build metadata is not proof of runtime behaviour.

**Re-runs [REPRO]** through `scripts/verify.sh` after installing tshark, unbound and CoreDNS in the audit container: lab analysis made 12 REA calls, all with `ev_` evidence IDs, and reproduced F1–F4; CNAME capture reproduced F10; live capture reproduced F9.

## 5. Separating sources

| Kind | What |
|---|---|
| **Actual REA reverse engineering / analysis** | F1–F11 wire facts, binary build metadata, process runs (above). Note: REA was used for *behavioural and metadata* analysis. **No decompilation, disassembly or source recovery was done.** |
| **Direct source code inspection [NON-REA]** | blackbox `prober/dns.go` (no TCP fallback, no EDNS), respdiff `dataformat.py` `get_significant_field` and `compare_rrs` (membership not order), Unbound config defaults via `unbound-checkconf` |
| **Documentation research [NON-REA]** | blackbox issues #1258/#1259, Cloudflare 1.1.1.1 incident write-up (8 Jan 2026), DNS Flag Day 2020 (EDNS 1232), CoreDNS/Unbound docs |
| **Third-party libraries** | `github.com/miekg/dns` v1.1.62 (BSD-3), `gopkg.in/yaml.v3` (MIT/Apache-2.0) |
| **Independently developed** | NODATA/NXDOMAIN/timeout separation, TTL timeline reasoning, pairing window, simulators, report, `check`, the policy model |
| **Inspired by competitors** | respdiff's "same query to several resolvers" idea; blackbox's Prometheus probe model. Code was not copied from either. |

## 6. What REA could not analyse (limits)
- REA's pcap view is TShark's dissection: it shows *what* was on the wire, not *why*. The "why" comes from docs/config and is labelled non-REA.
- Only one lab run each, loopback, short TTLs (10–30 s). Timing-dependent counts change between runs.
- The CNAME-last upstream is our simulator, not the real 1.1.1.1.
- Only glibc 2.39 was tested as a client. Windows, macOS, musl, Java and Go resolvers were not.
- No Windows DNS Server, BIND, dnsmasq or commercial resolvers were analysed.
- REA is not a claude.ai connector, so it can't be called from a session that hasn't installed it in its container.

## 7. What more REA analysis would improve the project
1. `capture_process_scenario` on Windows `Resolve-DnsName`/`getaddrinfo` (needs a Windows host), musl (Alpine), macOS, Java and Go clients against CNAME-last and truncated answers → client-behaviour matrix.
2. Windows DNS Server and BIND 9 in the lab, with `inspect_packet_capture` on views/zone scopes and stale-serving.
3. A capture from a real office/VPN network (with permission), analysed by REA, to confirm lab findings hold.
4. dnsmasq / systemd-resolved (common on Linux desktops and VPN clients) for order and stale behaviour.
5. `inspect_go_binary` / ELF analysis to pin exact versions of the resolvers in use on a real network.

## 8. REA requirement status
The project's rule: a real read-only REA call per milestone, on real upstream artifacts, at least two upstream products, turned into tests. **Met for this milestone:** two fresh REA calls on real artifacts (a capture of CoreDNS + Unbound behaviour, and the official CoreDNS binary), plus 3 reproductions; 5 upstream products covered overall; every finding has a passing test.

---

# تقرير REA بالعربي المصري

**REA متثبت؟** أيوه، نسخة 7.1.0 جوه المشروع في `tools/rea` ومش متثبت على الجهاز كله. **متوصل؟** مش كـ connector في claude.ai، لكن كسيرفر MCP محلي بيشغّله سكريبت بايثون صغير اسمه `tools/rea_mcp.py`. في المراجعة دي رد وقال إنه rea 7.1.0 وعنده 285 أداة. **استخدمناه بجد؟** أيوه.

**الأدوات اللي استخدمناها:** `inspect_packet_capture` (بيقرا تسجيل الشبكة pcap ويطلّع الحقول اللي عايزها)، `inspect_pcap_capture` (ملخص للتسجيل)، `inspect_go_binary` (بيقرا بيانات البناء جوه برنامج Go: النسخة والمكتبات)، `inspect_elf_notes` (بيانات تعريف برنامج Linux)، `capture_process_scenario` (بيشغّل برنامج ويسجّل اللي بيطلعه)، و `search_guidance`.

**اللي حللناه:** CoreDNS 1.15.0، Unbound 1.19.2، blackbox_exporter 0.30.0، respdiff، و glibc 2.39، وأربع تسجيلات شبكة من المعامل.

**اللي اكتشفناه باختصار:**
- **F1:** CoreDNS بيرد حسب عنوان اللي بيسأل ← بقينا نسجّل المصدر.
- **F2:** Unbound بيلف ترتيب العناوين (3 ترتيبات في 9 ردود) و CoreDNS لأ ← ORDER_ONLY مش مشكلة.
- **F3:** Unbound بيرد بالإجابة القديمة مرة بـ TTL 30 بعد ما الصلاحية تخلص ← صلّحنا غلطة كانت بتعتبرها "غلط إعدادات".
- **F4:** CoreDNS بيحط TTL صفر و Unbound بيحط 30 للإجابات القديمة ← قبلنا الاتنين.
- **F5:** سؤال RD=0 مش دليل مع CoreDNS لأنه بيدوّر برضه ← اسم تحكم عشوائي.
- **F6:** كل view ليه رقم إصدار (serial) مختلف.
- **F7:** blackbox بيقول "نجح" وهو جاب 29 أو 0 من 100 عنوان ← إحنا بنعيد بـ TCP.
- **F8:** respdiff بيحط كل حاجة تحت "flags" فبيخبّي الاختلافات الحقيقية ← الـ flags عندنا ملاحظة بس.
- **F9:** أرقام dnsrel مطابقة للي على الشبكة، و blackbox لأ.
- **F10:** CoreDNS بيعدّي ترتيب الـ CNAME الغلط زي ما هو، و Unbound بيصلّحه.
- **F11:** glibc بيفشل مع الترتيب الغلط ← عملنا CNAME_ORDER_RISK.

**اللي عملته أنا في المراجعة دي:** مكالمتين جداد: (١) قريت تسجيل معمل الـ CNAME وطلع 87 رد، و CoreDNS فعلاً عدّى الترتيب الغلط و Unbound صلّحه، يعني F10 اتأكد تاني. (٢) قريت بيانات بناء CoreDNS 1.15.0 الرسمي وطلعت نفس النسخة ونفس الـ 195 مكتبة. وكمان أعدت 3 تحليلات قديمة وطلعت نفس النتايج.

**مهم جداً:** REA اتستخدم لتحليل السلوك وبيانات البناء، **مش** لفك كود البرامج (decompile). وكل حاجة جت من قراية كود أو docs متعلّمة إنها مش REA.

**REA ما قدرش يعمل إيه؟** ما يقولش "ليه" السيرفر عمل كده، بيقول "عمل إيه" بس. اتجرب على معمل واحد بأوقات قصيرة. ما جربناش Windows ولا macOS ولا BIND ولا Windows DNS Server.

**إيه اللي يحسّن المشروع؟** نجرب عملاء تانيين (Windows، macOS، musl، Java)، ونضيف Windows DNS Server و BIND للمعمل، ونحلل تسجيل من شبكة حقيقية بإذن.

**شرط REA بتاعك:** متحقق للمرحلة دي: مكالمتين حقيقيتين جداد على منتجات حقيقية، و5 منتجات اتغطت، وكل اكتشاف ليه اختبار ناجح.

---

## Update 2026-12-14: two more upstreams (dnsmasq, Blocky) and the Windows build

All calls were real, read-only REA 7.1.0 calls through `tools/rea_mcp.py`. Raw results are in `evidence/rea-forwarders/` and `evidence/rea-windows/`.

| # | Artifact | REA tool | Input | Result | Turned into |
|---|---|---|---|---|---|
| 1 | Blocky 0.38.0 release binary (Apache-2.0, tgz sha256 `22811303…9536`) | `inspect_go_binary` | `/usr/local/bin/blocky` | go1.27.1, module v0.38.0, `vcs.revision=b8176d2c…` (= the v0.38.0 tag), `vcs.modified=false`, CGO off | identity pinned in `TestREA_F14…` |
| 2 | dnsmasq 2.91, Ubuntu `2.91-0ubuntu0.24.04.2` (GPL) | `inspect_elf_notes` | `/usr/sbin/dnsmasq` | sha256 `c3104fc7…efe2`, GNU build-id | identity |
| 3 | `evidence/forwarders-run/forwarders.pcap` | `inspect_packet_capture` | responses to clients from the upstream, dnsmasq, Blocky | dnsmasq: CNAME-last on the cache miss, CNAME-first from cache. Blocky: CNAME-last always | **F14**, bug fix: CNAME check now looks at every answer |
| 4 | same capture | `inspect_packet_capture` | `pool.corp.example` answers | Blocky switched 27 times in 48 answers; dnsmasq 0 switches | **F15**, bug fix: flapping is INTERMITTENT, not stale cache |
| 5 | same capture | `inspect_packet_capture` | `stale.corp.example` after the upstream stopped | dnsmasq NOERROR TTL 0; Blocky SERVFAIL | **F16**, default stale TTLs confirmed |
| 6 | dnsrel.exe (our own Windows build) | `inspect_go_binary`, `inspect_pe_imports`, `inspect_binary_hardening` | `dist/dnsrel-windows/dnsrel.exe` | windows/amd64, CGO off, imports only kernel32.dll, ASLR + DEP, unsigned | `TestREA_WindowsExeLoadsOnPlainWindows`, SmartScreen note in the read-me |

**Limits:** one 30-second loopback run with simulated upstreams; dnsmasq may switch upstreams over longer periods; Blocky ran with defaults only. REA shows what was on the wire, not why.

### Next upstreams worth analysing with REA
Pi-hole FTL, AdGuard Home, systemd-resolved, Knot Resolver and BIND 9 were done on 2026-12-15 (see the update below). Still open:
1. **Windows DNS Client / Windows Server DNS**: needs a Windows machine (REA has PE and `sample_windows_process` tools).
2. **Technitium DNS Server** and **PowerDNS Recursor**: other common office resolvers, same three questions.
3. A capture from a real office or VPN network (with permission).

### بالمصري (تحديث 14 ديسمبر)
حللنا بـ REA برنامجين جداد بيستخدموهم مكاتب وبيوت كتير قدام سيرفر الـ DNS: **dnsmasq 2.91** و **Blocky 0.38.0**، وكمان فحصنا ملف dnsrel.exe بتاع ويندوز.
- **F14:** dnsmasq بيعدّي ترتيب الـ CNAME الغلط في أول سؤال بس (قبل الكاش)، وبعدين بيصلّحه. Blocky بيعديه غلط على طول. dnsrel كان بيبص على آخر إجابة بس فكان بيفوّت مشكلة dnsmasq، **واتصلحت**.
- **F15:** لو السيرفرين اللي ورا Blocky مختلفين، Blocky بيقلب بينهم (27 مرة في 48 إجابة). dnsrel كان بيسميها "كاش قديم واتحل" وده غلط، **واتصلحت** وبقت INTERMITTENT. dnsmasq فضل على سيرفر واحد.
- **F16:** لما السيرفر يقع، dnsmasq بيرد بالقديم بـ TTL صفر و Blocky بيرد SERVFAIL. الإعداد الافتراضي عندنا بيفهم ده.
- **dnsrel.exe:** محتاج kernel32.dll بس، ومن غير مكتبات C، وفيه حماية ASLR و DEP، بس مش موقّع، فويندوز هيطلع تحذير أول مرة (مكتوب إزاي تعدّيه في ملف القراية).

## Update 2026-12-15: five more upstreams (Pi-hole FTL, AdGuard Home, systemd-resolved, Knot Resolver, BIND 9)

All calls were real, read-only REA 7.1.0 calls through `tools/rea_mcp.py` (server answered `rea 7.1.0`). Raw results are in `evidence/rea-resolvers/` (8 calls, every result has an `ev_` evidence ID); the capture and dnsrel's own runs are in `evidence/resolvers-run/`. Details per finding: `docs/rea-findings.md` F17-F19.

| # | Artifact (version, license) | REA tool | Input | Result | Turned into |
|---|---|---|---|---|---|
| 1 | AdGuard Home v0.107.80 (GPL-3.0), official Docker Hub image, binary sha256 `6943f049…f0f1` | `inspect_go_binary` | `tools/upstream/adguardhome-v0.107.80/AdGuardHome` | go1.27.3, CGO off, trimpath, dnsproxy v0.83.2; no vcs stamp | identity pinned in `TestREA_F17…` |
| 2-5 | Pi-hole FTL v6.9 (EUPL-1.2, Docker Hub image), Knot Resolver 5.7.2 (GPL-3.0, apt), BIND 9.18.39 (MPL-2.0, apt), systemd-resolved 255 (LGPL-2.1, apt) | `inspect_elf_notes` | the four binaries | GNU build-ids; resolved's FDO note says `systemd 255.4-1ubuntu8.19` | identity |
| 6 | `evidence/resolvers-run/resolvers.pcap` | `inspect_packet_capture` | answers for `app`/`chain` from each server | AdGuard: CNAME-last always. Pi-hole: on the cache miss only. Knot, BIND, resolved: CNAME-first | **F17**: BY LOCATION section, product table in next steps |
| 7 | same capture | `inspect_packet_capture` | `pool`/`same` answers with TTLs | AdGuard TTL 30 and Pi-hole TTL 0 on expired entries with a healthy upstream, fresh TTL 1 a moment later; AdGuard switched pool answers 10 times | **F18** bug fix: OPTIMISTIC_CACHE instead of "could not refresh"; TTL-0 answers are re-asked |
| 8 | same capture | `inspect_packet_capture` | `stale` answers, upstream refused then silent | Pi-hole TTL 0, AdGuard 30, BIND 30 (first silent answer after ~10 s), Knot TTL 1 after 2-4 s, resolved SERVFAIL or nothing | **F19** fix: TTL held below the fresh TTL counts as stale (Knot), defaults unchanged |

**dnsrel changes:** BY LOCATION in text/Markdown/HTML/JSON reports; new class OPTIMISTIC_CACHE (INFO); re-ask on TTL 0; Knot's held TTL recognised; SERVING_STALE and flapping texts name the measured products. 10 new tests, 93 in total, all pass; `scripts/verify.sh` passes and re-runs this REA analysis.

**Limits:** one loopback run per question with simulated upstreams and short TTLs; flapping counts vary between runs (BIND and Knot switched 1-3 times per run). REA shows what was on the wire, not why; the "why" (optimistic caching, retry timers) is from product docs and config, not REA. No decompilation was done.

### بالمصري (تحديث 15 ديسمبر)
حللنا بـ REA خمس برامج جداد بتقف بين الأجهزة والسيرفر: **Pi-hole** و **AdGuard Home** و **systemd-resolved** (اللي في أوبونتو) و **Knot Resolver** و **BIND**.
- **F17:** لو السيرفر اللي فوق بعت الـ CNAME في الآخر، AdGuard بيعديه غلط على طول، و Pi-hole في أول سؤال بس، والتلاتة التانيين بيصلّحوه. dnsrel كان بيطلع 12 مشكلة HIGH لنفس السبب، فعملنا قسم **BY LOCATION** بيقولك مين السبب بالظبط.
- **F18:** AdGuard و Pi-hole بيردوا بالإجابة القديمة وبعدين يجددوها في الخلفية حتى لو السيرفر شغال (ده اسمه optimistic cache). dnsrel كان بيقول "السيرفر مش قادر يجدد" وده **غلط، واتصلح**: بقى يسأل تاني ويقول OPTIMISTIC_CACHE (معلومة بس، مش مشكلة).
- **F19:** لما السيرفر يقع، كل برنامج بيتصرف بشكل: Pi-hole بـ TTL صفر، AdGuard و BIND بـ 30، Knot بـ 1 بعد ما يستنى 2-4 ثواني، و systemd-resolved بيقول SERVFAIL أو مبيردش. dnsrel مكانش بيفهم الـ TTL 1 بتاعة Knot، **واتصلحت**.


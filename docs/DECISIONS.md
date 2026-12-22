# Decision log

Choices made while building, why, and how to undo each one. Most were made on
20 to 22 Dec 2026.

| # | Phase | Decision | Why | How to undo |
|---|---|---|---|---|
| D1 | 0 | Renamed the old `docs/decisions.md` (a table of capabilities and tests) to `docs/CAPABILITIES.md`, and use `docs/DECISIONS.md` for this log. | On Windows, `decisions.md` and `DECISIONS.md` are the same file name, so both could not live in one folder. | `git mv docs/CAPABILITIES.md docs/decisions.md` |
| D3 | 1 | CDN names get their own policy list (`cdn:`) and class `CDN_DIFFERENCE` (OK), instead of a heuristic that guesses CDNs. A private or reserved address for a CDN name is still HIGH. | Guessing could hide a real hijack; an explicit list is safer and easy to extend. | Edit `fixtures/router-vs-cloudflare.yaml`. |
| D5 | 2 | Must-haves B1-B4 are on by default in `check`, `serve` and `agent` (missing-name test uses `<random>.com`, 2 UDP tries, CD=1 retry on SERVFAIL, plain-DNS retry after EDNS timeouts). The demo keeps 1 try and no missing-name test. | They make verdicts more correct; each has an off switch (`-nx-probe=false`, `-tries 1`, `-cd-retry=false`). The missing-name test sends one extra query per server per round to the real `.com` zone. | Flags. |
| D8 | 3 | With 100% UDP loss and TCP open, dnsrel reports a timeout and does not try TCP. Kept as is and documented. | dig and kdig do the same; a server that only answers TCP is broken for normal apps too, so "timeout" is the honest verdict. | Future work. |
| D9 | 5 | The GUI builds its CDN list in code from its 10 common names, and is a new `dnsrel gui` command (internal/gui) that reuses the live page's look (shared CSS) and the same check engine, instead of adding forms to `serve`. Opening dnsrel.exe with no arguments starts it. | `serve` is the long-running monitor with metrics and a token login; mixing a one-shot form into it would weaken both. | Use `dnsrel serve` for monitoring as before. |
| D10 | 5 | The GUI listens on 127.0.0.1 only, refuses other Host headers, and needs a per-page token to start a check. | Stops other web sites from using it through your browser (DNS rebinding, cross-site requests). | `-allow-remote` (hidden) for experts. |
| D11 | 6 | All numbered .bat launchers removed, including the demo, live page, history, self-test and router check. Their jobs are in the GUI or in `dnsrel.exe selftest` / `demo` / `serve` from Command Prompt. | The plan asks for one START_DNSREL.bat. | Not planned. |
| D12 | 7 | The old beginner guides (EN/AR) were removed instead of being rewritten. | They describe the removed launchers step by step; the new READ-ME.txt / READ-ME-AR.txt in the zip replace them. | Rewrite later if wanted. |
| D15 | laptop fixes | `dnsrel compare` lines up runs taken one after the other when the policy file sets no `pair_window_seconds`; `check`, `serve` and the GUI keep the 60 s window. | Switching a VPN takes minutes. In live monitoring a silent agent's old answers must not be compared with new ones. | Set `pair_window_seconds` in the policy file. |
| D16 | laptop fixes | Answers with different CNAMEs but the same final records count as MATCH, with a note. | The owner's router leaves the CNAME out when it answers from its cache; programs connect to the same address. | `probe.EffectiveAnswers`. |
| D17 | GUI | The name is DalilDNS / دليل DNS ("dalil" means guide, directory and evidence). The command, Go module and file names stay `dnsrel`. | Confirmed by the owner on 22 Dec 2026; no other DNS project, npm or PyPI package with this name was found on 22 Dec 2026. | One file: `internal/brand/brand.go`, plus the titles of the read-me files. |
| D18 | GUI | The page speaks English and Egyptian Arabic; expert details and downloaded reports stay English. | Findings quote protocol terms and raw evidence that network staff search for in English. | `internal/gui/i18n.js`, `internal/gui/arabic.go`. |
| D19 | GUI | When one server disagrees with two or more that agree, the summary says so once, naming the odd one. | Listing every pair repeated the same problem. The pairs are still under Expert details. | `oddOnesOut` in `internal/gui/verdict.go`. |
| D20 | compare | A low TTL that stays the same counts as stale serving only after the last copy with more time left could have expired. | 8.8.8.8 returned TTL 300, 16, 16 within 22 s: several caches behind one address, wrongly called stale. | `heldCopyCouldHaveExpired` in `internal/compare/temporal.go`. |
| D21 | GitHub | The workflows start by hand only. | The owner does not want automatic CI runs. Tests run locally (`scripts/verify.sh`, `make hard`). | Add `push:` and `pull_request:` back in `.github/workflows/ci.yml`. |
| D22 | licence | MIT, copyright Ahmed Shaaban. | The owner chose it on 22 Dec 2026: short, widely known, and it keeps the author's name. Every library in the program allows it. | `LICENSE`; the Windows zip carries it as `LICENSE.txt`. |

## Test tools

Only for tests, never part of the program.

| Tool | Version | Source | License | Download | Installed | Running total (installed) |
|---|---|---|---|---|---|---|
| Unbound, BIND 9 (named + dig), knot-dnsutils (kdig), dnsmasq, PowerDNS Recursor, iproute2 (ip, tc), tcpdump, plus their Ubuntu library dependencies | unbound 1.19.2, bind9 9.18.39, kdig 3.3.4, dnsmasq 2.91, pdns-recursor 4.9.3, iproute2 6.1.0, tcpdump 4.99.4 | Ubuntu 24.04 official archive (apt) | BSD-3 (Unbound), MPL-2.0 (BIND), GPL-3 (Knot utils), GPL-2/3 (dnsmasq), GPL-2 (PowerDNS), GPL-2 (iproute2), BSD-3 (tcpdump) | 12.4 MB | about 45 MB | about 45 MB |
| CoreDNS (release binary, kept in gitignored tools/bin) | 1.15.0 | github.com/coredns/coredns releases, SHA-256 checked by scripts/fetch-upstream.sh | Apache-2.0 | 23 MB | 75 MB (+23 MB tgz kept) | about 143 MB |
| tshark + Wireshark libraries, musl-tools (pulled in by scripts/fetch-upstream.sh) | tshark 4.2.2, musl 1.2.4 | Ubuntu 24.04 official archive (apt) | GPL-2.0 (Wireshark), MIT (musl) | about 40 MB | about 160 MB | about 305 MB |
| Technitium DNS Server (rootfs of the official Docker image, unpacked into gitignored tools/technitium by tools/fetch_technitium.sh, run in a chroot; includes its own .NET 10 runtime) | 15.6.2, image `technitium/dns-server` linux/amd64 manifest `sha256:1d5330f2...a892f` | Docker Hub official image, every layer SHA-256 checked | GPL-3.0 | 112.9 MB | about 276 MB | about 581 MB |
| DNSViz with dnspython 2.9.2 and cryptography 51.0.1 (venv in gitignored tools/dnsviz-venv, tools/fetch_dnsviz.sh; pygraphviz left out) | 0.11.2 | PyPI (official registry) | GPL-2.0+ (DNSViz), ISC (dnspython), Apache-2.0/BSD (cryptography) | about 6 MB | about 36 MB | about 617 MB |

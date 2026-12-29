# DalilDNS

**Is my DNS working, and why do two places get different answers?**
[اقرأ بالعربي](README.ar.md)

DalilDNS asks several DNS servers the same questions (your computer's own DNS,
your router, 1.1.1.1, 8.8.8.8, an office or VPN server), compares the answers,
and tells you in plain words if something is wrong and what to do about it.
Every finding comes with its evidence.

*Dalil* (دليل) is Arabic for guide, directory and evidence. The program file and
the command are called `dnsrel`.

![The result page after a practice check: three planted problems, each with what it means and what to do](docs/screenshots/problems.png)

- **Made for people who don't know DNS.** One green, amber or red answer, in English or Arabic. Expert details are one click away.
- **Careful with its verdicts.** A timeout is never read as "the name does not exist", normal address differences of big sites are not alarms, and an old cached answer is not called a wrong setting.
- **Private.** It runs on your computer, needs no account and no installation, and sends DNS questions only to the servers you pick. When they give different addresses for a website, it also connects to those addresses to see whether they are really that site; it opens no page.
- **Checks for tampering.** It also asks one server over encrypted DNS, whose answers nobody can change on the way, and says so when every ordinary server gives something else. It looks at the hosts file of your computer too, which malware likes to change.
- **More for experts.** The command line does scripted checks, live monitoring with Prometheus metrics, webhook alerts and remote agents.

## Quick start

**Windows**

1. Download `dnsrel-windows.zip` from the [Releases](../../releases) page, right-click it and choose **Extract All...**.
2. Open the extracted folder and double-click **START_DNSREL.bat**. Your browser opens the page.
3. Click **Check my DNS**.

Windows may show "Windows protected your PC" the first time, because the file is
not signed. Click **More info**, then **Run anyway**.

**Linux and macOS** (needs [Go](https://go.dev/dl/) 1.26 or newer)

```
git clone https://github.com/ahmedshaaban57/dalildns
cd dalildns
go run ./cmd/dnsrel gui
```

It has been tested on Linux; for macOS we only checked that it builds. No problems on your network? Click **Try a practice check** to see what they look
like: it uses three made-up servers inside the program.

## What it looks like

| Pick websites and servers | Everything is fine |
|---|---|
| ![Set-up page](docs/screenshots/setup.png) | ![Green result](docs/screenshots/fine.png) |

| Every answer, dark theme | Arabic |
|---|---|
| ![Table of every answer](docs/screenshots/answers-dark.png) | ![Result page in Arabic](docs/screenshots/arabic.png) |

These pictures were taken with simulated DNS servers, so the addresses are not real.

## What it can find

| Label | Means |
|---|---|
| NXDOMAIN_REWRITING | A server gives an address for names that do not exist (often an ads page). |
| MISSING_NAME_NO_ANSWER | A server answers real names but never says "not found" for names that do not exist: it stays silent or takes seconds (apps wait for the full timeout), or replies with an error. |
| DNSSEC_FAILURE_LIKELY | A server refuses a name because its DNSSEC signatures do not check out. |
| UNEXPECTED_DIFFERENCE | Two servers give different addresses and nothing explains why. |
| OUTCOME_DIFFERENCE | One server says "does not exist" (or SERVFAIL) while the other answers. |
| BLOCKED_NAME | A server answers with a dead-end address (0.0.0.0), as ad blockers and filters do on purpose. |
| INTERNAL_NAME | A company, VPN or home name with its own address inside the network. Normal; a warning when it also has a public address and nothing proves the inside one. |
| CNAME_ORDER_RISK | Same data, but in an order that breaks some programs (glibc). |
| INCONCLUSIVE | A server did not answer; it says how long it waited and how often it tried. |
| SERVING_STALE, RESOLVED_STALE_CACHE_LIKELY, INTERMITTENT_DIFFERENCE, EDNS_DROPPED | Caching and flaky-path problems, explained with the TTL timeline. |
| CDN_DIFFERENCE, DECLARED_SPLIT_HORIZON, ORDER_ONLY, MATCH | Normal: big sites served from many places, intended differences, or full agreement. |

The page also says when the hosts file sends a website somewhere else, when a server handles IPv6 questions badly, and, if the server tells, its own reason for not giving an address.

The full list, every command (`check`, `probe`, `compare`, `serve` for live
monitoring with Prometheus metrics, `agent` for remote sites, `demo`), the
policy file and the observation format are in [docs/REFERENCE.md](docs/REFERENCE.md).

## How we know the verdicts are right: hard tests

`make hard` (about 2 to 3 minutes, Linux, root) runs the program against real resolvers that
each have one known fault, re-asks every answer with dig and kdig as
independent oracles, has DNSViz re-check the DNSSEC signatures, injects loss and delay, and feeds it malformed and
hostile replies. Full report with root causes: [tests/hard/HARD_TESTS_REPORT.md](tests/hard/HARD_TESTS_REPORT.md).

| Area | Cases | Passed | Failed | Waiting |
|---|---|---|---|---|
| Known-answer lab: Unbound, CoreDNS, BIND, PowerDNS Recursor, dnsmasq, Technitium with split horizon, stale cache, serve-stale, NXDOMAIN rewriting, dropped missing names, blocked names, SERVFAIL, timeouts, CNAME order, truncation + TCP, DNSSEC failure | 18 | 18 | 0 | 0 |
| dig / kdig oracle (same queries, same servers) | 46 + 46 comparisons | 92 | 0 | 0 |
| DNSViz oracle (checks the DNSSEC signatures itself) | 2 | 2 | 0 | 0 |
| Public resolvers 1.1.1.1, 8.8.8.8, 9.9.9.9 on the Tranco top 100 | 1 | | | 1 (needs open internet DNS) |
| Packet loss and delay (our fault proxy) | 6 | 5 | 0 | 1 (real `tc netem`, needs a kernel module) |
| Malformed and hostile replies, via the probe and via `check` | 28 | 28 | 0 | 0 |
| Fuzzing (6 targets, 50 s each, 4.9 million runs) | 6 | 6 | 0 | 0 |

Other checks, all run on 29 December 2026: 268 normal tests; 46 situations of a laptop
with a company VPN (`make vpn-lab`); every message of the page for 200 combinations of faulty servers, names and lost packets (`make messages-test`); 392 checks of the page in a real browser, every button in both
languages (`make page-test`); planted bugs (`scripts/mutate.py`); no known vulnerability in the libraries (`govulncheck`).
Comparing 10,000 names takes 1.3 seconds and 225 MB of memory, 50,000 names 7.3 seconds and 1.2 GB.

The first runs of the hard tests found 6 real bugs (stale serving missed right after
expiry; a stale cache last seen at TTL 0 called transient; incomplete, padded,
wrong-question and QR=0 replies accepted as answers; a bare "EOF" when the TCP
retry failed). All 6 are fixed, each with a regression test.

## Honest limitations

- It sees only the places you run it from. It does not check a zone's own setup (delegation, glue) the way Zonemaster does, and its DNSSEC check is a hint (SERVFAIL that goes away with CD=1), not a full validation like DNSViz.
- Encrypted DNS means DNS over HTTPS and DNS over TLS, not QUIC. Networks that block it get a note, and then changed answers cannot be detected. With UDP completely blocked and TCP open, it reports a timeout and does not switch to TCP (like dig and kdig).
- The table on the page shows IPv4 addresses. IPv6 addresses are compared in the background and mentioned only when something is proved wrong. The command line can ask for other types.
- Different addresses for a website are settled by its security certificate (port 443). A site without HTTPS, or any site on a network that opens secure connections, cannot be settled that way and shows as "could not confirm". The command line does not make this check.
- The missing-name check asks one random `.com` name per server per round; on a network that blocks the public internet that name cannot be judged.
- Windows' per-name DNS rules (NRPT, used by Tailscale and some other VPNs) are not read, so names that only those rules can find are not checked.
- The page, encrypted DNS and the verdicts of v0.9.0-rc5 were checked on one Windows laptop, with 163 popular names, Tailscale and a made-up company name. The other VPN situations were tested on Linux only, with a simulated company behind WireGuard (`lab/vpn-lab.sh`); a real company network, commercial VPN clients (Cisco AnyConnect, GlobalProtect) and macOS have not been tested.
- Checking a company name also asks the public servers you picked about it, so they see that name. Untick them if the name itself is a secret.
- Not run in this version: the automatic test against public resolvers on 100 popular sites (needs open DNS), and the one with real kernel packet loss (needs a kernel module; it passed on 21 December).
- False IPv6 addresses were tested with simulated servers only, and "changed on the way" only in the lab.

How it compares with dig, doggo, q, DNSDiag, Digger, DNSViz, Zonemaster, respdiff,
blackbox_exporter, OONI, GRC DNS Benchmark, ThousandEyes and others:
[docs/COMPETITOR_STUDY.md](docs/COMPETITOR_STUDY.md).

## Learn more

- [how-to-use/](how-to-use/): the complete guide with pictures, in English and in Arabic (Word files).
- [docs/REFERENCE.md](docs/REFERENCE.md): every command, label, metric and file format.
- [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [CHANGELOG.md](CHANGELOG.md).

<details><summary><b>Guide to every file</b></summary>


| Path | What it is |
|---|---|
| `README.md`, `README.ar.md` | This page, in English and Arabic |
| `how-to-use/` | The guide, in English and Arabic, as Word files |
| `CONTRIBUTING.md`, `SECURITY.md`, `CHANGELOG.md` | How to help, how to report a security problem, what changed |
| `LICENSE` | The licence of DalilDNS itself (MIT) |
| `THIRD_PARTY_LICENSES.txt` | Licence texts that must go with every copy of the program |
| `cmd/dnsrel/` | The program: command line (`gui`, `check`, `probe`, `compare`, `serve`, `agent`, `demo`, `selftest`, ...) |
| `internal/gui/` | The browser page: set-up, live progress, results in English and Arabic (`i18n.js`, `arabic.go`), practice check (`practice.go`) |
| `internal/brand/` | The product name and the shared look of the report pages. Change the name here |
| `internal/probe/` | Sends DNS questions (plain, over HTTPS and over TLS), checks replies strictly, checks whether an address is really a website, records each observation; finds this computer's DNS servers and router |
| `internal/compare/` | Compares observations and decides each label; text, Markdown, HTML and JSON reports |
| `internal/policy/` | Policy file: intended differences (split horizon), CDN names, tolerances |
| `internal/recheck/` | Query rounds, re-asks of disagreeing names, the missing-name check |
| `internal/serve/`, `internal/history/`, `internal/alert/`, `internal/agent/` | Live monitoring page and metrics, when each problem started and ended, webhook alerts, remote-site agent |
| `internal/sim/`, `internal/demo/` | Simulated DNS servers with planted problems, used by the demo and tests |
| `internal/acceptance/` | Tests that pin dnsrel's behaviour to the recorded lab evidence |
| `tests/hard/` | Hard test suite, its report, the laptop test steps (`LAPTOP.md`) |
| `tests/page/` | Uses every button, tab and message of the page in a real browser (`make page-test`) |
| `fixtures/` | Demo scenario, example policy, router-vs-Cloudflare policy with the CDN list |
| `windows/starter/` | `START_DNSREL.bat` and the read-me files that go into the Windows zip |
| `scripts/` | Windows zip builder, lab tools installer (`fetch-upstream.sh`), full verification (`verify.sh`), planted bugs (`mutate.py`), Word guides (`build_guides.py`) and their pictures |
| `lab/` | Labs with real resolvers (they produced `docs/evidence`), the company VPN lab (`vpn-lab.sh`), and the planted faults used to compare with other tools (`planted_faults.py`) |
| `tools/` | REA research tooling (pinned) and analysis scripts; `fetch_technitium.sh` and `fetch_dnsviz.sh` install the two extra hard-test oracles. `tools/bin`, `tools/technitium` and `tools/dnsviz-venv` hold downloaded lab tools and are not committed |
| `docs/REFERENCE.md` | Full reference: labels, commands, monitoring, metrics, observation format |
| `docs/COMPETITOR_STUDY.md` | Study of similar tools, and which ones were run |
| `docs/CAPABILITIES.md`, `docs/rea-findings.md`, `docs/evidence/` | Where each capability came from, and the recorded evidence |
| `docs/DEPENDENCIES.md` | Every Go dependency and its license |
| `docs/DECISIONS.md` | Choices made while building, and why |
| `docs/adding-a-vantage-point.md`, `docs/cache-vs-config.md` | How-to and background notes |
| `docs/screenshots/` | Pictures used in this README |
| `.github/workflows/` | Test runs on GitHub, started by hand only |

</details>

## License

[MIT](LICENSE): you may use, change and share it, as long as the copyright notice and
the licence text stay with it. The licences of the parts it is built from are in [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt)
and [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md).

# Changelog

## v1.0.0 (December 2026)

Found by a last full review: running it next to other DNS tools on the same planted faults, planting bugs in the code on purpose, random input, and using every button of the page.

### Added
- The hosts file of the computer is checked: a line that sends a website somewhere else, blocks it, or fixes its address is named, and an address that is not the real site is red.
- IPv6 addresses are checked too. The page warns only with proof: another site's certificate, no answer, or a wrong "does not exist".
- DNS over TLS: a server can be written as `tls://9.9.9.9`, on the page and on the command line.
- When a server says why it gives no address (Extended DNS Errors, such as "Blocked"), the page and the reports show it.
- The version is shown at the bottom of the page.
- Website names in Arabic and other scripts are accepted.
- `make messages-test`: 25 kinds of made-up servers, with 4 lists of names, on a good line and on one that loses 8% of packets. Every message of the page is compared with the expected list.
- `make page-test`: a real browser uses every button, tab and message in both languages. `scripts/mutate.py`: plants bugs and shows which ones no test notices. Fuzz tests for the page's input, the hosts file and server addresses.
- A complete guide in English and in Arabic.

### Changed
- A server that reuses a saved answer which is still right is a green note, no longer "keeps giving an old address".
- Libraries updated: miekg/dns 1.1.74, golang.org/x/sys 0.51, golang.org/x/net 0.65, and go.yaml.in/yaml in place of gopkg.in/yaml, which is no longer maintained. Building needs Go 1.26 or newer.
- Small grey text in the table of answers is easier to read.

### Fixed
- Lost packets (weak Wi-Fi) are no longer called "something drops modern DNS questions". The question is asked again, and one reply to such a question is enough to rule that out.
- A router that needs seconds to say "not found" is no longer said to "not answer" a mistyped name, and one lost question no longer makes it "doesn't answer names that don't exist". Names without a reply are asked once more with a longer wait (up to 8 for each server and round): a server that then answers is called slow, or not mentioned when only a mistyped name waits.
- One lost packet and its retry no longer count as a slow server. A server is called slow when it answers slowly, or when most questions had to be repeated.
- A server that drops modern (EDNS) questions is told once, as that. The page no longer adds "slow answers" or a nameless "no address for *" to it.
- A server that is slow with every name is called slow, not silent. One that answers other questions but not the only name you typed is no longer said to "not answer at all".
- A server that gives missing names the address of an ads page is told once, not again for every mistyped name.
- When the first question was lost and the repeated ones all disagree, the difference is reported. It used to say "briefly disagreed and then agreed".
- A lost reply is no longer called "briefly disagreed" or "keep giving different answers" when every reply that came is the same.
- A server is no longer blamed for a different address when the address only did not reply in time to be checked. It gets a second, longer try, and then the page says "could not confirm".
- Arabic website names are shown in Arabic letters, not as `xn--...`. Names that mix alphabets stay coded, because they can imitate another site.
- A server added as `tls://` is shown as encrypted. The advice for a silent IPv6 server says that it needs IPv6 internet.
- `tls://0.0.0.0` and other addresses that cannot be a server are refused.
- An empty reason sent by Unbound is no longer shown.

## v0.9.0-rc5 (28 December 2026, pre-release)

Found by running the page against a simulated company VPN (`lab/vpn-lab.sh`) and on a Windows laptop.

### Added
- INTERNAL_NAME: a company, VPN or home name that has its own address inside the network is no longer called a problem. The page stays green and says so in a note. When the name also has a public address and nothing proves the inside one, it is a yellow warning; an inside address with another site's certificate stays red.
- `lab/vpn-lab.sh` (`make vpn-lab`): a laptop, a home router, the internet and a company in network namespaces, joined by WireGuard, with 36 situations.

### Changed
- A server that is slow only with names that do not exist is a note, not a problem: websites are not affected, so the page stays green. A server that is slow with real names, or never says "not found", is still reported.
- An error instead of "not found" from a VPN's or company's own DNS server is a note too, and a VPN server such as Tailscale's that only knows its own names is described that way.

### Fixed
- The program starts when Windows reserves its usual ports ("access a socket in a way forbidden by its access permissions"): it takes any free port and opens the page there. The self-test checks the same.
- A router that needs seconds to say "not found" is no longer said to "not answer at all" when none of the checked names exists for it (a mistyped name, or only a VPN name). A server that really is silent is still reported.
- "Keeps giving an old address" names the server that gave the old answer, not the first server of the pair.
- The router or phone hotspot is not expected to know names of a VPN, also when it is this computer's DNS server.
- The router is picked by default also when it is this computer's second DNS server, as it often is on a VPN. Before, a router that gave a wrong address went unnoticed there.
- One lost re-ask no longer turns a steady difference into "keeps giving different answers".
- Local names with TTL 0 (dnsmasq sends its own records that way) are not called old answers when the name is internal.
- Advice for a silent or slow server mentions a work VPN: connect it again, or tell the IT department, instead of only "restart the router" or "use another server". A public server or router that a VPN cuts off is a small note, not a medium problem.

## v0.9.0-rc4 (24 December 2026, pre-release)

### Fixed
Found by checking 163 popular names on a real network. None of them was called serious, but six got a wrong or unclear note.
- When servers give different addresses and none of them can be confirmed or ruled out, the page says that it could not confirm them, once per website, instead of listing every pair.
- Different addresses are normal when all of them show the same trusted certificate, even one for another name (googlevideo.com shows the one of www.google.com).
- The certificate check starts with every server's last answer, on which the verdict rests.
- A fresh answer with a 30-second alias is no longer called an old answer.
- Big public services (Cloudflare, Google, Quad9, OpenDNS) are no longer said to keep an old address because of a low TTL (brave.com): each has many caches behind one address.
- A name that exists but has no website address is described that way, not as a possible typing mistake.
- A server that replies with an error is no longer said to "disagree about whether the name exists", and a server that failed on a name is always named.

## v0.9.0-rc3 (23 December 2026, pre-release)

### Added
- Encrypted DNS: a server can be given as `https://1.1.1.1/dns-query` (DNS over HTTPS), on the page and on the command line. The page picks one by default and says when every ordinary server gives an answer that it shows to be false.
- When servers give different public addresses for a website, the page asks each address for its security certificate. Real copies of the site are normal; an address with somebody else's certificate is reported as not the real site.
- BLOCKED_NAME: an ad blocker's 0.0.0.0 is called a block, not a wrong address.
- A note when a server's usual answer takes half a second or more.

### Fixed
- "Your DNS is fine" when every server said that a site does not exist.
- A false "keeps giving different answers" alert for big sites such as github.com when the last round agreed.
- A router that needs a few seconds to say "not found" is called slow, not silent.
- A serious alert for big sites outside the built-in list, only because servers gave different addresses.
- A server that says "not found" only after seconds is also called slow when its answer comes while the question is being repeated.
- A blocked name is no longer called an old answer, or a missing record when another server blocks it with "does not exist".
- When no server answers, the page says you may be offline instead of blaming each server.

## v0.9.0-rc2 (22 December 2026, pre-release)

### Added
- A new browser page: colourful, interactive, in English and Egyptian Arabic, with light and dark themes. Answers appear live while the check runs, and it can be stopped.
- A practice check on three simulated servers with planted problems.
- A table of every answer; click one for its details.
- The name DalilDNS.
- The MIT licence.
- Licence texts of everything inside the program, also in the Windows zip.

### Changed
- When one server disagrees with all the others, the summary names it once instead of listing every pair.
- When no server can answer a name, the summary says so instead of blaming one server.
- The downloadable HTML report and the live monitoring page have the same look as the new page.
- The GitHub workflows start by hand only.

### Fixed
- A false "stale answer" alert when a public DNS address has many caches behind it (seen with 8.8.8.8).
- The page no longer accepts an impossible server address such as 999.1.1.1, and mistakes found when the check starts are explained in the language of the page.
- A server that refuses the connection is now reported as "did not answer at all".

## v0.9.0-rc1 (21 December 2026, pre-release)

- First public-ready candidate: the checker, the first browser page, one-click start on Windows, live monitoring, agents, alerts, and the hard test suite.
- Three bugs from the first real laptop test fixed.

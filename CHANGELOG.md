# Changelog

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

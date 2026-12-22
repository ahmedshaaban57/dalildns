# Changelog

## Unreleased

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

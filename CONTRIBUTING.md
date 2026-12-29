# Contributing

Bug reports, wrong verdicts and better wording are all welcome, in English or Arabic.

## Report a wrong verdict

The most useful report is the evidence. On the result page open **Every answer**,
download the **JSON** report and attach it to the issue. It contains the names you
asked about and the addresses of your DNS servers: remove anything private first.

## Change the code

You need Go 1.26 or newer. Nothing else is needed for the normal tests.

```
go run ./cmd/dnsrel gui     # start the page
go test ./...               # normal tests, about 15 seconds
gofmt -l .                  # must print nothing
go vet ./...
```

`make page-test` opens the page in a real browser and uses every button, tab and
message in both languages, on a computer and a phone screen (needs Node with Playwright).
`make vpn-lab` runs the page on a simulated laptop with a company VPN (Linux, root).
`python3 scripts/mutate.py internal/compare report.go 20` plants 20 bugs, one at a
time, in a copy of the code, and shows which ones the tests miss.

`make hard` runs the real-resolver suite (Linux, root; see
[tests/hard/HARD_TESTS_REPORT.md](tests/hard/HARD_TESTS_REPORT.md) for what it needs).

- Fixing a verdict? Add a test that fails without your change.
- Text on the page lives in `internal/gui/i18n.js` and `internal/gui/arabic.go`.
  Every sentence needs English and Arabic; a test checks that none is missing.
- No new dependencies without a good reason. After changing one, run
  `scripts/third-party-licenses.sh`.
- Don't copy code from other projects.

Open every pull request directly against `main`, one per batch of work.

## Make a release (owner)

1. Run `go test ./...`, `make hard` and `scripts/build-windows.sh`.
2. Try `dist/dnsrel-windows.zip` on a real Windows computer.
3. Move the "Unreleased" lines of `CHANGELOG.md` under the new version.
4. Create the release on GitHub with a new tag, and attach the zip.

## Licence

The project uses the [MIT licence](LICENSE). By sending a change, you agree that it is
shared under the same licence.

## Be kind

Treat people with respect. Comments that attack or harass someone are removed.

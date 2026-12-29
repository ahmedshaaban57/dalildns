# Dependencies and licenses

DalilDNS's own license: MIT, in [LICENSE](../LICENSE).

The licence texts that must travel with the program are in
[THIRD_PARTY_LICENSES.txt](../THIRD_PARTY_LICENSES.txt), written by
`scripts/third-party-licenses.sh`; the Windows zip includes it. All of them
(BSD 3-Clause, MIT, Apache 2.0) are compatible with it.

Checked on 28 Dec 2026 with `govulncheck` against the Go vulnerability data of
16 Dec 2026, for Linux, Windows and macOS: no known vulnerability in these versions.
Every version is the newest one of that day.

## Go modules (from `go.mod`)

"In dnsrel.exe" is from `go version -m` on binaries built from this commit
(`go build ./cmd/dnsrel` with `GOOS=windows`, and for Linux). Licenses were read
from the `LICENSE` file of each module in the Go module cache
(`$(go env GOMODCACHE)/<module>@<version>/`). No module is vendored or copied
into this repository.

| Module | Version | Direct / indirect | In dnsrel.exe | License | Link |
|---|---|---|---|---|---|
| `github.com/miekg/dns` | v1.1.74 | direct | yes | BSD 3-Clause | https://github.com/miekg/dns |
| `golang.org/x/sys` | v0.51.0 | direct (used by `internal/probe/system_windows.go`) | yes | BSD 3-Clause (The Go Authors) | https://pkg.go.dev/golang.org/x/sys |
| `go.yaml.in/yaml/v3` | v3.0.6 | direct | yes | MIT and Apache 2.0 (see its `LICENSE` and `NOTICE`) | https://github.com/yaml/go-yaml |
| `golang.org/x/net` | v0.65.0 | indirect | Linux build only; not in the Windows exe | BSD 3-Clause (The Go Authors) | https://pkg.go.dev/golang.org/x/net |
| `golang.org/x/sync` | v0.25.0 | indirect | no | BSD 3-Clause (The Go Authors) | https://pkg.go.dev/golang.org/x/sync |

`golang.org/x/sync` is not compiled in; `go.mod` lists it only because of `miekg/dns`'s
own requirements.

## Used only for research and tests, not shipped

| Tool | Version | Where | License | Link |
|---|---|---|---|---|
| REA (npm package `rea-agents`) | 7.2.0 | `tools/rea/package.json` (installed into `tools/rea/node_modules`, which is git-ignored) | MIT | https://github.com/morluto/rea |

Other programs the labs download or run (CoreDNS, Unbound, respdiff,
blackbox_exporter, dnsmasq, Blocky, Technitium DNS Server, DNSViz, and so on) are run as separate programs under
`tools/upstream/`, `tools/technitium/` or `tools/dnsviz-venv/` (all git-ignored). They are not part of dnsrel, are not linked
into it, and are not listed here.

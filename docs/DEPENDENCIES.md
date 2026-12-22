# Dependencies and licenses

DalilDNS's own license: MIT, in [LICENSE](../LICENSE).

The licence texts that must travel with the program are in
[THIRD_PARTY_LICENSES.txt](../THIRD_PARTY_LICENSES.txt), written by
`scripts/third-party-licenses.sh`; the Windows zip includes it. All of them
(BSD 3-Clause, MIT, Apache 2.0) are compatible with it.

Checked on 22 Dec 2026 with `govulncheck` against the Go vulnerability data of
16 Dec 2026, for Linux and Windows: no known vulnerability is reachable from this code.

## Go modules (from `go.mod`)

"In dnsrel.exe" is from `go version -m` on binaries built from this commit
(`go build ./cmd/dnsrel` with `GOOS=windows`, and for Linux). Licenses were read
from the `LICENSE` file of each module in the Go module cache
(`$(go env GOMODCACHE)/<module>@<version>/`). No module is vendored or copied
into this repository.

| Module | Version | Direct / indirect | In dnsrel.exe | License | Link |
|---|---|---|---|---|---|
| `github.com/miekg/dns` | v1.1.62 | direct | yes | BSD 3-Clause | https://github.com/miekg/dns |
| `golang.org/x/sys` | v0.22.0 | direct (used by `internal/probe/system_windows.go`) | yes | BSD 3-Clause (The Go Authors) | https://pkg.go.dev/golang.org/x/sys |
| `gopkg.in/yaml.v3` | v3.0.1 | direct | yes | MIT and Apache 2.0 (see its `LICENSE` and `NOTICE`) | https://github.com/go-yaml/yaml |
| `golang.org/x/net` | v0.27.0 | indirect | Linux build only; not in the Windows exe | BSD 3-Clause (The Go Authors) | https://pkg.go.dev/golang.org/x/net |
| `golang.org/x/mod` | v0.18.0 | indirect | no | BSD 3-Clause (The Go Authors) | https://pkg.go.dev/golang.org/x/mod |
| `golang.org/x/sync` | v0.7.0 | indirect | no | BSD 3-Clause (The Go Authors) | https://pkg.go.dev/golang.org/x/sync |
| `golang.org/x/tools` | v0.22.0 | indirect | no | BSD 3-Clause (The Go Authors) | https://pkg.go.dev/golang.org/x/tools |

The three modules that are not compiled in are listed in `go.mod` only because
of `miekg/dns`'s own requirements; they were downloaded to read their licenses.

## Used only for research and tests, not shipped

| Tool | Version | Where | License | Link |
|---|---|---|---|---|
| REA (npm package `rea-agents`) | 7.1.0 | `tools/rea/package.json` (installed into `tools/rea/node_modules`, which is git-ignored) | MIT | https://github.com/morluto/rea |

Other programs the labs download or run (CoreDNS, Unbound, respdiff,
blackbox_exporter, dnsmasq, Blocky, Technitium DNS Server, DNSViz, and so on) are run as separate programs under
`tools/upstream/`, `tools/technitium/` or `tools/dnsviz-venv/` (all git-ignored). They are not part of dnsrel, are not linked
into it, and are not listed here.

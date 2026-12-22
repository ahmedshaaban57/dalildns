#!/bin/sh
# Install DNSViz 0.11.2 (GPL-2.0+) from PyPI into tools/dnsviz-venv, for the
# hard tests only (second DNSSEC oracle). Not a runtime dependency of dnsrel.
# About 6 MB download, 36 MB installed. pygraphviz is left out on purpose:
# `dnsviz probe` and `dnsviz grok` without a trust anchor do not need it.
set -eu
cd "$(dirname "$0")/.."
V=tools/dnsviz-venv
[ -x "$V/bin/dnsviz" ] && { echo "DNSViz already in $V"; exit 0; }
python3 -m venv "$V"
"$V/bin/pip" install -q "dnspython==2.9.2" "cryptography==51.0.1"
"$V/bin/pip" install -q --no-deps "dnsviz==0.11.2"
"$V/bin/dnsviz" help >/dev/null 2>&1 || true
echo "DNSViz installed in $V"

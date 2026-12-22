#!/usr/bin/env bash
# Build dist/dnsrel-windows.zip: dnsrel.exe (amd64, no cgo) plus the
# one-click launcher START_DNSREL.bat (opens the GUI) and the read-me files.
set -euo pipefail
cd "$(dirname "$0")/.."
out=dist/dnsrel-windows
rm -rf "$out" dist/dnsrel-windows.zip
mkdir -p "$out/fixtures"
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 GOTOOLCHAIN=${GOTOOLCHAIN:-local} \
  go build -trimpath -o "$out/dnsrel.exe" ./cmd/dnsrel
cp windows/starter/*.bat windows/starter/*.txt THIRD_PARTY_LICENSES.txt "$out/"
cp LICENSE "$out/LICENSE.txt"
cp fixtures/demo.yaml fixtures/policy.yaml fixtures/router-vs-cloudflare.yaml "$out/fixtures/"
# Windows text files need CRLF.
for f in "$out"/*.bat "$out"/*.txt; do sed -i 's/\r*$/\r/' "$f"; done
# Static checks of the launchers (no Windows here to run them):
#  - every .bat is ASCII with CRLF line ends;
#  - every launcher stops with a clear message when dnsrel.exe is missing (zip not extracted);
#  - no %~dp0 inside a parenthesised block, where a folder name like "dnsrel-windows (1)" breaks cmd.
python3 "$(dirname "$0")/check-bat.py" "$out"/*.bat
(cd "$out" && sha256sum dnsrel.exe > dnsrel.exe.sha256)
(cd dist && python3 -c 'import shutil; shutil.make_archive("dnsrel-windows", "zip", ".", "dnsrel-windows")')
echo "built dist/dnsrel-windows.zip ($(du -h dist/dnsrel-windows.zip | cut -f1))"

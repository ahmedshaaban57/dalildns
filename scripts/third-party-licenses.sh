#!/usr/bin/env bash
# Write THIRD_PARTY_LICENSES.txt: the licence texts of everything compiled into
# the dnsrel binaries. Their licences require these notices to go with every
# copy of the program, so scripts/build-windows.sh puts the file in the zip.
# Run again after changing a dependency.
set -euo pipefail
cd "$(dirname "$0")/.."
out=THIRD_PARTY_LICENSES.txt
{
  echo "DalilDNS (dnsrel) contains the software below. This file is made by"
  echo "scripts/third-party-licenses.sh and must be included with every copy."
  section() { printf '\n%s\n%s\n%s\n\n' "$(printf '=%.0s' {1..78})" "$1" "$(printf '=%.0s' {1..78})"; }
  section "Go standard library and runtime (https://go.dev)"
  cat "$(go env GOROOT)/LICENSE"
  for os in linux windows darwin; do
    GOOS=$os go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' ./cmd/dnsrel
  done | sort -u | while read -r path version dir; do
    section "$path $version"
    for f in LICENSE COPYRIGHT NOTICE; do
      if [[ -f "$dir/$f" ]]; then cat "$dir/$f"; echo; fi
    done
  done
} > "$out"
echo "wrote $out"

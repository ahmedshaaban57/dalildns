#!/bin/sh
# Fetch Technitium DNS Server 15.6.2 (GPL-3.0) for the hard-test lab only.
# Official image technitium/dns-server, linux/amd64 manifest pinned below.
# Not a runtime dependency of dnsrel. About 113 MB download, 276 MB unpacked.
set -eu
cd "$(dirname "$0")/.."
DIGEST=sha256:1d5330f216d7e3bbe2192a73d114de61ca7c45800238e570cb22a6e86b7a892f
OUT=tools/technitium/rootfs
if [ -f "$OUT/opt/technitium/dns/DnsServerApp.dll" ]; then
  echo "Technitium rootfs already in $OUT"; exit 0
fi
python3 -I tools/fetch_oci_rootfs.py technitium/dns-server "$DIGEST" "$OUT"

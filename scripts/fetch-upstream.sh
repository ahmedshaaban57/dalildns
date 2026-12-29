#!/usr/bin/env bash
# Fetch the pinned upstream artifacts used by the reference lab.
#   CoreDNS 1.15.0 (Apache-2.0): official GitHub release, SHA-256 verified, into tools/bin.
#   Unbound (BSD-3-Clause), tcpdump, tshark: OS package manager (apt), recorded by version.
#   REA 7.2.0 (MIT): npm, pinned in tools/rea/package.json and package-lock.json.
#   Comparison upstreams (run as separate programs, no code copied), into tools/upstream:
#     blackbox_exporter 0.30.0 (Apache-2.0): GitHub release, SHA-256 verified.
#     respdiff (GPL-3.0): git checkout pinned to commit 1ebb5cc0, Python venv with its requirements.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
V=1.15.0
SHA=2495c5b8f3fab6d0a336c397f1227b75406d86e6ec7125744a29df9e936ab8cd
DL="$ROOT/tools/downloads"
mkdir -p "$ROOT/tools/bin" "$DL"
if [[ ! -x "$ROOT/tools/bin/coredns" ]]; then
  curl -sSLf -o "$DL/coredns_${V}_linux_amd64.tgz" \
    "https://github.com/coredns/coredns/releases/download/v$V/coredns_${V}_linux_amd64.tgz"
  echo "$SHA  $DL/coredns_${V}_linux_amd64.tgz" | sha256sum -c -
  tar -xzf "$DL/coredns_${V}_linux_amd64.tgz" -C "$ROOT/tools/bin" coredns
fi
"$ROOT/tools/bin/coredns" -version | head -1
if ! command -v unbound >/dev/null || ! command -v tcpdump >/dev/null || ! command -v tshark >/dev/null || ! command -v musl-gcc >/dev/null; then
  echo "Installing unbound, tcpdump, tshark, musl-tools with apt (needs root)..."
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq unbound tcpdump tshark musl-tools
fi
unbound -V | head -1
cd "$ROOT/tools/rea"
[[ -d node_modules/rea-agents ]] || npm ci --no-fund --no-audit
node node_modules/rea-agents/scripts/rea.mjs --version

UP="$ROOT/tools/upstream"; mkdir -p "$UP"
BBV=0.30.0
BBSHA=91a606bba48670aa51ec451180758c9ceaf64beacfc4fc7b717b74a25338845c
if [[ ! -x "$UP/blackbox_exporter-$BBV.linux-amd64/blackbox_exporter" ]]; then
  curl -sSLf -o "$DL/blackbox_exporter-$BBV.linux-amd64.tar.gz" \
    "https://github.com/prometheus/blackbox_exporter/releases/download/v$BBV/blackbox_exporter-$BBV.linux-amd64.tar.gz"
  echo "$BBSHA  $DL/blackbox_exporter-$BBV.linux-amd64.tar.gz" | sha256sum -c -
  tar -xzf "$DL/blackbox_exporter-$BBV.linux-amd64.tar.gz" -C "$UP"
fi
"$UP/blackbox_exporter-$BBV.linux-amd64/blackbox_exporter" --version 2>&1 | head -1
RDC=1ebb5cc0cda1bbbd3d4f95761c1c5fef79356908
if [[ ! -x "$UP/respdiff/.venv/bin/python" ]]; then
  [[ -d "$UP/respdiff/.git" ]] || git clone -q https://github.com/CZ-NIC/respdiff "$UP/respdiff"
  git -C "$UP/respdiff" checkout -q "$RDC"
  python3 -m venv "$UP/respdiff/.venv"
  "$UP/respdiff/.venv/bin/pip" install -q -r "$UP/respdiff/requirements.txt"
fi
echo "respdiff $(git -C "$UP/respdiff" rev-parse HEAD)"

# Forwarders lab (lab/forwarders-lab.sh): Blocky 0.38.0 (Apache-2.0) release, SHA-256 verified,
# and dnsmasq (GPL-2.0/3.0) from apt (Ubuntu 24.04: 2.91-0ubuntu0.24.04.2). Both run as separate programs.
BLV=v0.38.0
BLSHA=22811303e06de7b6ae8f4144e7016cfcd2a22e2248aa5c03cc288f702d369536
if [[ ! -x "$UP/blocky-$BLV/blocky" ]]; then
  curl -sSLf -o "$DL/blocky_${BLV}_Linux_x86_64.tar.gz" \
    "https://github.com/0xERR0R/blocky/releases/download/$BLV/blocky_${BLV}_Linux_x86_64.tar.gz"
  echo "$BLSHA  $DL/blocky_${BLV}_Linux_x86_64.tar.gz" | sha256sum -c -
  mkdir -p "$UP/blocky-$BLV" && tar -xzf "$DL/blocky_${BLV}_Linux_x86_64.tar.gz" -C "$UP/blocky-$BLV" blocky
fi
"$UP/blocky-$BLV/blocky" version | head -1
command -v dnsmasq >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq dnsmasq-base
dnsmasq --version | head -1

# Resolvers lab (lab/resolvers-lab.sh), all run as separate programs:
#   AdGuard Home v0.107.80 (GPL-3.0) and Pi-hole FTL v6.9 (EUPL-1.2), taken from their official
#   Docker Hub images (tools/fetch_oci.py: manifest digest pinned, every blob SHA-256 checked;
#   no Docker daemon needed). GitHub release downloads are not reachable from every environment.
#   Knot Resolver 5.7.2, BIND 9.18, systemd-resolved 255 from apt (Ubuntu 24.04).
AGH="$UP/adguardhome-v0.107.80/AdGuardHome"
[[ -x "$AGH" ]] || python3 -I "$ROOT/tools/fetch_oci.py" adguard/adguardhome v0.107.80 \
  sha256:8224eeda45e5c0efe014376f239f67b26e4b73bbb19576da6e576e398f1ea763 opt/adguardhome/AdGuardHome "$AGH"
echo "6943f0492e0d6d495d5017047f7ac57624b321a5942f5a60ec49a3ca67caf0f1  $AGH" | sha256sum -c -
PHF="$UP/pihole-2026.11.0/pihole-FTL"
[[ -x "$PHF" ]] || python3 -I "$ROOT/tools/fetch_oci.py" pihole/pihole 2026.11.0 \
  sha256:52762e1620160b1e8cb3e12c585d0d0b0df901395c2bad6b514db379e526a9fb usr/bin/pihole-FTL "$PHF"
echo "8203d625fa1ee889710471b8f9b8a991fd6dddb4ca6a923d1ff43db47660865d  $PHF" | sha256sum -c -
if ! command -v kresd >/dev/null || ! command -v named >/dev/null || [[ ! -x /lib/systemd/systemd-resolved ]]; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq knot-resolver bind9 systemd-resolved
fi
kresd --version; named -v; /lib/systemd/systemd-resolved --version | head -1

# Hard tests (make hard) and VPN lab (make vpn-lab): dig, kdig and PowerDNS Recursor;
# namespaces, firewall and WireGuard tools; WireGuard itself as a program, for
# computers whose kernel has none.
need=()
for p in dig:bind9-dnsutils kdig:knot-dnsutils pdns_recursor:pdns-recursor ip:iproute2 nft:nftables ping:iputils-ping wg:wireguard-tools; do
  command -v "${p%%:*}" >/dev/null || need+=("${p#*:}")
done
[[ ${#need[@]} -eq 0 ]] || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${need[@]}"
dig -v 2>&1; kdig -V; pdns_recursor --version 2>&1 | head -1; wg --version
WG="$ROOT/tools/bin/wireguard"
[[ -x "$WG" ]] || GOBIN="$ROOT/tools/bin" go install golang.zx2c4.com/wireguard@v0.0.0-20261024220952-b3bc704ef0ee
echo "wireguard (userspace): $WG"
echo "Two more judges for make hard: tools/fetch_technitium.sh and tools/fetch_dnsviz.sh"

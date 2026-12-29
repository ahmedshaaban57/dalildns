#!/usr/bin/env bash
# VPN lab: the DalilDNS page on a laptop that uses a company VPN. Everything is
# simulated in network namespaces on this machine, except the VPN itself, which
# is WireGuard. Nothing leaves the machine. Needs root, ip, nft, wg, dnsmasq,
# unbound, openssl, python3 and a userspace WireGuard when the kernel has none:
#   GOBIN=$PWD/tools/bin go install golang.zx2c4.com/wireguard@v0.0.0-20261024220952-b3bc704ef0ee
#
# Four copies of the network (vl1- to vl4-) share the scenarios to save time.
#
#   vl-pc    laptop     192.168.1.10, VPN 10.8.0.2
#   vlN-home  router     192.168.1.1 (dnsmasq -> 1.1.1.1)
#   vlN-inet  internet   1.1.1.1 (DNS and DoH), 8.8.8.8, websites with certificates
#   vlN-corp  company    81.10.0.2 outside; VPN 10.8.0.1, DNS 10.20.0.53, servers 10.20.0.80
#
#   lab/vpn-lab.sh [SCENARIO...]     results: $OUT/results.json
#   PAGE="command" runs that command on the laptop first (scripts/shoot_page.js)
#   CAPTURE=1 also writes what the company sees, for tools/rea_analyze_vpn.py
#
# Limits: Linux and WireGuard. It says nothing about how Windows or a commercial
# VPN client picks its DNS servers, or about Windows' per-name rules (NRPT).
# The network is IPv4 only, so a false IPv6 address is tested in
# internal/gui/extra_test.go instead.
set -euo pipefail
LAB="$(cd "$(dirname "$0")" && pwd)"; ROOT="$LAB/.."
export OUT="${OUT:-$ROOT/out/vpn}" DNSREL="${DNSREL:-$ROOT/bin/dnsrel}" WIREGUARD="${WIREGUARD:-$ROOT/tools/bin/wireguard}"
mkdir -p "$OUT"
exec python3 -I "$LAB/vpn/vpn_lab.py" "$@"

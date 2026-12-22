#!/bin/sh
# Run Pi-hole FTL in a private mount namespace so it writes its config,
# databases, logs and shared memory under DIR instead of the host's /etc,
# /var/log and /dev/shm. Called by lab/resolvers-lab.sh inside `unshare -m`.
#   pihole-ns.sh DIR PIHOLE_FTL_BINARY
set -eu
d="$1"; bin="$2"
mkdir -p "$d/etc" "$d/log" /etc/pihole /var/log/pihole
mount --bind "$d/etc" /etc/pihole
mount --bind "$d/log" /var/log/pihole
mount -t tmpfs tmpfs /dev/shm
exec "$bin" no-daemon

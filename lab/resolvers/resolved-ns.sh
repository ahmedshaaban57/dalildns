#!/bin/sh
# Run systemd-resolved (without systemd as PID 1) in a private mount
# namespace with the lab's resolved.conf and its own /run/systemd/resolve.
# Called by lab/resolvers-lab.sh inside `unshare -m`.
#   resolved-ns.sh RESOLVED_CONF
set -eu
mkdir -p /run/systemd/resolve
mount -t tmpfs -o mode=0755 tmpfs /run/systemd/resolve
chown systemd-resolve:systemd-resolve /run/systemd/resolve
mount --bind "$1" /etc/systemd/resolved.conf
exec /lib/systemd/systemd-resolved

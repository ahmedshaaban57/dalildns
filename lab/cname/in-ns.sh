#!/bin/sh
# Run a command in a private mount namespace where /etc/resolv.conf names
# only RESOLVER_IP and /etc/nsswitch.conf uses DNS for hosts. The host's own
# files are not modified; the bind mounts vanish when the command exits.
#   in-ns.sh RESOLVER_IP WORKDIR CMD [ARGS...]
set -eu
ip="$1"; work="$2"; shift 2
exec unshare -m --propagation private sh -c '
  ip="$1"; work="$2"; shift 2
  printf "nameserver %s\noptions timeout:2 attempts:1\n" "$ip" > "$work/resolv.$ip.conf"
  printf "hosts: dns\n" > "$work/nsswitch.conf"
  mount --bind "$work/resolv.$ip.conf" /etc/resolv.conf
  mount --bind "$work/nsswitch.conf" /etc/nsswitch.conf
  exec "$@"' sh "$ip" "$work" "$@"

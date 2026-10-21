#!/bin/sh
set -eu
fail() { printf '%s\n' "xtier volume init: $1" >&2; exit 1; }
[ "$(id -u)" = 0 ] || fail 'this one-time operation requires root inside the helper container'
[ "$#" -eq 0 ] || fail 'no path arguments are accepted'
[ -d /var/lib/xtier ] && [ ! -L /var/lib/xtier ] || fail 'state mount is not a real directory'
if [ -n "$(find /var/lib/xtier -mindepth 1 -maxdepth 1 -print -quit)" ]; then
  [ "$(stat -c %u:%g /var/lib/xtier)" = 65532:65532 ] && \
    [ "$(stat -c %a /var/lib/xtier)" = 700 ] || fail 'nonempty state is preserved; migrate ownership deliberately'
  exit 0
fi
chown 65532:65532 /var/lib/xtier
chmod 0700 /var/lib/xtier

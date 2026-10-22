#!/bin/sh
set -eu
fail() { printf '%s\n' "xtier container: $1" >&2; exit 1; }
[ "$(id -u)" = 65532 ] && [ "$(id -g)" = 65532 ] || fail 'run as UID/GID 65532'
[ -d /var/lib/xtier ] && [ ! -L /var/lib/xtier ] || fail 'private state mount is missing or is a symlink'
[ "$(stat -c %u:%g /var/lib/xtier)" = 65532:65532 ] || fail 'state directory belongs to another OS user'
[ "$(stat -c %a /var/lib/xtier)" = 700 ] || fail 'state directory must have mode 0700'
[ ! -L /var/lib/xtier/xtier.json ] || fail 'configuration must not be a symlink'
[ "$#" -eq 0 ] || fail 'daemon flags are fixed; use the local control CLI for configuration'
(cd /usr/local/lib/xtier/release && sha256sum -c SHA256SUMS >/dev/null) || fail 'image payload checksum mismatch'
if [ -n "${XTIER_NODE_LISTEN:-}${XTIER_NODE_BOOK:-}${XTIER_NODE_INBOUND:-}${XTIER_BOOTSTRAP_LISTEN:-}${XTIER_BOOTSTRAP_BOOK:-}${XTIER_BOOTSTRAP_INBOUND:-}" ]; then
  printf '%s\n' 'xtier container: XTIER_NODE_* and XTIER_BOOTSTRAP_* are no longer used and are ignored' >&2
fi
umask 077
exec /usr/local/bin/xtierd --config /var/lib/xtier/xtier.json \
  --control 127.0.0.1:19090 --web= --web-root= --web-host=

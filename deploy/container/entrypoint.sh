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
validate_listener() {
  case "$1" in ''|*[!0-9a-fA-F.\[\]:]*) fail 'service listen address must be a literal IP:port' ;; esac
  port=${1##*:}
  case "$port" in ''|*[!0-9]*) fail 'service listen port is invalid' ;; esac
  [ "$port" -ge 1024 ] && [ "$port" -le 65535 ] || fail 'service listen port must be unprivileged'
  [ "${#2}" -eq 64 ] || fail 'service book ID must be canonical 32-byte hex'
  case "$2" in *[!0-9a-f]*) fail 'service book ID must be canonical hex' ;; esac
  [ -n "$3" ] && [ "${#3}" -le 64 ] || fail 'service inbound resource ID is required'
  case "$3" in *[!A-Za-z0-9._-]*) fail 'service inbound resource ID is invalid' ;; esac
}
if [ -n "${XTIER_NODE_LISTEN:-}${XTIER_NODE_BOOK:-}${XTIER_NODE_INBOUND:-}" ]; then
  validate_listener "${XTIER_NODE_LISTEN:-}" "${XTIER_NODE_BOOK:-}" "${XTIER_NODE_INBOUND:-}"
  set -- "$@" --node-listen "$XTIER_NODE_LISTEN" --node-book "$XTIER_NODE_BOOK" --node-inbound "$XTIER_NODE_INBOUND"
fi
if [ -n "${XTIER_BOOTSTRAP_LISTEN:-}${XTIER_BOOTSTRAP_BOOK:-}${XTIER_BOOTSTRAP_INBOUND:-}" ]; then
  validate_listener "${XTIER_BOOTSTRAP_LISTEN:-}" "${XTIER_BOOTSTRAP_BOOK:-}" "${XTIER_BOOTSTRAP_INBOUND:-}"
  set -- "$@" --bootstrap-listen "$XTIER_BOOTSTRAP_LISTEN" --bootstrap-book "$XTIER_BOOTSTRAP_BOOK" --bootstrap-inbound "$XTIER_BOOTSTRAP_INBOUND"
fi
umask 077
exec /usr/local/bin/xtierd --config /var/lib/xtier/xtier.json \
  --control 127.0.0.1:19090 --web= --web-root= --web-host= "$@"

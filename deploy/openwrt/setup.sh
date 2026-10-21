#!/bin/sh
set -eu
fail() { printf '%s\n' "xtier setup: $1" >&2; exit 1; }
[ "$(id -u)" = 0 ] || fail 'root is required for initial account/directory setup'
[ "$#" -eq 0 ] || fail 'no path arguments are accepted'
for tool in useradd groupadd stat sha256sum awk; do
  command -v "$tool" >/dev/null 2>&1 || fail 'a declared package dependency is missing'
done
if ! id -u xtier >/dev/null 2>&1; then
  if ! awk -F: '$1 == "xtier" { found = 1 } END { exit !found }' /etc/group; then
    groupadd --system xtier
  fi
  useradd --system --gid xtier --home-dir /etc/xtier --no-create-home --shell /bin/false xtier
fi
uid=$(id -u xtier)
gid=$(id -g xtier)
[ "$uid" != 0 ] && [ "$gid" != 0 ] || fail 'xtier must not be root'
[ "$(awk -F: '$1 == "xtier" { print $3 }' /etc/group)" = "$gid" ] || fail 'xtier must have its dedicated primary group'
[ "$(awk -F: '$1 == "xtier" { print $6 ":" $7 }' /etc/passwd)" = /etc/xtier:/bin/false ] || fail 'existing account has an unexpected home or shell'
[ "$(id -G xtier)" = "$gid" ] || fail 'xtier must not have supplementary groups'
[ ! -L /etc/xtier ] || fail 'configuration directory must not be a symlink'
if [ ! -e /etc/xtier ]; then
  (umask 077; mkdir /etc/xtier)
  chown "$uid:$gid" /etc/xtier
fi
# Existing configuration/secret files are never recursively chowned or reset.
/usr/libexec/xtier/check-state.sh
(cd / && sha256sum -c /usr/share/xtier/SHA256SUMS >/dev/null) || fail 'installed payload checksum mismatch'

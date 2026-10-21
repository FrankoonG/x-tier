#!/bin/sh
set -eu
fail() { printf '%s\n' "xtier state: $1" >&2; exit 1; }
[ "$#" -eq 0 ] || fail 'no path arguments are accepted'
[ ! -L /etc ] && [ ! -L /etc/config ] && [ -f /etc/config/xtier ] && [ ! -L /etc/config/xtier ] || fail 'UCI configuration must be a real root-owned file'
[ "$(stat -c %u:%g /etc/config/xtier)" = 0:0 ] && [ "$(stat -c %h /etc/config/xtier)" = 1 ] || fail 'UCI configuration ownership/type differs'
case "$(stat -c %a /etc/config/xtier)" in 600|644) ;; *) fail 'UCI configuration must not be group/other writable' ;; esac
[ -d /etc/xtier ] && [ ! -L /etc/xtier ] || fail 'private state directory is missing or is a symlink'
uid=$(id -u xtier) || fail 'service account is missing'
gid=$(id -g xtier) || fail 'service group is missing'
[ "$uid" != 0 ] && [ "$gid" != 0 ] || fail 'service identity must be nonroot'
[ "$(stat -c %u:%g /etc/xtier)" = "$uid:$gid" ] || fail 'existing state belongs to another account; migrate it deliberately'
[ "$(stat -c %a /etc/xtier)" = 700 ] || fail 'state directory must have private mode 0700'
[ ! -L /etc/xtier/xtier.json ] || fail 'configuration must not be a symlink'
if [ -e /etc/xtier/xtier.json ]; then
  [ -f /etc/xtier/xtier.json ] && [ "$(stat -c %h /etc/xtier/xtier.json)" = 1 ] || fail 'configuration must be a regular file without hard links'
  [ "$(stat -c %u:%g /etc/xtier/xtier.json)" = "$uid:$gid" ] || fail 'configuration ownership differs from its daemon'
  case "$(stat -c %a /etc/xtier/xtier.json)" in 600|400) ;; *) fail 'configuration mode is not private' ;; esac
fi

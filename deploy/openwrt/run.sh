#!/bin/sh
set -eu
[ "$(id -un)" = xtier ] || exit 1
[ "$#" -gt 0 ] && [ "$1" = /usr/bin/xtierd ] || exit 1
umask 077
cd /etc/xtier
exec "$@"

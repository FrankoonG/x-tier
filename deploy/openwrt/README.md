# Offline OpenWrt/opkg package source

This packager creates an IPK containing prebuilt static Linux `xtierd` and
`xtierctl`, a procd service, private-state setup helpers, notices and SHA256SUMS.
It does not download, compile, install, start services, create interfaces, or
provision a router when packaging. The assets are **not release-qualified or
validated on an OpenWrt device**.

Scope: opkg-based OpenWrt with procd, a writable persistent `/etc`, `x86_64` or
`aarch64_*` package architecture and enough RAM/storage for the full binaries.
An architecture match does not establish kernel/CPU/firmware compatibility.
Targets using apk instead of opkg, 32-bit ARM, MIPS, low-resource routers, and
iKuai are outside this IPK path. No size target or compatibility guarantee is
claimed.

## Package existing binaries

Use an extracted `deploy/linux` release or a minimal directory containing:

```text
xtierd
xtierctl
release.json
SHA256SUMS
source.json        # optional provenance, must also be in SHA256SUMS
```

`release.json` uses the native release shape:
`{"format":1,"product":"xtier","version":"2.0.0","os":"linux","arch":"amd64"}`.
SHA256SUMS must cover the exact payload. Both binaries must be 64-bit
little-endian ELF with the declared machine type, no PT_INTERP, and no dynamic
shared-library dependencies. Build them deliberately with `CGO_ENABLED=0` for
the target. Obtain the exact package architecture from the intended device's
`opkg print-architecture`; do not infer a device variant from its hostname.

```sh
python3 -B deploy/openwrt/package.py \
  --artifacts /srv/xtier/release-linux \
  --output /srv/xtier/packages --opkg-arch x86_64 --release 1
```

For arm64, specify the exact approved `aarch64_*` architecture from the target.
The packager creates `xtier_<version>-<release>_<opkg-arch>.ipk` plus an external
`.sha256` checksum, refusing overwrite. It uses the normal ar container with
`debian-binary`, `control.tar.gz`, and `data.tar.gz` members. No secrets or
generated configuration/state are included in package data.

## Operator installation and service control

Transfer the package and a trusted checksum to the intended router. Check
storage and architecture first. Dependencies are declared for CA roots, procd,
shadow user/group/su commands and coreutils stat/sha256sum; the operator must
provide those packages through the target's approved feed/offline packages.

```sh
sha256sum -c xtier_2.0.0-1_x86_64.ipk.sha256
opkg install ./xtier_2.0.0-1_x86_64.ipk
/etc/init.d/xtier enable
/etc/init.d/xtier start
su -s /bin/sh -c '/usr/bin/xtierctl --config /etc/xtier/xtier.json --json daemon status' xtier
```

Post-install creates the dedicated non-login `xtier` account and an empty
owner-only `/etc/xtier` directory when absent, verifies installed immutable
payload hashes, and deliberately does **not** enable/start the daemon.
Offline-root/ImageBuilder installation defers setup to the device's first-boot
`uci-defaults` helper. The helper never rewrites existing private data.

procd runs the daemon as `xtier`, not root. Control binds only to
`127.0.0.1:19090`, Web remains disabled and no firewall opening is installed.
Existing private state must already belong to the same service account; setup
refuses incompatible ownership instead of recursively changing it. Configuration
updates use the CLI as that OS user. There is no NET_ADMIN/TUN/kernel forwarding
capability profile in this package.

The root-owned `/etc/config/xtier` UCI file contains only six optional public
selectors for daemon startup. It is a preserved opkg conffile. Set each triplet
together after configuring the required book/resource authorization:

```sh
uci set xtier.daemon.node_listen="$NODE_LITERAL_IP_AND_PORT"
uci set xtier.daemon.node_book="$INSTALLED_BOOK_ID"
uci set xtier.daemon.node_inbound="$AUTHORIZED_SYNC_RESOURCE_ID"
uci commit xtier
/etc/init.d/xtier restart
```

Bootstrap uses `bootstrap_listen`, `bootstrap_book` and `bootstrap_inbound` in
the same section. Only these six flags are forwarded. Arbitrary daemon flags,
Web flags, credentials, and public control binding are not accepted through UCI.
Publish only the deliberately configured node/bootstrap ports through your
existing firewall policy.

## Controlled upgrade and removal

An IPK upgrade stops the old daemon before opkg replaces files. It does not
restart automatically or claim atomic versioned binary rollback. Stop it first,
make a complete protected backup through the old offline CLI, retain the old
IPK, install the new IPK, start explicitly, and run the health command above.
If needed, stop and deliberately reinstall the retained old package; check
state compatibility or restore an appropriate protected backup into a fresh
directory. Package downgrade alone does not roll back private-state schemas.

```sh
/etc/init.d/xtier stop
opkg remove xtier
```

Removal stops/disables the service and removes package-owned binaries/scripts.
It preserves `/etc/xtier`, its configuration, identities, tokens, ledgers,
certificates, and the service account. The package never lists generated
`/etc/xtier` data as package-owned files and has no purge script.
`/lib/upgrade/keep.d/xtier` requests retaining that directory on sysupgrade;
still take an external protected backup before firmware changes. Operator UCI
settings remain conffile-managed by opkg.

Checksums provide integrity, not publisher authenticity. Retain the exact
corresponding source and notices when redistributing this GPL-3.0 application
with its in-tree dependencies. This package source does not establish iKuai
support or fulfil the original broader VPN deployment goals.

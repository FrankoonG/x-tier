# Native Linux installation

These assets install **already-built `xtierd` and `xtierctl` Linux binaries** on
a systemd host. Supported package architectures are `amd64` and `arm64`.
Requirements: Python 3.8+, Bash, systemd 247+, `runuser`, `useradd`, `groupadd`, and
root for installation. Native binary runtime dependencies must already be
present on the target. The scripts do not build, download dependencies, create
containers, configure forwarding, or provision network interfaces.

## Make an offline package

From a checkout, supply an absolute directory containing the two built ELF
executables and an existing output directory:

```sh
bash build/package-linux.sh \
  --artifacts /srv/xtier/build-linux \
  --output /srv/xtier/packages --version 2.0.0 --arch amd64
```

The output is `xtier-2.0.0-linux-amd64.tar.gz` and its external `.sha256` file.
The archive contains one directory with binaries, a release manifest,
`SHA256SUMS`, installer assets, and this guide. The packager validates ELF
architecture and refuses to overwrite outputs. The installer verifies every
payload hash again after copying into root-owned staging.

Verify the archive checksum using a checksum obtained from your trusted
release channel, then extract it into a dedicated directory. SHA-256 checks
integrity; this package format does not implement publisher signatures.

## Install

```sh
sha256sum -c xtier-2.0.0-linux-amd64.tar.gz.sha256
tar -xzf xtier-2.0.0-linux-amd64.tar.gz
sudo bash /srv/xtier/packages/xtier-2.0.0-linux-amd64/install.sh install \
  --artifacts /srv/xtier/packages/xtier-2.0.0-linux-amd64
```

Default layout:

| Path | Purpose |
| --- | --- |
| `/opt/xtier/releases/<version>-linux-<arch>/` | Immutable, root-owned release payload |
| `/opt/xtier/current` | Atomically selected release |
| `/opt/xtier/previous` | Previous successfully selected release |
| `/etc/xtier/xtier.json` | Daemon-owned configuration |
| `/etc/xtier/.xtier-state/` | Existing daemon private state beside the configuration |
| `/etc/systemd/system/xtierd.service` | Managed service unit |

Use `--prefix /srv/xtier-runtime` to select a dedicated binary directory. Paths
must be absolute, canonical, and contain only letters, digits, `.`, `_`, `+`,
`-`, and `/`. Existing path components must not be symlinks. Installation
ancestors must be root-owned and not group/other-writable. The installer-owned
`current` and `previous` links are the deliberate exception: each must point
directly to a managed relative `releases/<id>` directory.

The installer creates a non-login `xtier` system account. `/etc/xtier` is owned
by that account with mode `0700`; existing data is preserved and must already
have that ownership with private directory/file permissions. An incompatible
existing owner is an error, not an invitation to recursively change ownership.
Only the configuration directory is writable inside the service sandbox.

The service starts without Web, bootstrap listeners, or public management
listeners. Local CLI control binds to `127.0.0.1:19090`; choose a different
unprivileged port with install-only `--control-port`. No node listener is
created by the installer. The daemon initializes its normal empty config/state
on first start. Configure identity and other features through its CLI:

```sh
sudo runuser -u xtier -- /opt/xtier/current/xtierctl \
  --config /etc/xtier/xtier.json --json daemon status

# For a fresh revision-zero configuration only:
sudo runuser -u xtier -- /opt/xtier/current/xtierctl \
  --config /etc/xtier/xtier.json --revision 0 local identity init --name my-node
```

Use the configured `--control 127.0.0.1:<port>` on CLI commands when changing
the default port. Run administrative CLI operations as the service OS user;
the protected configuration/control token belongs to that identity. Preserve
the entire `/etc/xtier` tree when taking an operator-controlled backup.

For TUN deployments, specify **`--network-admin` on initial installation**. This
grants only `CAP_NET_ADMIN` and access to `/dev/net/tun`; the process still runs
as `xtier`. The default grants no capabilities and uses `PrivateDevices=yes`.
Ports below 1024, raw packet features requiring other capabilities, and host
network/sysctl configuration are outside this service profile. Installation
settings remain fixed through upgrades; use a reviewed systemd drop-in for
other service policy. The managed unit file itself must remain unchanged.

## Upgrade and roll back

```sh
sudo bash /srv/xtier/packages/xtier-2.0.1-linux-amd64/install.sh upgrade \
  --artifacts /srv/xtier/packages/xtier-2.0.1-linux-amd64

sudo bash /srv/xtier/packages/xtier-2.0.1-linux-amd64/install.sh rollback

# Or choose an already installed release explicitly:
sudo bash /srv/xtier/packages/xtier-2.0.1-linux-amd64/install.sh rollback \
  --release 2.0.0-linux-amd64
```

Pass the same `--prefix` for every operation on a custom installation. Only one
managed service/configuration is supported per host. A global installer lock
serializes operations. The new release is copied and hashed before the daemon
is stopped; a relative symlink rename switches binaries atomically. The
installer restarts the service and runs `xtierctl --json daemon status` as
`xtier`, also checking the service PID's executable and UID. Health requires
the daemon, Xray, and Rendr to report running, the expected config path, and no
Web listener. `--health-timeout` accepts 5–300 seconds (default 30).

Failure restores the old binary selection and restarts/health-checks that
release, then restores the former stopped/enabled state. An interrupted
transaction is recorded and recovered by the next invocation. A fresh failed
installation leaves configuration and staged releases available for diagnosis;
rerun `install` after resolving the error. Release directories are retained
until uninstall.

Binary rollback does **not** restore configuration, private state, identities,
or schema changes made by a daemon. Check old-version state compatibility and
take a protected backup before upgrading. If the old binary cannot read the
current state, rollback health fails explicitly and its transaction remains
for operator recovery. Ordinary config changes use the running daemon CLI and
do not call this binary installer.

## Uninstall

```sh
sudo bash /srv/xtier/packages/xtier-2.0.1-linux-amd64/install.sh uninstall
```

This stops/disables the service and removes the managed unit and releases.
It preserves `/etc/xtier`, all private state, the service account, and operator
systemd drop-ins. Unknown files in the prefix cause refusal rather than broad
recursive deletion. There is deliberately no state purge option.

This is a native systemd installation path. It does not deliver ipkg/OpenWrt,
iKuai, macOS/Windows services, remote SSH deployment orchestration, automatic
configuration migration, or a Docker deployment profile.

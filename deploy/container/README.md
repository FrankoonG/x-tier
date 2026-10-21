# CLI-only container source profile

This profile supplies a multi-stage image build and a Compose deployment with
persistent private state. It is source code for operator validation, **not a
release-qualified image or an environment-tested deployment**. It supports
Linux `amd64`/`arm64` with `CGO_ENABLED=0`. No frontend assets are copied.

## Build explicitly

Choose trusted immutable base-image references. The Go image must provide the
Go version required by `go.mod`; automatic toolchain download is disabled.
The runtime image must contain `/bin/sh`, CA roots, `stat`, `sha256sum`, `find`,
`id`, `mkdir`, `chmod`, `chown`, and `ln`. No unverified image tag is supplied.

```sh
python3 -B deploy/container/build.py \
  --go-image "$APPROVED_GO_IMAGE_DIGEST" \
  --runtime-image "$APPROVED_RUNTIME_IMAGE_DIGEST" \
  --arch amd64 --version 2.0.0 --tag xtier:operator-2.0.0
```

Each image argument must be `repository@sha256:<64 lowercase hex digits>`.
The helper first performs read-only Docker network/pool checks, then uses
`docker build --network=host`: this build mode allocates no container subnet.
It does not configure the daemon or WSL. Use an already approved native Linux
engine or prevalidated Docker Desktop Linux engine; the wrapper does not claim
to validate Windows/WSL routes itself.

The Dockerfile copies the in-tree Xray replacement module before
`go mod download`. The source verifier checks the exact approved Xray tree
count/hash, its base version and checksum, and the parsed module replacement
set (Xray is the only permitted replacement). Rendr is the published module
`github.com/FrankoonG/rendr/v2`, authenticated by `go.sum`; its license notice
is checked against the downloaded module. Changing those dependencies requires reviewing and
updating the source lock; editing a self-declared manifest is insufficient.
Build provenance and binary SHA256SUMS remain in
`/usr/local/lib/xtier/release/`. Startup verifies that checksum manifest.

The Dockerfile-specific ignore file excludes live config, secret state, local
build products, docs, test evidence, frontend and Git metadata. Keep the exact
source and corresponding notices available when distributing an image.

## Review allocation before deployment

There is no default bridge subnet in this profile. Supply an approved subnet
entirely inside `10.0.0.0/8`, smaller than `/8`, and its gateway. The host policy
also requires explicit non-overlapping Docker bridge/default pools and a WSL
backend without a 172.16/12 NAT range. Check the host's persistent Docker/WSL
configuration and recheck after upgrades/restarts; this profile never rewrites
that configuration.

```sh
export XTIER_IMAGE="$APPROVED_BUILT_IMAGE_DIGEST"
export XTIER_DATA_VOLUME=xtier-private-state
export XTIER_NETWORK_NAME=xtier-approved-network
export XTIER_APPROVED_SUBNET="$OPERATOR_APPROVED_SUBNET"
export XTIER_APPROVED_GATEWAY="$OPERATOR_APPROVED_GATEWAY"
```

`XTIER_IMAGE` must be an immutable repository digest or a local `sha256:` image
ID obtained by inspection. The network inventory JSON passed to preflight must
contain these exact keys:

| Key | Required value |
| --- | --- |
| `selected_subnet`, `selected_gateway` | The selected values above |
| `inventory_source`, `inventory_timestamp` | Inventory provenance and capture time |
| `offline_reserved` | Array of all offline allocation CIDRs |
| `host_routes`, `wsl_routes`, `vpn_routes` | Arrays captured on the actual engine host; explicit empty arrays when absent |
| `wsl_backend_subnets` | Connected WSL backend allocations, separate from remote routes; each must be a proper 10/8 subnet |

Do not guess an unused subnet from an empty ping/ARP response. Reserved
allocations and stopped containers remain occupied. On a repeat deployment,
exclude only the positively identified current Docker bridge route from route
conflict input; the existing Docker network is checked separately by name,
Compose project label, subnet and gateway. Store the full operator inventory
alongside that identified exception so it remains reviewable. This records
allocation evidence, not an additional human-approval requirement. Remote
destinations outside 10/8 are not prohibited by the allocation policy.

```sh
python3 -B deploy/container/preflight.py \
  --project-name xtier --network-inventory /srv/xtier/network-inventory.json --phase before
```

Preflight only inspects Docker info, every network, every container including
stopped containers, and resolved Compose JSON. It rejects non-10 IPv4 address
pools/subnets/endpoints, overlap with reserved/known networks or supplied
routes, inconsistent gateways, and publishing the control port. The route
inventory is operator-supplied evidence, not automatic route discovery.

## Create state and start

Create a **new, explicitly owned** named volume once; inspect any existing
volume instead of reusing an unrelated application's data. The helper performs
ownership setup only on an empty mounted directory. Nonempty state is preserved.

```sh
docker volume create --label io.xtier.owner=operator xtier-private-state
docker compose -p xtier -f deploy/container/compose.yaml --profile setup run --rm --no-deps volume-init
docker compose -p xtier -f deploy/container/compose.yaml up -d xtier
python3 -B deploy/container/preflight.py \
  --project-name xtier --network-inventory /srv/xtier/network-inventory.json --phase after
docker compose -p xtier -f deploy/container/compose.yaml exec --user 65532:65532 xtier \
  xtierctl --config /var/lib/xtier/xtier.json --json daemon status
```

The daemon runs as UID/GID 65532 with no capabilities, a read-only root, private
state mode 0700 and shell umask 0077. Local control is available only inside the
container at `127.0.0.1:19090`; no control/Web port is published. Configure users,
inbounds and other resources through `docker compose exec ... xtierctl`.

To serve node synchronization or bootstrap, set all three corresponding public
resource fields. Book IDs and grant/resource bindings must already be valid;
setting these variables does not create authorization:

```sh
export XTIER_NODE_LISTEN="$NODE_CONTAINER_LITERAL_IP_AND_PORT"
export XTIER_NODE_BOOK="$INSTALLED_BOOK_ID"
export XTIER_NODE_INBOUND="$AUTHORIZED_SYNC_RESOURCE_ID"
export XTIER_NODE_BIND_IP="$EXPLICIT_HOST_BIND_IP"
export XTIER_NODE_TCP_PORT="$NODE_HOST_TCP_PORT"
export XTIER_NODE_TCP_CONTAINER_PORT="$NODE_CONTAINER_TCP_PORT"

python3 -B deploy/container/preflight.py --node-tcp \
  --project-name xtier --network-inventory /srv/xtier/network-inventory.json --phase before
docker compose -p xtier -f deploy/container/compose.yaml \
  -f deploy/container/compose.node-tcp.yaml up -d xtier
```

For bootstrap, use `XTIER_BOOTSTRAP_LISTEN`, `XTIER_BOOTSTRAP_BOOK`,
`XTIER_BOOTSTRAP_INBOUND`, `XTIER_BOOTSTRAP_BIND_IP`,
`XTIER_BOOTSTRAP_TCP_PORT`, `XTIER_BOOTSTRAP_CONTAINER_PORT` and the
`compose.bootstrap-port.yaml` override plus preflight `--bootstrap-port`.
For a configured TCP+UDP node listener use `compose.node-ports.yaml` and
preflight `--node-ports` instead of the TCP-only override. Port publication is
always explicit; use the same overrides for before/after checks and lifecycle
commands. These variables contain resource selectors, never credentials.

## Stop, recreate, upgrade and rollback

Use `docker compose ... stop xtier` or `docker compose ... down` with the same
project/overrides. The named data volume is declared external and survives
recreation. Do not remove it or pass destructive volume-pruning commands.

Before changing the immutable image, stop the daemon and create a complete
protected backup using the offline CLI from the old image as UID 65532, with
explicit private password/output mounts. Then change `XTIER_IMAGE`, rerun
preflight, recreate, and check CLI health. To roll binaries back, select the
previous immutable image and recreate; this does not undo state/schema changes.
Keep a tested old-version-compatible protected backup for full state recovery.

The profile does not grant NET_ADMIN, mount `/dev/net/tun`, configure routing,
or claim TUN/kernel forwarding support. Those require a separately reviewed
host-capability deployment. No iKuai compatibility is implied.

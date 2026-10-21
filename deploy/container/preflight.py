#!/usr/bin/env python3
"""Read-only Docker/Compose IPv4 allocation inspection. Never creates networks."""

import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ALLOWED = ipaddress.ip_network("10.0.0.0/8")
RESERVED = [ipaddress.ip_network(value) for value in (
    "10.130.32.0/24", "10.130.40.0/24", "10.99.0.0/24", "10.99.1.0/24", "10.244.0.0/24")]
IMAGE = re.compile(r"(?:[A-Za-z0-9][A-Za-z0-9._:/-]*@)?sha256:[0-9a-f]{64}\Z")


class CheckError(Exception):
    pass


def command(args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=30, check=False)
    if result.returncode:
        raise CheckError("read-only Docker inspection failed; check the selected engine/context")
    return result.stdout


def document(args):
    return json.loads(command(args))


def subnet(value, connected=True):
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError:
        raise CheckError("invalid network CIDR") from None
    if network.version != 4 or not network.subnet_of(ALLOWED) or connected and network == ALLOWED:
        raise CheckError("every container allocation must be a proper subnet of 10.0.0.0/8")
    return network


def address(value):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        raise CheckError("invalid container IPv4 address") from None
    if ip.version != 4 or ip not in ALLOWED:
        raise CheckError("container/gateway address is outside 10.0.0.0/8")
    return ip


def inspect_engine():
    info = document(["docker", "info", "--format", "{{json .}}"])
    if info.get("OSType") != "linux":
        raise CheckError("this profile requires the selected Linux Docker engine")
    pools = info.get("DefaultAddressPools") or []
    if not pools:
        raise CheckError("engine does not expose explicit default address pools; do not accept factory pools")
    parsed_pools = []
    for pool in pools:
        base = subnet(pool.get("Base", ""), connected=False)
        size = pool.get("Size")
        if type(size) is not int or not base.prefixlen <= size <= 30:
            raise CheckError("invalid automatic address-pool size")
        if any(base.overlaps(existing) for existing in parsed_pools):
            raise CheckError("automatic Docker pools overlap")
        if any(base.overlaps(reserved) for reserved in RESERVED):
            raise CheckError("automatic Docker pool overlaps a reserved host/test allocation")
        parsed_pools.append(base)
    ids = command(["docker", "network", "ls", "--format", "{{.ID}} "]).split()
    networks = document(["docker", "network", "inspect", *ids]) if ids else []
    connected = []
    bridge = None
    for network in networks:
        for entry in network.get("IPAM", {}).get("Config") or []:
            if not entry.get("Subnet"):
                continue
            allocated = subnet(entry["Subnet"])
            if entry.get("Gateway") and address(entry["Gateway"]) not in allocated:
                raise CheckError("gateway is outside its allocated subnet")
            for value in (entry.get("AuxiliaryAddresses") or {}).values():
                if address(value) not in allocated:
                    raise CheckError("network auxiliary address is outside its subnet")
            connected.append((network, allocated))
            if network.get("Name") == "bridge":
                bridge = allocated
        for endpoint in (network.get("Containers") or {}).values():
            if endpoint.get("IPv4Address"):
                address(str(ipaddress.ip_interface(endpoint["IPv4Address"]).ip))
            if endpoint.get("IPv6Address"):
                raise CheckError("this profile does not permit allocated container IPv6 endpoints")
    if bridge is None or any(bridge.overlaps(pool) for pool in parsed_pools):
        raise CheckError("default bridge is missing or overlaps the explicit automatic pool")
    # Include stopped containers and their explicit requested addresses.
    ids = command(["docker", "ps", "-aq"]).split()
    containers = document(["docker", "inspect", *ids]) if ids else []
    for container in containers:
        for endpoint in container.get("NetworkSettings", {}).get("Networks", {}).values():
            requested = endpoint.get("IPAMConfig") or {}
            for value in (endpoint.get("IPAddress"), endpoint.get("Gateway"), requested.get("IPv4Address")):
                if value:
                    address(value)
            if endpoint.get("GlobalIPv6Address") or requested.get("IPv6Address"):
                raise CheckError("this allocation policy/profile does not permit IPv6 container subnets")
    return connected, len(containers)


def inspect_compose(files, project, phase, inventory):
    selected_image = os.environ.get("XTIER_IMAGE", "")
    if not IMAGE.fullmatch(selected_image):
        raise CheckError("XTIER_IMAGE must be an immutable repository digest or local sha256 image ID")
    wanted = subnet(os.environ.get("XTIER_APPROVED_SUBNET", ""))
    gateway = address(os.environ.get("XTIER_APPROVED_GATEWAY", ""))
    if gateway not in wanted or gateway in (wanted.network_address, wanted.broadcast_address):
        raise CheckError("approved gateway is not a usable address of the approved subnet")
    if inventory.get("selected_subnet") != str(wanted) or inventory.get("selected_gateway") != str(gateway):
        raise CheckError("environment differs from the selected network inventory")
    if not inventory.get("inventory_source") or not inventory.get("inventory_timestamp"):
        raise CheckError("network inventory must identify its source and timestamp")
    for key in ("offline_reserved", "host_routes", "wsl_routes", "vpn_routes", "wsl_backend_subnets"):
        if not isinstance(inventory.get(key), list):
            raise CheckError("inventory must include offline, host, WSL, VPN routes and backend allocations")
    for backend in inventory["wsl_backend_subnets"]:
        if wanted.overlaps(subnet(backend)):
            raise CheckError("proposed subnet overlaps a connected WSL backend allocation")
    for existing in RESERVED + [ipaddress.ip_network(value, strict=True) for value in inventory["offline_reserved"]]:
        if wanted.overlaps(existing):
            raise CheckError("proposed subnet overlaps an offline or host-policy reservation")
    # Routes must be captured on the selected Docker host, including Desktop's
    # WSL backend. They are operator-supplied evidence, not auto-discovery claims.
    for key in ("host_routes", "wsl_routes", "vpn_routes"):
        for value in inventory[key]:
            route = ipaddress.ip_network(value, strict=True)
            if route.version != 4 or route.prefixlen == 0:
                continue
            if wanted.overlaps(route):
                raise CheckError("proposed allocation overlaps a captured host/WSL/VPN route; refresh the inventory excluding only its verified existing Docker bridge route")
    args = ["docker", "compose", "--project-name", project]
    for file in files:
        args += ["-f", str(file)]
    resolved = document(args + ["config", "--format", "json"])
    network = resolved.get("networks", {}).get("private", {})
    actual = network.get("ipam", {}).get("config", [])
    if network.get("driver") != "bridge" or network.get("enable_ipv6") or len(actual) != 1 or actual[0].get("subnet") != str(wanted) or actual[0].get("gateway") != str(gateway):
        raise CheckError("resolved Compose network differs from the approved allocation")
    if set(resolved.get("networks", {})) != {"private"}:
        raise CheckError("unexpected Compose network could allocate an unreviewed pool")
    if any(key not in ("subnet", "gateway") for key in actual[0]):
        raise CheckError("unexpected Compose static address-pool override")
    for service in resolved.get("services", {}).values():
        for port in service.get("ports") or []:
            if int(port.get("target", 0)) == 19090:
                raise CheckError("the control port must never be published")
            if not 1 <= int(port.get("target", 0)) <= 65535:
                raise CheckError("invalid explicit node port")
    connected, container_count = inspect_engine()
    own_name = network.get("name")
    found = False
    for existing, allocated in connected:
        if existing.get("Name") == own_name:
            labels = existing.get("Labels") or {}
            if labels.get("com.docker.compose.project") != project or allocated != wanted:
                raise CheckError("network name is owned by another project or allocation")
            found = True
        elif wanted.overlaps(allocated):
            raise CheckError("proposed subnet overlaps an existing Docker network")
    if phase == "after" and not found:
        raise CheckError("the expected owned network was not found after deployment")
    print(json.dumps({"verified": True, "phase": phase, "subnet": str(wanted), "gateway": str(gateway),
                      "containers_including_stopped": container_count, "route_inventory": "operator-supplied"}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-only", action="store_true", help="inspect pools/networks/endpoints before a host-network build")
    parser.add_argument("--network-inventory", help="JSON allocation and host/WSL/VPN route inventory; provenance is not an extra approval")
    parser.add_argument("--project-name", default="xtier")
    parser.add_argument("--phase", choices=("before", "after"), default="before")
    parser.add_argument("--node-ports", action="store_true")
    parser.add_argument("--node-tcp", action="store_true")
    parser.add_argument("--bootstrap-port", action="store_true")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", args.project_name):
        parser.error("invalid project name")
    if args.engine_only:
        networks, count = inspect_engine()
        print(json.dumps({"verified": True, "connected_subnets": len(networks), "containers_including_stopped": count}))
        return
    if not args.network_inventory:
        parser.error("--network-inventory is required for Compose inspection")
    inventory = json.loads(Path(args.network_inventory).read_text(encoding="utf-8"))
    if not isinstance(inventory, dict):
        parser.error("network inventory must be an object")
    directory = Path(__file__).absolute().parent
    files = [directory / "compose.yaml"]
    if args.node_ports:
        files.append(directory / "compose.node-ports.yaml")
    if args.node_tcp:
        if args.node_ports:
            parser.error("choose --node-tcp or --node-ports, not both")
        files.append(directory / "compose.node-tcp.yaml")
    if args.bootstrap_port:
        files.append(directory / "compose.bootstrap-port.yaml")
    inspect_compose(files, args.project_name, args.phase, inventory)


if __name__ == "__main__":
    try:
        main()
    except (CheckError, OSError, ValueError, subprocess.TimeoutExpired) as error:
        print(f"xtier container preflight: {error}", file=sys.stderr)
        sys.exit(1)

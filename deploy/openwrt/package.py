#!/usr/bin/env python3
"""Create an offline opkg IPK from checksum-verified prebuilt Linux executables."""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import struct
import sys
import tarfile
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).absolute().parent.parent / "linux"))
from common import (DeployError, PAYLOAD, absolute_path, check_path, digest,
                    elf_arch, read_regular, verify_release, version_id)


def static_elf(path, arch):
    elf_arch(path, arch)
    with path.open("rb") as source:
        header = source.read(64)
        phoff = struct.unpack_from("<Q", header, 32)[0]
        entsize, count = struct.unpack_from("<HH", header, 54)
        if count > 128 or entsize < 56 or phoff + entsize * count > path.stat().st_size:
            raise DeployError("invalid ELF program header table")
        for index in range(count):
            source.seek(phoff + index * entsize)
            program = source.read(entsize)
            kind = struct.unpack_from("<I", program)[0]
            if kind == 3:  # PT_INTERP
                raise DeployError("OpenWrt package requires static binaries without a dynamic interpreter")
            if kind == 2:  # PT_DYNAMIC: static PIE may exist, dependencies may not.
                offset, size = struct.unpack_from("<Q", program, 8)[0], struct.unpack_from("<Q", program, 32)[0]
                if size > 1 << 20 or offset + size > path.stat().st_size:
                    raise DeployError("invalid dynamic section")
                source.seek(offset)
                dynamic = source.read(size)
                if any(struct.unpack_from("<Q", dynamic, position)[0] == 1 for position in range(0, len(dynamic) - 15, 16)):
                    raise DeployError("binary has a dynamic shared-library dependency")


def verify_inputs(directory):
    check_path(directory)
    names = {file.name for file in directory.iterdir()}
    if names == set(PAYLOAD) | {"SHA256SUMS"}:
        meta = verify_release(directory)
    else:
        allowed = {"xtierd", "xtierctl", "release.json", "SHA256SUMS"}
        if "source.json" in names:
            allowed.add("source.json")
        if names != allowed:
            raise DeployError("input must be an extracted native release or minimal binary/metadata/SHA256SUMS directory")
        hashes = {}
        for line in read_regular(directory / "SHA256SUMS", 16384).decode("ascii").splitlines():
            match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9._-]+)", line)
            if not match or match[2] in hashes:
                raise DeployError("invalid SHA256SUMS")
            hashes[match[2]] = match[1]
        if set(hashes) != allowed - {"SHA256SUMS"}:
            raise DeployError("input manifest does not cover the exact payload")
        for name, expected in hashes.items():
            check_path(directory / name)
            if digest(directory / name) != expected:
                raise DeployError("input SHA256 mismatch")
        meta = json.loads(read_regular(directory / "release.json", 4096))
        if not isinstance(meta, dict) or set(meta) != {"format", "product", "version", "os", "arch"} or meta["format"] != 1 or meta["product"] != "xtier" or meta["os"] != "linux" or meta["arch"] not in ("amd64", "arm64"):
            raise DeployError("invalid Linux release metadata")
        version_id(meta["version"])
    for name in ("xtierd", "xtierctl"):
        static_elf(directory / name, meta["arch"])
    return meta


def tar_payload(files):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz", format=tarfile.USTAR_FORMAT) as archive:
        for name, (payload, mode) in sorted(files.items()):
            info = tarfile.TarInfo("./" + name)
            info.size, info.mode = len(payload), mode
            info.uid = info.gid = info.mtime = 0
            info.uname = info.gname = "root"
            archive.addfile(info, io.BytesIO(payload))
    return buffer.getvalue()


def ar_member(output, name, payload):
    header = ((name + "/").ljust(16) + "0".ljust(12) + "0".ljust(6) + "0".ljust(6)
              + "100644".ljust(8) + str(len(payload)).ljust(10) + "`\n")
    if len(header) != 60:
        raise DeployError("invalid IPK member header")
    output.write(header.encode("ascii"))
    output.write(payload)
    if len(payload) % 2:
        output.write(b"\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", required=True)
    parser.add_argument("--output", required=True, help="existing absolute directory")
    parser.add_argument("--opkg-arch", required=True, help="exact architecture from the target's opkg print-architecture")
    parser.add_argument("--release", type=int, default=1, help="positive OpenWrt package revision")
    args = parser.parse_args()
    if not 1 <= args.release <= 65535 or not re.fullmatch(r"[a-z0-9][a-z0-9_+-]{0,63}", args.opkg_arch):
        parser.error("invalid package revision or opkg architecture")
    source, output = absolute_path(args.artifacts), absolute_path(args.output)
    check_path(source); check_path(output)
    if not output.is_dir():
        raise DeployError("output must be an existing real directory")
    manifest_digest = digest(source / "SHA256SUMS")
    meta = verify_inputs(source)
    if digest(source / "SHA256SUMS") != manifest_digest:
        raise DeployError("artifact manifest changed during validation")
    if meta["arch"] == "amd64" and args.opkg_arch != "x86_64" or meta["arch"] == "arm64" and not args.opkg_arch.startswith("aarch64_"):
        raise DeployError("opkg architecture does not match the supplied ELF family")
    version = meta["version"] + "-" + str(args.release)
    package = output / f"xtier_{version}_{args.opkg_arch}.ipk"
    checksum = output / (package.name + ".sha256")
    if package.exists() or package.is_symlink() or checksum.exists() or checksum.is_symlink():
        raise DeployError("output already exists")
    assets = Path(__file__).absolute().parent
    repository = assets.parent.parent
    data = {
        "usr/bin/xtierd": (read_regular(source / "xtierd"), 0o755),
        "usr/bin/xtierctl": (read_regular(source / "xtierctl"), 0o755),
        "usr/share/xtier/release.json": (read_regular(source / "release.json", 4096), 0o644),
        "etc/init.d/xtier": (read_regular(assets / "xtier.init"), 0o755),
        "etc/config/xtier": (read_regular(assets / "xtier.config"), 0o600),
        "usr/libexec/xtier/setup.sh": (read_regular(assets / "setup.sh"), 0o755),
        "usr/libexec/xtier/check-state.sh": (read_regular(assets / "check-state.sh"), 0o755),
        "usr/libexec/xtier/run.sh": (read_regular(assets / "run.sh"), 0o755),
        "etc/uci-defaults/95-xtier-setup": (read_regular(assets / "95-xtier-setup"), 0o755),
        "lib/upgrade/keep.d/xtier": (read_regular(assets / "keep.d"), 0o644),
        "usr/share/doc/xtier/README.md": (read_regular(assets / "README.md"), 0o644),
        "usr/share/licenses/xtier/LICENSE": (read_regular(repository / "LICENSE"), 0o644),
        "usr/share/licenses/xtier/Xray-LICENSE": (read_regular(repository / "third_party/xray-core/LICENSE"), 0o644),
        "usr/share/licenses/xtier/Rendr-LICENSE": (read_regular(repository / "third_party/rendr-LICENSE"), 0o644),
    }
    if (source / "source.json").exists():
        data["usr/share/xtier/source.json"] = (read_regular(source / "source.json", 16384), 0o644)
    # Recheck the source bytes actually copied into this package against the
    # pinned input manifest, not just an earlier mutable path observation.
    input_hashes = {line.split("  ")[1]: line.split("  ")[0] for line in read_regular(source / "SHA256SUMS", 16384).decode("ascii").splitlines()}
    if digest(source / "SHA256SUMS") != manifest_digest:
        raise DeployError("artifact manifest changed before packaging")
    for name in ("xtierd", "xtierctl", "release.json", *( ["source.json"] if "source.json" in input_hashes else [] )):
        installed = "usr/bin/" + name if name in ("xtierd", "xtierctl") else "usr/share/xtier/" + name
        if hashlib.sha256(data[installed][0]).hexdigest() != input_hashes[name]:
            raise DeployError("artifact changed while copying")
    mutable = {"etc/config/xtier", "etc/uci-defaults/95-xtier-setup"}
    sums = "".join(hashlib.sha256(payload).hexdigest() + "  " + name + "\n" for name, (payload, _) in sorted(data.items()) if name not in mutable)
    data["usr/share/xtier/SHA256SUMS"] = (sums.encode("ascii"), 0o644)
    installed_size = (sum(len(payload) for payload, _ in data.values()) + 1023) // 1024
    control = (f"Package: xtier\nVersion: {version}\nArchitecture: {args.opkg_arch}\n"
               "Maintainer: X-Tier operator-built package\nSection: net\nPriority: optional\n"
               "License: GPL-3.0\nDepends: libc, ca-bundle, procd, shadow-useradd, shadow-groupadd, shadow-su, coreutils-stat, coreutils-sha256sum\n"
               f"Installed-Size: {installed_size}\nDescription: X-Tier CLI-managed daemon (operator-built, unqualified)\n"
               " Static prebuilt binaries; private state is retained on removal.\n").encode()
    control_files = {"control": (control, 0o644)}
    control_files["conffiles"] = (b"/etc/config/xtier\n", 0o644)
    for name in ("preinst", "postinst", "prerm", "postrm"):
        control_files[name] = (read_regular(assets / name), 0o755)
    control_archive, data_archive = tar_payload(control_files), tar_payload(data)
    fd, temporary = tempfile.mkstemp(prefix=".xtier-ipk-", dir=output)
    try:
        with os.fdopen(fd, "wb") as target:
            target.write(b"!<arch>\n")
            ar_member(target, "debian-binary", b"2.0\n")
            ar_member(target, "control.tar.gz", control_archive)
            ar_member(target, "data.tar.gz", data_archive)
            target.flush(); os.fsync(target.fileno())
        package_digest = digest(Path(temporary))
        os.link(temporary, package)
        try:
            with checksum.open("x", encoding="ascii") as target:
                target.write(f"{package_digest}  {package.name}\n")
        except BaseException:
            package.unlink()
            raise
    finally:
        Path(temporary).unlink(missing_ok=True)
    print(package)
    print(checksum)


if __name__ == "__main__":
    try:
        main()
    except (DeployError, OSError, ValueError, struct.error) as error:
        print(f"xtier IPK packaging: {error}", file=sys.stderr)
        sys.exit(1)

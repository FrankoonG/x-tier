"""Standard-library helpers shared by the offline Linux package and installer."""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat


PAYLOAD = (
    "xtierd", "xtierctl", "release.json", "install.sh", "installer.py",
    "common.py", "xtierd.service.in", "README.md",
)
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,79}\Z")
MACHINES = {"amd64": 62, "arm64": 183}


class DeployError(Exception):
    pass


def version_id(value):
    if not isinstance(value, str) or not VERSION.fullmatch(value) or ".." in value:
        raise DeployError("version/release must be 1-80 plain letters, digits, '.', '_', '+', '-' (no '..')")
    return value


def absolute_path(value):
    if not re.fullmatch(r"/[A-Za-z0-9._+/-]+", value) or "//" in value:
        raise DeployError("paths must be absolute and use only letters, digits, '.', '_', '+', '/', '-'")
    if any(part in (".", "..") for part in value.split("/")) or value.endswith("/"):
        raise DeployError("paths must be canonical, without '.', '..' or a trailing slash")
    path = Path(value)
    if len(path.parts) < 3:
        raise DeployError("choose a dedicated directory beneath an absolute parent directory")
    return path


def check_path(path, *, root_owned=False, allow_missing=False):
    """Reject symlinks in every existing ancestor, not just the leaf."""
    parts = list(reversed(path.parents)) + [path]
    for index, part in enumerate(parts):
        try:
            info = part.lstat()
        except FileNotFoundError:
            if allow_missing:
                return
            raise DeployError(f"missing path: {part}") from None
        if stat.S_ISLNK(info.st_mode):
            raise DeployError(f"symlinks are forbidden here: {part}")
        if index < len(parts) - 1 and not stat.S_ISDIR(info.st_mode):
            raise DeployError(f"path ancestor is not a directory: {part}")
        if root_owned and (info.st_uid != 0 or info.st_mode & 0o022):
            raise DeployError(f"installation path must be root-owned and not group/other-writable: {part}")


def read_regular(path, limit=None):
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise DeployError(f"expected a regular file without hard links: {path}")
        if limit is not None and info.st_size > limit:
            raise DeployError(f"file exceeds its size limit: {path}")
        with os.fdopen(fd, "rb", closefd=False) as source:
            return source.read()
    finally:
        os.close(fd)


def digest(path):
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise DeployError(f"expected a regular file without hard links: {path}")
        with os.fdopen(fd, "rb", closefd=False) as source:
            result = hashlib.sha256()
            for block in iter(lambda: source.read(1 << 20), b""):
                result.update(block)
        return result.hexdigest()
    finally:
        os.close(fd)


def copy_regular(source, destination, mode):
    fd = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise DeployError(f"expected a regular file without hard links: {source}")
        with os.fdopen(fd, "rb", closefd=False) as input_file, destination.open("xb") as output:
            os.fchmod(output.fileno(), mode)
            shutil.copyfileobj(input_file, output, 1 << 20)
            output.flush()
            os.fsync(output.fileno())
    finally:
        os.close(fd)


def elf_arch(path, expected):
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        header = os.read(fd, 64)
    finally:
        os.close(fd)
    if len(header) < 64 or header[:4] != b"\x7fELF" or header[4:7] != b"\x02\x01\x01":
        raise DeployError(f"expected a 64-bit little-endian ELF binary: {path.name}")
    if header[7] not in (0, 3) or int.from_bytes(header[18:20], "little") != MACHINES[expected]:
        raise DeployError(f"ELF architecture/ABI differs from linux/{expected}: {path.name}")


def verify_release(directory, *, root_owned=False):
    check_path(directory, root_owned=root_owned)
    if not directory.is_dir():
        raise DeployError("artifact/release path must be a directory")
    if set(item.name for item in directory.iterdir()) != set(PAYLOAD) | {"SHA256SUMS"}:
        raise DeployError("release contains missing or unexpected files")
    for name in (*PAYLOAD, "SHA256SUMS"):
        check_path(directory / name, root_owned=root_owned)
    hashes = {}
    manifest = read_regular(directory / "SHA256SUMS", 8192).decode("ascii")
    for line in manifest.splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9._-]+)", line)
        if not match or match[2] in hashes:
            raise DeployError("invalid or duplicate SHA256SUMS record")
        hashes[match[2]] = match[1]
    if set(hashes) != set(PAYLOAD):
        raise DeployError("SHA256SUMS must name each supported payload exactly once")
    for name, expected in hashes.items():
        if digest(directory / name) != expected:
            raise DeployError(f"SHA256 mismatch: {name}")
    meta = json.loads(read_regular(directory / "release.json", 4096))
    if not isinstance(meta, dict) or set(meta) != {"format", "product", "version", "os", "arch"}:
        raise DeployError("invalid release metadata")
    if type(meta["format"]) is not int or meta["format"] != 1 or meta["product"] != "xtier" or meta["os"] != "linux" or not isinstance(meta["arch"], str) or meta["arch"] not in MACHINES:
        raise DeployError("unsupported release platform/format")
    version_id(meta["version"])
    for name in ("xtierd", "xtierctl"):
        elf_arch(directory / name, meta["arch"])
    return meta


def release_id(meta):
    return version_id(meta["version"] + "-linux-" + meta["arch"])

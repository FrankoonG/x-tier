#!/usr/bin/env python3
"""Offline packaging of operator-supplied, already-built Linux executables."""

import argparse
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile

sys.dont_write_bytecode = True

from common import (DeployError, MACHINES, PAYLOAD, absolute_path, check_path,
                    copy_regular, digest, elf_arch, release_id, verify_release, version_id)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", required=True, help="absolute directory containing built xtierd and xtierctl")
    parser.add_argument("--output", required=True, help="absolute existing output directory; files are never overwritten")
    parser.add_argument("--version", required=True)
    parser.add_argument("--arch", required=True, choices=sorted(MACHINES))
    args = parser.parse_args()
    artifacts, output = absolute_path(args.artifacts), absolute_path(args.output)
    check_path(artifacts)
    check_path(output)
    if not artifacts.is_dir() or not output.is_dir():
        raise DeployError("artifacts and output must be real directories")
    meta = {"format": 1, "product": "xtier", "version": version_id(args.version), "os": "linux", "arch": args.arch}
    name = "xtier-" + release_id(meta)
    archive = output / (name + ".tar.gz")
    checksum = output / (archive.name + ".sha256")
    if archive.exists() or archive.is_symlink() or checksum.exists() or checksum.is_symlink():
        raise DeployError("package output already exists; choose another version/output directory")
    assets = Path(__file__).absolute().parent
    check_path(assets)
    for binary in ("xtierd", "xtierctl"):
        check_path(artifacts / binary)
        elf_arch(artifacts / binary, args.arch)
    # All temporary material stays beneath the selected output directory.
    with tempfile.TemporaryDirectory(prefix=".xtier-package-", dir=output) as temporary:
        staging = Path(temporary) / name
        staging.mkdir(mode=0o755)
        for file in PAYLOAD:
            if file == "release.json":
                (staging / file).write_text(json.dumps(meta, sort_keys=True) + "\n", encoding="utf-8")
            else:
                source = artifacts / file if file in ("xtierd", "xtierctl") else assets / file
                check_path(source)
                copy_regular(source, staging / file, 0o644)
            (staging / file).chmod(0o755 if file in ("xtierd", "xtierctl", "install.sh") else 0o644)
        (staging / "SHA256SUMS").write_text("".join(f"{digest(staging / file)}  {file}\n" for file in PAYLOAD), encoding="ascii")
        verify_release(staging)
        temporary_archive = Path(temporary) / archive.name
        with tarfile.open(temporary_archive, "w:gz", format=tarfile.PAX_FORMAT) as target:
            for file in sorted(staging.iterdir()):
                info = target.gettarinfo(str(file), arcname=name + "/" + file.name)
                info.uid = info.gid = 0
                info.uname = info.gname = "root"
                with file.open("rb") as source:
                    target.addfile(info, source)
        # Hard-link publication refuses replacement of any existing output.
        archive_digest = digest(temporary_archive)
        os.link(temporary_archive, archive)
        try:
            with checksum.open("x", encoding="ascii") as target:
                target.write(f"{archive_digest}  {archive.name}\n")
        except BaseException:
            archive.unlink()
            raise
    print(archive)
    print(checksum)


if __name__ == "__main__":
    try:
        main()
    except (DeployError, OSError, ValueError) as error:
        print(f"package-linux: {error}", file=sys.stderr)
        sys.exit(1)

#!/usr/bin/env python3
"""Explicit operator-invoked image build; validates immutable inputs first."""
import argparse
from pathlib import Path
import re
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go-image", required=True, help="trusted Go image repository@sha256:digest")
    parser.add_argument("--runtime-image", required=True, help="trusted runtime repository@sha256:digest with sh/coreutils/CA roots")
    parser.add_argument("--arch", choices=("amd64", "arm64"), required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--tag", required=True, help="local output image tag; inspect its immutable ID before Compose use")
    args = parser.parse_args()
    immutable = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]*@sha256:[0-9a-f]{64}\Z")
    if not immutable.fullmatch(args.go_image) or not immutable.fullmatch(args.runtime_image):
        parser.error("both base images require explicit immutable digests")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,79}", args.version) or ".." in args.version:
        parser.error("invalid version")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,200}", args.tag):
        parser.error("invalid output tag")
    directory = Path(__file__).absolute().parent
    root = directory.parent.parent
    subprocess.run([sys.executable, "-B", str(directory / "preflight.py"), "--engine-only"], check=True)
    # host is an explicit non-allocating build network mode. The service itself
    # still uses its separately approved bridge; no factory build subnet is used.
    subprocess.run(["docker", "build", "--network=host", "--platform", "linux/" + args.arch,
                    "--build-arg", "GO_IMAGE=" + args.go_image, "--build-arg", "RUNTIME_IMAGE=" + args.runtime_image,
                    "--build-arg", "VERSION=" + args.version, "-f", str(directory / "Dockerfile"), "-t", args.tag, str(root)], check=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"xtier container build failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)

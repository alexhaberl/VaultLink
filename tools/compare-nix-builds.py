#!/usr/bin/env python3
"""Verify three native package builds and fresh VM results per architecture."""

import argparse
from pathlib import Path
import re
import sys


SYSTEMS = {"amd64": ("x86_64-linux", "kvm"), "arm64": ("aarch64-linux", "tcg")}
GUESTS = ("local", "smb", "upgrade")


def compare(root: Path, commit: str, architecture: str) -> None:
    system, acceleration = SYSTEMS[architecture]
    reference = {}
    for guest in GUESTS:
        directory = root / f"nixos-{architecture}-{guest}-{commit}"
        expected = (
            f"commit={commit}\nsystem={system}\nacceleration={acceleration}\n"
            f"guest={guest}\nstate=success\n"
        )
        if (directory / "result.env").read_bytes() != expected.encode():
            raise ValueError(f"{guest} did not confirm the expected build and VM test")
        for name in ("binary.sha256", "output.sha256"):
            digest = (directory / name).read_bytes()
            if not re.fullmatch(rb"[0-9a-f]{64}\n", digest):
                raise ValueError(f"invalid {name} for {guest}")
            if reference.setdefault(name, digest) != digest:
                raise ValueError(f"{name} differs between local and {guest}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("commit")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-f0-9]{40}", args.commit):
        parser.error("expected a full Git commit")
    failed = False
    for architecture in SYSTEMS:
        try:
            compare(args.directory, args.commit, architecture)
        except (OSError, ValueError) as error:
            print(f"{architecture}: {error}", file=sys.stderr)
            print(f"{architecture}=failure")
            failed = True
        else:
            print(f"{architecture}=success")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())

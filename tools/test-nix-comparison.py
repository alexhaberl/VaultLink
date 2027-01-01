#!/usr/bin/env python3
"""Check that NixOS publication requires matching, commit-bound worker results."""

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


CHECK = Path(__file__).with_name("compare-nix-builds.py")
COMMIT = "a" * 40


class NixComparisonTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for arch, system, accel, digit in (
            ("amd64", "x86_64-linux", "kvm", "1"),
            ("arm64", "aarch64-linux", "tcg", "2"),
        ):
            for guest in ("local", "smb", "upgrade"):
                directory = self.root / f"nixos-{arch}-{guest}-{COMMIT}"
                directory.mkdir()
                (directory / "result.env").write_bytes(
                    f"commit={COMMIT}\nsystem={system}\nacceleration={accel}\n"
                    f"guest={guest}\nstate=success\n".encode()
                )
                (directory / "binary.sha256").write_bytes((digit * 64 + "\n").encode())
                (directory / "output.sha256").write_bytes(b"f" * 64 + b"\n")
        self.worker = self.root / f"nixos-arm64-upgrade-{COMMIT}"

    def verify(self, arm64):
        result = subprocess.run(
            [sys.executable, str(CHECK), str(self.root), COMMIT],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0 if arm64 == "success" else 1, result.stderr)
        self.assertEqual(result.stdout, f"amd64=success\narm64={arm64}\n")

    def test_hashes_only_need_to_match_within_one_architecture(self):
        self.verify("success")

    def test_missing_result_fails_its_architecture(self):
        (self.worker / "result.env").unlink()
        self.verify("failure")

    def test_stale_mislabeled_or_failed_guest(self):
        path = self.worker / "result.env"
        valid = path.read_bytes()
        for value in (COMMIT, "tcg", "aarch64-linux", "upgrade", "success"):
            with self.subTest(value=value):
                path.write_bytes(valid.replace(value.encode(), b"wrong"))
                self.verify("failure")

    def test_differing_hashes_and_identical_invalid_hashes(self):
        for name in ("binary.sha256", "output.sha256"):
            with self.subTest(name=name):
                original = (self.worker / name).read_bytes()
                (self.worker / name).write_bytes(b"0" * 64 + b"\n")
                self.verify("failure")
                paths = list(self.root.glob(f"nixos-arm64-*/{name}"))
                for path in paths:
                    path.write_bytes(b"")
                self.verify("failure")
                for path in paths:
                    path.write_bytes(original)


if __name__ == "__main__":
    unittest.main()

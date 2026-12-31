#!/usr/bin/env python3
"""Exercise the real server process, TLS startup and orderly SIGTERM cleanup."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import runpy
import signal
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
BIN = Path(os.environ.get("VAULTLINK_BIN", ROOT / "target/debug/vaultlink")).resolve()


def unused_port() -> int:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def mount_identity(path: Path) -> tuple[str, str]:
    mount_id = subprocess.check_output(
        ["findmnt", "--target", str(path), "--noheadings", "--output", "ID"],
        text=True, timeout=5,
    ).strip()
    # findmnt can resolve /dev/root to /dev/sda1 on native runners. Production
    # validates the literal kernel source, so select by ID and retain that name.
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        fields = line.split()
        if fields[0] == mount_id:
            filesystem, source = fields[fields.index("-") + 1:][:2]
            return filesystem, re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), source)
    raise RuntimeError(f"mount {mount_id} disappeared while preparing the TLS fixture")


def rejects(config: Path, label: str) -> None:
    result = subprocess.run([str(BIN), "--config", str(config)], capture_output=True, timeout=20, check=False)
    assert result.returncode != 0, f"{label} unexpectedly started"
    print(f"runtime: rejected {label}")


def check_tls_reload(process: subprocess.Popen, url: str, log: Path, cert: Path, key: Path) -> None:
    address = urllib.parse.urlsplit(url)
    original = cert.read_text()
    replacement = subprocess.check_output(
        ["openssl", "req", "-x509", "-key", str(key), "-days", "1",
         "-subj", "/CN=renewed", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
        text=True, timeout=20)
    assert replacement != original
    for content, expected, message in [
        ("invalid", original, "previous certificate remains active"),
        (replacement, replacement, "TLS certificate reloaded after SIGHUP"),
    ]:
        cert.write_text(content)
        process.send_signal(signal.SIGHUP)
        deadline = time.monotonic() + 5
        while message not in log.read_text():
            assert time.monotonic() < deadline and process.poll() is None, log.read_text()
            time.sleep(0.05)
        presented = ssl.get_server_certificate((address.hostname, address.port), timeout=3)
        assert ssl.PEM_cert_to_DER_cert(presented) == ssl.PEM_cert_to_DER_cert(expected)


def start_and_shutdown(config: Path, url: str, log: Path, *, proxy: Path | None = None,
                       reload_files: tuple[Path, Path] | None = None) -> None:
    headers = {}
    if proxy:
        context = ssl.create_default_context(cafile=str(proxy / "ca.crt"))
        context.load_cert_chain(proxy / "client.crt", proxy / "client.key")
        headers["X-Forwarded-For"] = "198.51.100.10"
    else:
        context = ssl._create_unverified_context()  # Only this generated local test certificate.
    request = urllib.request.Request(url + "/api/v2/health/ready", headers=headers)
    with log.open("wb") as output:
        process = subprocess.Popen([str(BIN), "--config", str(config)], stdout=output, stderr=output)
        try:
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                assert process.poll() is None, log.read_text()
                try:
                    with urllib.request.urlopen(request, context=context, timeout=1) as response:
                        assert json.load(response)["ok"] is True
                        break
                except (OSError, urllib.error.URLError):
                    time.sleep(0.05)
            else:
                raise AssertionError(f"readiness timeout: {log.read_text()}")
            if reload_files:
                check_tls_reload(process, url, log, *reload_files)
            if proxy:
                for probe in ("--live", "--ready"):
                    subprocess.run([str(BIN), "health-check", probe], check=True, timeout=10)
                other = ssl.create_default_context(cafile=str(proxy / "ca.crt"))
                other.load_cert_chain(proxy / "other.crt", proxy / "other.key")
                try:
                    urllib.request.urlopen(request, context=other, timeout=3)
                except urllib.error.HTTPError as error:
                    raise AssertionError("unapproved certificate reached HTTP") from error
                except (ssl.SSLError, ConnectionError, urllib.error.URLError):
                    pass
                else:
                    raise AssertionError("unapproved proxy certificate was accepted")
                with urllib.request.urlopen(request, context=context, timeout=3) as response:
                    assert json.load(response)["ok"] is True
            process.send_signal(signal.SIGTERM)
            assert process.wait(timeout=40) == 0, log.read_text()
            assert "shutdown signal received; draining active connections" in log.read_text()
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
    print(f"runtime: readiness and orderly SIGTERM passed ({url.split(':')[0]})")


def cli_smoke(config: Path, work: Path, original: str) -> None:
    def command(*arguments: str, success: bool = True, cwd: Path | None = None) -> subprocess.CompletedProcess:
        result = subprocess.run([str(BIN), *arguments], capture_output=True, input=b"", timeout=20, cwd=cwd)
        assert (result.returncode == 0) == success, (arguments, result.stderr.decode(errors="replace"))
        return result

    version = command("--version").stdout.decode().strip()
    assert re.fullmatch(r"\d+\.\d+\.\d+", version)
    command("--version", "unexpected", success=False)
    command("health-check", "--unknown", success=False)
    command("health-bootstrap", "unexpected", success=False)
    with socket.socket() as occupied:
        # A previous mTLS smoke may still have health connections in TIME_WAIT.
        occupied.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        occupied.bind(("127.0.0.1", 8082))
        occupied.listen()
        result = command("health-bootstrap", success=False)
        assert b"Address already in use" in result.stderr
    with socket.socket() as occupied:
        occupied.bind(("127.0.0.1", 0))
        occupied.listen()
        address = f"127.0.0.1:{occupied.getsockname()[1]}"
        result = command("container-proxy", "--listen", address, "--setup-upstream", address,
                         "--config", str(config), success=False)
        assert b"Address already in use" in result.stderr
    target = command("readiness-target", cwd=work).stdout.decode().splitlines()
    assert len(target) == 3 and target[0].endswith("/api/v2/health/ready")
    assert target[2] == "0"
    result = command("init-admin", "--config", str(config), success=False)
    assert b"--username is required" in result.stderr
    command("recover-admin", "--config", str(config), "--username", "missing-admin", "--reset-mfa", success=False)
    command("verify-backup-database", "--database", str(work / "data/data.sqlite"))
    assert command("revoke-all-service-tokens", "--config", str(config), "--all").stdout.strip() == b"0"
    command("rotate-secrets", "--config", str(config))
    command("verify-backup-database", "--database", str(work / "data/data.sqlite"))
    if os.geteuid() != 0:
        result = command("provision-cifs", "--source", "//fixture.invalid/share", "--username", "fixture", success=False)
        assert b"root" in result.stderr
    invalid_logging = work / "invalid-logging.toml"
    invalid_logging.write_text(original.replace('level = "info,vaultlink=debug"', 'level = "["'))
    result = command("init-admin", "--config", str(invalid_logging), success=False)
    assert b"--username is required" in result.stderr
    print("runtime: CLI parsing, readiness, recovery guards, token revocation and secret rotation passed")


def setup_cancellation_smoke(work: Path) -> None:
    for mode, successful_exit in [("setup", True), ("setup-once", False)]:
        config = work / f"{mode}-cancelled.toml"
        port = unused_port()
        with (work / f"{mode}-cancelled.log").open("wb") as output:
            process = subprocess.Popen(
                [str(BIN), mode, "--config", str(config), "--listen", f"127.0.0.1:{port}"],
                stdin=subprocess.DEVNULL, stdout=output, stderr=output,
            )
            try:
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    assert process.poll() is None, f"{mode} exited before accepting setup connections"
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=1):
                            break
                    except OSError:
                        time.sleep(0.05)
                else:
                    raise AssertionError(f"{mode} did not listen")
                process.send_signal(signal.SIGINT)
                assert (process.wait(timeout=10) == 0) == successful_exit
                assert not config.exists(), "cancelled setup wrote a configuration"
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)
        with socket.socket() as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            probe.bind(("127.0.0.1", port))
    print("runtime: cancelled setup modes exit without committing or starting a service")


def main() -> None:
    for mode in ("update-control", "update-job"):
        result = subprocess.run([str(BIN), mode, "unexpected"], capture_output=True, timeout=10, check=False)
        assert result.returncode != 0
        assert b"do not accept arguments" in result.stderr
        if os.geteuid() != 0:
            result = subprocess.run([str(BIN), mode], capture_output=True, timeout=10, check=False)
            assert result.returncode != 0
            assert b"requires root" in result.stderr
    with tempfile.TemporaryDirectory(prefix="vaultlink-runtime-") as directory:
        work = Path(directory)
        mount = work / "mount"
        mount.mkdir()
        port = unused_port()
        config = work / "config.toml"
        original = (ROOT / "config/development.toml").read_text()
        original = original.replace('"127.0.0.1:8080"', f'"127.0.0.1:{port}"')
        original = original.replace('"http://localhost:8080"', f'"http://localhost:{port}"')
        original = original.replace('"dev/mount"', json.dumps(str(mount)))
        original = original.replace('"dev/data"', json.dumps(str(work / "data")))
        original = original.replace('"dev/mount/.vaultlink-internal"', json.dumps(str(mount / ".vaultlink-internal")))
        config.write_text(original)
        start_and_shutdown(config, f"http://127.0.0.1:{port}", work / "http.log")
        # Reopening also verifies that shutdown has released runtime and storage ownership.
        start_and_shutdown(config, f"http://127.0.0.1:{port}", work / "restart.log")
        with sqlite3.connect(work / "data/data.sqlite") as database:
            assert database.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        cli_smoke(config, work, original)
        setup_cancellation_smoke(work)
        start_and_shutdown(config, f"http://127.0.0.1:{port}", work / "rotated.log")
        with socket.socket() as occupied:
            occupied.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            occupied.bind(("127.0.0.1", port))
            occupied.listen()
            rejects(config, "occupied port")
        config.write_text("invalid = [")
        rejects(config, "invalid configuration")
        cert, key = work / "cert.pem", work / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                        "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True, timeout=20)
        key.chmod(0o600)
        tls = original.replace('mode = "development"', 'mode = "standalone_tls"')
        tls = tls.replace("production_mode = false", "production_mode = true")
        tls = tls.replace("http://localhost:", "https://localhost:").replace("secure_cookie = false", "secure_cookie = true")
        tls = tls.replace("[tls]\nenabled = false", "[tls]\nenabled = true")
        tls = tls.replace("[logging]", f"cert_file = {json.dumps(str(cert))}\nkey_file = {json.dumps(str(key))}\n\n[logging]")
        # Native CI uses its audited local filesystem; Docker supplies an isolated
        # ext4 volume via VAULTLINK_TLS_FIXTURE_DIR. No mount-policy bypass is used.
        with tempfile.TemporaryDirectory(prefix="vaultlink-tls-", dir=os.environ.get("VAULTLINK_TLS_FIXTURE_DIR")) as tls_directory:
            tls_root = Path(tls_directory)
            shared = tls_root / "shared"
            shared.mkdir(mode=0o700)
            internal = tls_root / ".vaultlink-internal"
            internal.mkdir(mode=0o700)
            tls_data = tls_root / "data"
            tls_data.mkdir(mode=0o700)
            for child in ["uploads", "tombstones"]:
                (internal / child).mkdir(mode=0o700)
            filesystem, source = mount_identity(shared)
            tls = tls.replace(json.dumps(str(mount)), json.dumps(str(shared)))
            tls = tls.replace(json.dumps(str(mount / ".vaultlink-internal")), json.dumps(str(internal)))
            tls = tls.replace(json.dumps(str(work / "data")), json.dumps(str(tls_data)))
            tls = tls.replace("require_mount = false", f"require_mount = true\nexpected_filesystem_type = {json.dumps(filesystem)}\nexpected_mount_source = {json.dumps(source)}")
            config.write_text(tls.replace("reload_on_cert_change = false", "reload_on_cert_change = true"))
            start_and_shutdown(config, f"https://127.0.0.1:{port}", work / "tls.log", reload_files=(cert, key))
            proxy = work / "certificates"
            proxy.mkdir(mode=0o700)
            generate = runpy.run_path(str(ROOT / "tools/docker-runtime-smoke.py"))["make_test_certificates"]
            fingerprint, _ = generate(proxy)
            (proxy / "server.key").chmod(0o600)
            mtls = tls.replace('mode = "standalone_tls"', 'mode = "reverse_proxy"')
            mtls = mtls.replace("[reverse_proxy]\nenabled = false", "[reverse_proxy]\nenabled = true")
            mtls = mtls.replace("trust_x_forwarded_headers = false", "trust_x_forwarded_headers = true")
            mtls = mtls.replace(str(cert), str(proxy / "server.crt")).replace(str(key), str(proxy / "server.key"))
            mtls += ('\n[reverse_proxy.transport]\nkind = "mtls"\n'
                     f'client_ca_file = {json.dumps(str(proxy / "ca.crt"))}\n'
                     f'client_fingerprints = ["{fingerprint}"]\n')
            config.write_text(mtls)
            start_and_shutdown(config, f"https://127.0.0.1:{port}", work / "mtls.log", proxy=proxy)
            config.write_text(tls)
            valid_certificate = cert.read_bytes()
            cert.write_text("invalid certificate")
            rejects(config, "invalid TLS certificate")
            cert.write_bytes(valid_certificate)
            key.write_text("invalid private key")
            rejects(config, "invalid TLS private key")
    print("Runtime process smoke passed")


if __name__ == "__main__":
    main()

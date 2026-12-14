#!/usr/bin/env python3
"""Exercise persisted passkeys with two Linux VaultLink binaries in one container.

Run as an unprivileged user in a Linux container with Python 3.10+ and OpenSSL 3.
Pass the executable extracted from the verified previous package and the candidate
executable. The test uses loopback HTTP and creates its own SQLite database.
"""

import argparse
import base64
from contextlib import contextmanager, closing
import hashlib
import hmac
from http.cookiejar import CookieJar
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPCookieProcessor, HTTPRedirectHandler, ProxyHandler, Request, build_opener


ORIGIN = "http://localhost:18081"
SETUP_ORIGIN = "http://localhost:18082"
USERNAME = "passkey-smoke-admin"
REGISTER = "/admin/account/security-keys/register"
AUTHENTICATE = "/mfa/security-key"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class Client:
    def __init__(self, origin):
        self.origin = origin
        self.opener = build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()), NoRedirect())

    def request(self, route, expected=200, *, form=None, payload=None, headers=None):
        data = None
        headers = dict(headers or {})
        if form is not None:
            data = urlencode(form).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if payload is not None:
            data = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        if data is not None:
            headers["Origin"] = self.origin
        try:
            response = self.opener.open(Request(self.origin + route, data, headers), timeout=5)
        except HTTPError as error:
            response = error
        with response:
            require(response.code == expected, f"{route}: expected HTTP {expected}, got {response.code}")
            return response.headers, response.read()

    def post_json(self, route, **payload):
        return json.loads(self.request(route, payload=payload)[1])


@contextmanager
def server(binary, args, client, route, expected, log):
    with log.open("wb") as output:
        process = subprocess.Popen([binary, *args], stdout=output, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                require(process.poll() is None, f"{binary.name} exited during startup ({process.returncode})")
                try:
                    client.request(route, expected)
                    break
                except URLError:
                    time.sleep(0.1)
            else:
                raise RuntimeError(f"Timed out waiting for {binary.name} at {route}")
            yield
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise


def match(pattern, data, description):
    found = re.search(pattern, data)
    require(found is not None, f"Missing {description}")
    return found[1].decode()


def setup(binary, work, config, password):
    mount, data = work / "mount", work / "data"
    mount.mkdir()
    data.mkdir()
    client = Client(SETUP_ORIGIN)
    log = work / "setup.log"
    args = ["setup", "--config", config, "--listen", "127.0.0.1:18082"]
    with server(binary, args, client, "/", 401, log):
        token = match(rb"(?m)^http://[^#\s]+#token=([^\s]+)", log.read_bytes(), "setup token")
        client.request("/bootstrap", 204, payload={"token": token})
        headers = {"x-vaultlink-setup-token": token}
        _, page = client.request("/", headers=headers, form={
            "server_mode": "development", "listen_address": "127.0.0.1:18081",
            "public_base_url": ORIGIN, "root_mount_path": mount, "data_directory": data,
            "internal_directory": mount / ".vaultlink-internal", "expected_filesystem_type": "",
            "expected_mount_source": "", "max_upload_size_mb": 100, "max_zip_size_gb": 1,
            "max_zip_files": 10000, "max_search_entries": 50000, "max_search_results": 500,
            "max_preview_size_mb": 1, "preview_extensions": "txt", "image_preview_extensions": "png",
            "max_media_preview_size_mb": 100, "blocked_extensions": "exe", "trusted_proxies": "",
            "certificate_source": "files", "tls_cert_file": "", "tls_key_file": "",
            "letsencrypt_contact_email": "", "letsencrypt_cache_dir": "acme", "log_level": "info",
            "admin_username": USERNAME, "admin_password": password, "admin_password_confirm": password,
        })
        totp = match(rb"<code>([A-Z2-7]{32})</code>", page, "initial TOTP secret")
        client.request("/complete", form={}, headers=headers)
        return totp


def password_login(password):
    client = Client(ORIGIN)
    headers, _ = client.request("/login", 303, form={"username": USERNAME, "password": password})
    require(headers["Location"] == "/mfa", "Login did not request MFA")
    return client


def totp_login(password, secret):
    client = password_login(password)
    _, page = client.request("/mfa")
    csrf = match(rb'name="csrf" value="([^"]+)"', page, "TOTP CSRF token")
    counter = int(time.time()) // 30
    key = base64.b32decode(secret)
    digest = hmac.digest(key, counter.to_bytes(8, "big"), "sha1")
    offset = digest[-1] & 15
    code = (int.from_bytes(digest[offset:offset + 4], "big") & 0x7fffffff) % 1_000_000
    client.request("/mfa", 303, form={"csrf": csrf, "code": f"{code:06d}"})
    return client


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def sha256(data):
    return hashlib.sha256(data).digest()


class TestAuthenticator:
    """Produce WebAuthn responses with a freshly generated test-only OpenSSL key."""

    def __init__(self, work, algorithm):
        self.algorithm = algorithm
        self.credential_id = secrets.token_bytes(32)
        self.counter = 0
        self.key = work / f"{b64(self.credential_id)}.pem"
        curves = {"ES256": ("prime256v1", 1, 32), "ES384": ("secp384r1", 2, 48)}
        if algorithm in curves:
            name, cose_curve, width = curves[algorithm]
            subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt",
                            f"ec_paramgen_curve:{name}", "-out", self.key], check=True)
        else:
            subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", self.key], check=True)
        public = subprocess.check_output(["openssl", "pkey", "-in", self.key, "-pubout", "-outform", "DER"])
        if algorithm in curves:
            require(public[-2 * width - 1] == 4, f"Expected an uncompressed {name} point")
            # COSE EC2 key with algorithm, curve, x and y.
            cose_alg = b"\x26" if algorithm == "ES256" else b"\x38\x22"
            x, y = public[-2 * width:-width], public[-width:]
            self.cose_key = (b"\xa5\x01\x02\x03" + cose_alg + bytes([0x20, cose_curve, 0x21, 0x58, width])
                             + x + bytes([0x22, 0x58, width]) + y)
        else:
            # COSE OKP key with EdDSA, Ed25519 and x.
            self.cose_key = b"\xa4\x01\x01\x03\x27\x20\x06\x21\x58\x20" + public[-32:]

    def response(self, challenge, kind, **fields):
        client_data = json.dumps({"type": kind, "challenge": challenge, "origin": ORIGIN,
                                  "crossOrigin": False}, separators=(",", ":")).encode()
        credential_id = b64(self.credential_id)
        return {"id": credential_id, "rawId": credential_id, "type": "public-key",
                "response": {"clientDataJSON": b64(client_data), **fields},
                "clientExtensionResults": {}, "authenticatorAttachment": "cross-platform"}, client_data

    def register(self, client, password, *, legacy):
        _, page = client.request("/admin/account")
        csrf = match(rb'data-security-key-register data-csrf="([^"]+)"', page, "registration CSRF token")
        options = client.post_json(REGISTER + "/start", csrf=csrf,
                                   current_password=password, label=self.algorithm)["publicKey"]
        alg = {"ES256": -7, "ES384": -35, "Ed25519": -8}[self.algorithm]
        require(any(param["alg"] == alg for param in options["pubKeyCredParams"]),
                f"Registration did not offer {self.algorithm}")
        rp_hash = sha256(options["rp"]["id"].encode())
        # UP + UV + AT, zero counter and AAGUID, then credential ID and COSE key.
        auth_data = (rp_hash + b"\x45" + bytes(4 + 16) + len(self.credential_id).to_bytes(2, "big")
                     + self.credential_id + self.cose_key)
        # CBOR attestation object with format "none" and an empty attestation statement.
        attestation = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58" + bytes([len(auth_data)]) + auth_data
        credential, _ = self.response(options["challenge"], "webauthn.create",
                                      attestationObject=b64(attestation), transports=["usb"])
        if legacy:
            credential = legacy_response(credential, registration=True)
        result = client.post_json(REGISTER + "/finish", csrf=csrf, label=self.algorithm, credential=credential)
        require(result["redirect"] == "/admin/account", "Registration did not complete")

    def authenticate(self, password, *, legacy):
        client = password_login(password)
        _, page = client.request("/mfa")
        csrf = match(rb'data-security-key-login data-csrf="([^"]+)"', page, "security-key CSRF token")
        options = client.post_json(AUTHENTICATE + "/start", csrf=csrf)["publicKey"]
        require(any(item["id"] == b64(self.credential_id) for item in options["allowCredentials"]),
                f"Authentication did not offer the persisted {self.algorithm} credential")
        self.counter += 1
        # UP + UV and an increasing signature counter.
        auth_data = sha256(options["rpId"].encode()) + b"\x05" + self.counter.to_bytes(4, "big")
        credential, client_data = self.response(options["challenge"], "webauthn.get",
                                                authenticatorData=b64(auth_data))
        message = auth_data + sha256(client_data)
        if self.algorithm != "Ed25519":
            digest = {"ES256": "-sha256", "ES384": "-sha384"}[self.algorithm]
            signature = subprocess.check_output(["openssl", "dgst", digest, "-sign", self.key], input=message)
        else:
            # OpenSSL requires a file with a known size for Ed25519's one-shot operation.
            signing_input = self.key.with_suffix(".message")
            signing_input.write_bytes(message)
            signature = subprocess.check_output([
                "openssl", "pkeyutl", "-sign", "-rawin", "-inkey", self.key, "-in", signing_input,
            ])
        credential["response"]["signature"] = b64(signature)
        if legacy:
            credential = legacy_response(credential)
        result = client.post_json(AUTHENTICATE + "/finish", csrf=csrf, credential=credential)
        require(result["redirect"] == "/admin", "Security-key login did not complete")
        client.request("/admin/account")
        return client


def legacy_response(credential, *, registration=False):
    # v0.7.2 used the library's custom flat JSON parser for both ceremonies.
    flat = {key: value for key, value in credential.items() if key not in ("rawId", "response")}
    flat.update(credential["response"])
    if registration:
        del flat["id"]
    return flat


def persisted_credentials(database, authenticators):
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as connection:
        require(connection.execute("PRAGMA integrity_check").fetchall() == [("ok",)],
                "SQLite integrity check failed")
        rows = connection.execute(
            "SELECT credential_id, credential_blob, last_used_at FROM admin_webauthn_credentials"
        ).fetchall()
    require(len(rows) == len(authenticators), "Unexpected number of persisted credentials")
    blobs = {credential_id: (blob, used_at) for credential_id, blob, used_at in rows}
    return [blobs[b64(authenticator.credential_id)] for authenticator in authenticators]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path, help="published Linux VaultLink baseline binary")
    parser.add_argument("candidate", type=Path, help="candidate Linux VaultLink binary")
    args = parser.parse_args()
    require(os.geteuid() != 0, "Run the smoke test as an unprivileged user in an isolated container")
    os.umask(0o077)
    password = secrets.token_urlsafe(24) + "aA1!"
    baseline, candidate = args.baseline.resolve(), args.candidate.resolve()

    with TemporaryDirectory(prefix="vaultlink-passkey-upgrade-") as temporary:
        work = Path(temporary)
        config, database = work / "config.toml", work / "data/data.sqlite"
        totp = setup(baseline, work, config, password)
        authenticators = [TestAuthenticator(work, algorithm) for algorithm in ("ES256", "ES384", "Ed25519")]
        client = Client(ORIGIN)
        health = "/api/v2/health/ready"
        for stage, binary in (("baseline", baseline), ("upgrade", candidate), ("rollback", baseline)):
            print(f"Checking {stage} with {binary.name}", flush=True)
            with server(binary, ["--config", config], client, health, 200, work / f"{stage}.log"):
                if stage == "baseline":
                    registration_client = totp_login(password, totp)
                    for authenticator in authenticators:
                        authenticator.register(registration_client, password, legacy=True)
                before = persisted_credentials(database, authenticators)
                for authenticator in authenticators:
                    verified_client = authenticator.authenticate(password, legacy=stage != "upgrade")
                after = persisted_credentials(database, authenticators)
                for authenticator, (old_blob, _), (new_blob, used_at) in zip(authenticators, before, after, strict=True):
                    require(used_at is not None and new_blob != old_blob,
                            f"{stage}: {authenticator.algorithm} login did not persist its counter")
                if stage == "upgrade":
                    new_key = TestAuthenticator(work, "ES256")
                    new_key.register(verified_client, password, legacy=False)
                    new_key.authenticate(password, legacy=False)
                    authenticators.append(new_key)
                    persisted_credentials(database, authenticators)
            print(f"{stage}: {len(authenticators)} passkeys authenticated and SQLite integrity is OK", flush=True)


if __name__ == "__main__":
    main()

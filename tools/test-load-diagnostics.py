#!/usr/bin/env python3
"""Exercise real curl failures through the production load-test functions."""
import csv
import http.server
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import threading
import time

from test_mtls_fixture import LocalMtlsFixture

SOURCE = Path(__file__).with_name("load-test.sh").read_text()


def function(name):
    start = SOURCE.index(f"{name}() {{")
    return SOURCE[start:SOURCE.index("\n}\n", start) + 3]


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    requests_by_client = {}
    transfers = []
    hold_started = threading.Event()
    hold_release = threading.Event()

    def log_message(self, *_args):
        pass

    def do_POST(self):
        self.transfers.append((self.command, self.headers["X-Forwarded-For"], self.path))
        self.send_response(201)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        if self.path.startswith("/partial"):
            self.transfers.append((self.command, self.headers["X-Forwarded-For"], self.path))
        if self.path.startswith("/hold"):
            self.send_response(206)
            self.send_header("Content-Length", "1048576")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b"x" * 8192)
            self.wfile.flush()
            self.hold_started.set()
            self.hold_release.wait(timeout=10)
            self.close_connection = True
            return
        if self.path.startswith("/empty"):
            self.close_connection = True
            return
        if self.path.startswith("/v/"):
            identity = self.headers.get("X-Forwarded-For")
            count = self.requests_by_client.get(identity, 0) + 1
            self.requests_by_client[identity] = count
            if identity == "198.18.1.1" and count == 10:
                self.close_connection = True
                return
        code = 404 if self.path.startswith("/missing") else 206 if self.path.startswith("/partial") else 200
        self.send_response(code)
        self.send_header("Content-Length", "1000" if self.path.startswith("/partial") else "2")
        self.send_header("Set-Cookie", "SECRET_COOKIE")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(b"ok")
        self.close_connection = True


tls = LocalMtlsFixture()
tls_environment = tls.environment()
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
tls.wrap_server(server)
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()
base = f"https://127.0.0.1:{server.server_port}"
functions = "\n".join(function(name) for name in ("curl", "curl_exec", "load_curl", "profile_curl", "persist_load_evidence"))

try:
    with tempfile.TemporaryDirectory(prefix="vaultlink-load-diagnostics-") as temporary:
        root = Path(temporary)
        for operation, path, code, should_log in [
            ("metadata", "empty", (52, 56), True),
            ("range", "partial", (18, 56), True),
            ("upload", "empty", (52, 56), True),
            ("readback", "partial", (18, 56), True),
            ("metadata", "missing", 0, True),
            ("metadata", "healthy", 0, False),
        ]:
            work = root / f"{operation}-{path}"
            work.mkdir()
            script = "set -eu\n" + functions + "\n" + r'''
work=$TEST_WORK
profile_curl 198.18.1.3 "$TEST_OPERATION" 2 10 "$TEST_FORMAT" \
    --noproxy '*' --connect-timeout 2 --max-time 5 --output /dev/null \
    "$TEST_URL/SECRET_TOKEN?cookie=SECRET_COOKIE"
'''
            expected_fields = 4 if operation == "range" else 2 if operation == "metadata" else 1
            output_format = ("%{http_code},%{time_starttransfer},%{speed_download},%{time_total}" if operation == "range"
                             else "%{http_code},%{time_total}" if operation == "metadata" else "%{http_code}")
            result = subprocess.run(["sh", "-c", script], env={**os.environ, **tls_environment,
                "TEST_WORK": str(work), "TEST_OPERATION": operation, "TEST_URL": f"{base}/{path}",
                "TEST_FORMAT": output_format},
                capture_output=True, text=True, timeout=15)
            assert result.returncode in (code if isinstance(code, tuple) else (code,)), (operation, result)
            assert len(result.stdout.split(",")) == expected_fields, result.stdout
            assert "|" not in result.stdout
            records = list(work.glob("transport-*.failure"))
            assert bool(records) == should_log, (operation, records)
            if should_log:
                record = records[0].read_text()
                assert f"curl_exit={result.returncode}" in record and "client=2 request=10" in record
                metrics = dict(field.split("=", 1) for field in record.split())
                assert int(metrics["local_port"]) > 0
                assert metrics["remote_port"] == str(server.server_port)
                assert float(metrics["total_seconds"]) >= float(metrics["connect_seconds"])
                if path == "partial":
                    assert metrics["download_bytes"] == "2", metrics
                assert "load_request_failure" in result.stderr
            else:
                assert result.stderr == ""
            assert "SECRET" not in result.stdout + result.stderr + "".join(p.read_text() for p in records)

        # Reproduce the original shape: client0 stops on request10; client1
        # completes20. Preserve one failed attempt and ten unattempted requests.
        work = root / "metadata-profile"
        work.mkdir()
        evidence = root / "evidence"
        script = "set -eu\n" + functions + "\n" + function("metadata_profile") + "\n" + r'''
work=$TEST_WORK
load_stage=parallel-profiles
metadata_clients=2
metadata_script=$TEST_METADATA_SCRIPT
profile_ready_timeout=5
: >"$work/profile-go"
connect_timeout=2
metadata_max_time=5
wait_for_profile_go() { :; }
trap 'code=$?; persist_load_evidence "$code"; exit "$code"' EXIT
metadata_profile
'''
        result = subprocess.run(["sh", "-c", script], env={**os.environ, **tls_environment,
            "TEST_WORK": str(work), "LOAD_TEST_EVIDENCE_DIR": str(evidence),
            "TEST_METADATA_SCRIPT": str(Path(__file__).with_name("load-metadata.py").resolve()),
            "VAULTLINK_BASE_URL": base, "DOWNLOAD_TOKEN": "SECRET_TOKEN"},
            capture_output=True, text=True, timeout=30)
        assert result.returncode == 1, result
        counts = sorted(csv.reader((evidence / "metadata-request-counts.partial.csv").open()))
        assert counts == [["0", "10", "10", "9"], ["1", "20", "20", "20"]], counts
        successes = list(csv.reader((evidence / "metadata-load.partial.csv").open()))
        assert len(successes) == 29
        assert (evidence / "load-command.env").read_text() == "stage=parallel-profiles\nexit_status=1\n"
        diagnostics = (evidence / "transport-failures.log").read_text()
        assert any(f"curl_exit={code}" in diagnostics for code in (52, 56)) and "request=10" in diagnostics
        assert "SECRET" not in diagnostics + result.stderr

        # SIGTERM interrupts the shell's wait before the Python worker has
        # flushed counts. The profile must join it before persisting evidence.
        work = root / "metadata-cancel"
        work.mkdir()
        evidence = root / "cancel-evidence"
        process = subprocess.Popen(["sh", "-c", script.replace(': >"$work/profile-go"', ":")],
            env={**os.environ, **tls_environment, "TEST_WORK": str(work), "LOAD_TEST_EVIDENCE_DIR": str(evidence),
                 "TEST_METADATA_SCRIPT": str(Path(__file__).with_name("load-metadata.py").resolve()),
                 "VAULTLINK_BASE_URL": base, "DOWNLOAD_TOKEN": "SECRET_TOKEN"},
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            deadline = time.monotonic() + 5
            while not (work / "metadata-ready").exists():
                assert process.poll() is None
                assert time.monotonic() < deadline
                time.sleep(0.01)
            process.terminate()
            stdout, stderr = process.communicate(timeout=5)
            assert process.returncode == 1, stderr
            counts = sorted(csv.reader((evidence / "metadata-request-counts.partial.csv").open()))
            assert counts == [["0", "0", "0", "0"], ["1", "0", "0", "0"]], counts
            assert (evidence / "metadata-generator.env").is_file()
            assert "SECRET" not in stdout + stderr
        finally:
            if process.poll() is None:
                process.kill()
            process.communicate()

        if sys.platform.startswith("linux"):
            # Start both curl processes with the gate locked. Releasing the
            # lock without the marker must never send a request. A partial
            # range after release must still fail exactly once.
            gate_script = "set -eu\n" + functions + "".join(function(name) for name in
                ("initial_transfer", "transfers_ready", "release_transfer_gate")) + r'''
work=$TEST_WORK
prestart_transfers=true
range_streams=1
upload_clients=1
profile_ready_timeout=5
exec 9>"$work/transfer-gate"
flock -x 9
initial_transfer "$TEST_URL/partial/SECRET_TOKEN" 198.18.2.1 range 0 1 '%{http_code}' \
    --noproxy '*' --max-time 5 --range 0-999 --output /dev/null >"$work/range" &
range_pid=$!
initial_transfer "$TEST_URL/registration/SECRET_TOKEN" 198.18.3.1 registration 0 1 '%{http_code}' \
    --noproxy '*' --max-time 5 --request POST --output /dev/null >"$work/registration" &
registration_pid=$!
while ! transfers_ready; do sleep 0.01; done
echo ready
read -r action
if [ "$action" = go ]; then : >"$work/profile-go"; fi
release_transfer_gate
range_status=0
registration_status=0
wait "$range_pid" || range_status=$?
wait "$registration_pid" || registration_status=$?
echo "$range_status $registration_status"
'''
            for action in ("abort", "go"):
                Handler.transfers.clear()
                work = root / action
                work.mkdir()
                with subprocess.Popen(["sh", "-c", gate_script], text=True,
                        env={**os.environ, **tls_environment, "TEST_WORK": str(work), "TEST_URL": base},
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as gate:
                    try:
                        assert select.select([gate.stdout], [], [], 5)[0]
                        assert gate.stdout.readline() == "ready\n"
                        assert not Handler.transfers
                        stdout, stderr = gate.communicate(action + "\n", timeout=10)
                    finally:
                        if gate.poll() is None:
                            gate.kill()
                assert gate.returncode == 0 and "SECRET" not in stdout + stderr, stderr
                range_status, registration_status = map(int, stdout.split())
                if action == "abort":
                    assert range_status and registration_status and not Handler.transfers
                else:
                    assert range_status in (18, 56) and registration_status == 0, (stdout, stderr)
                    assert (work / "registration").read_text() == "201"
                    assert sorted(Handler.transfers) == [
                        ("GET", "198.18.2.1", "/partial/SECRET_TOKEN"),
                        ("POST", "198.18.3.1", "/registration/SECRET_TOKEN")]
                    assert len(list(work.glob("transport-*.failure"))) == 1
                for record in work.glob("transport-*.failure"):
                    assert "SECRET" not in record.read_text()

            # An asynchronous shell function has a shell PID; terminating it
            # leaves its real Curl child connected. The holder must exec Curl.
            pid_file = root / "holder.pid"
            stop_file = root / "stop-holder"
            holder_functions = "\n".join(function(name) for name in
                                         ("curl", "curl_exec", "stop_admission_holders"))
            holder_script = "set -eu\n" + holder_functions + "\n" + r'''
admission_holders=''
trap 'stop_admission_holders' EXIT
curl_exec --noproxy '*' --interface 127.0.0.1 --silent --show-error \
    --max-time 10 --limit-rate 1024 --output /dev/null "$TEST_URL/hold" &
admission_holders="$!"
printf '%s\n' "$!" >"$TEST_PID_FILE"
while [ ! -e "$TEST_STOP_FILE" ]; do sleep 0.02; done
stop_admission_holders
'''
            holder = subprocess.Popen(["sh", "-c", holder_script],
                env={**os.environ, **tls_environment, "TEST_URL": base,
                     "TEST_PID_FILE": str(pid_file), "TEST_STOP_FILE": str(stop_file)},
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                assert Handler.hold_started.wait(timeout=5), "holder did not start"
                pid = int(pid_file.read_text())
                assert Path(f"/proc/{pid}/comm").read_text().strip() == "curl", pid
                stop_file.touch()
                started = time.monotonic()
                stdout, stderr = holder.communicate(timeout=3)
                assert holder.returncode == 0 and stdout == "" and stderr == "", stderr
                assert time.monotonic() - started < 2
                assert not Path(f"/proc/{pid}").exists(), "holder Curl survived cleanup"
            finally:
                stop_file.touch()
                Handler.hold_release.set()
                if holder.poll() is None:
                    holder.kill()
                holder.communicate(timeout=12)
finally:
    Handler.hold_release.set()
    server.shutdown()
    server.server_close()
    thread.join()
    tls.close()

print("Load transport diagnostics: TLS errors, redaction, partial counts and admission holder cleanup passed")

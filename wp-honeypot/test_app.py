import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import app as wp_app


def _generate_cert(tmpdir):
    cert = os.path.join(tmpdir, "cert.pem")
    key = os.path.join(tmpdir, "key.pem")
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            key,
            "-out",
            cert,
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=localhost",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return cert, key


@unittest.skipUnless(shutil.which("openssl"), "openssl is required to generate an ephemeral test cert")
class HttpsHandshakeTests(unittest.TestCase):
    def test_default_worker_caps_fit_under_container_pids_limit(self):
        # docker-compose.yml sets pids_limit: 100 shared by HTTP + HTTPS listeners and workers.
        self.assertGreaterEqual(wp_app.DEFAULT_MAX_WORKERS, 1)
        self.assertGreaterEqual(wp_app.HTTPS_MAX_WORKERS, 1)
        self.assertLess(wp_app.DEFAULT_MAX_WORKERS + wp_app.HTTPS_MAX_WORKERS + 2, 100)
        for bad in (0, -1, False, True, 1.5):
            with self.assertRaises(ValueError):
                wp_app.Server(("127.0.0.1", 0), wp_app.Handler, bind_and_activate=False, max_workers=bad)

    def test_stalled_tcp_client_does_not_block_concurrent_https_requests(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cert, key = _generate_cert(tmpdir)
            log_path = os.path.join(tmpdir, "wp.jsonl")

            class FastTimeoutHandler(wp_app.Handler):
                timeout = 1

            prev_log = os.environ.get("WP_LOG")
            https = None
            thread = None
            stalled = None
            try:
                os.environ["WP_LOG"] = log_path
                try:
                    https = wp_app.build_https_server(("127.0.0.1", 0), cert, key, handler_cls=FastTimeoutHandler)
                    port = https.server_address[1]
                    thread = threading.Thread(
                        target=https.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
                    )
                    thread.start()
                    stalled = socket.create_connection(("127.0.0.1", port), timeout=1)

                    client_ctx = ssl._create_unverified_context()
                    with urllib.request.urlopen(
                        f"https://127.0.0.1:{port}/", timeout=2, context=client_ctx
                    ) as response:
                        body = response.read().decode("utf-8")
                        self.assertEqual(response.status, 200)
                        self.assertIn("My WordPress Blog", body)
                finally:
                    if stalled is not None:
                        stalled.close()
                    if https is not None:
                        if thread is not None and thread.is_alive():
                            https.shutdown()
                            thread.join(timeout=2)
                        https.server_close()
            finally:
                if prev_log is None:
                    os.environ.pop("WP_LOG", None)
                else:
                    os.environ["WP_LOG"] = prev_log

    def test_https_worker_cap_rejects_overflow_without_starving_http_and_recovers(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cert, key = _generate_cert(tmpdir)
            log_path = os.path.join(tmpdir, "wp.jsonl")

            class FastTimeoutHandler(wp_app.Handler):
                timeout = 5

            prev_log = os.environ.get("WP_LOG")
            http = None
            http_thread = None
            https = None
            https_thread = None
            stalled = []
            overflow = None
            try:
                os.environ["WP_LOG"] = log_path
                try:
                    http = wp_app.Server(("127.0.0.1", 0), FastTimeoutHandler, max_workers=2)
                    http_port = http.server_address[1]
                    http_thread = threading.Thread(
                        target=http.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
                    )
                    http_thread.start()

                    https = wp_app.build_https_server(
                        ("127.0.0.1", 0), cert, key, handler_cls=FastTimeoutHandler, max_workers=2
                    )
                    https_port = https.server_address[1]
                    https_thread = threading.Thread(
                        target=https.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
                    )
                    https_thread.start()

                    # Saturate both HTTPS worker slots with silent TCP connections.
                    for _ in range(2):
                        stalled.append(socket.create_connection(("127.0.0.1", https_port), timeout=1))

                    deadline = time.monotonic() + 2.0
                    while time.monotonic() < deadline and https.active_workers < 2:
                        time.sleep(0.01)
                    self.assertEqual(https.active_workers, 2)

                    # Overflow TLS connection must be closed promptly without spawning an extra worker.
                    overflow = socket.create_connection(("127.0.0.1", https_port), timeout=1)
                    overflow.settimeout(1.0)
                    try:
                        data = overflow.recv(16)
                        self.assertEqual(data, b"")
                    except ConnectionResetError:
                        pass
                    overflow.close()
                    overflow = None

                    # Plaintext HTTP listener must remain responsive and keep logging while HTTPS is saturated.
                    with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/wp-login.php", timeout=2) as resp:
                        self.assertEqual(resp.status, 200)

                    # Closing stalled sockets frees worker slots so subsequent HTTPS requests succeed.
                    for sock in stalled:
                        sock.close()
                    stalled.clear()

                    deadline = time.monotonic() + 2.0
                    while time.monotonic() < deadline and https.active_workers > 0:
                        time.sleep(0.01)
                    self.assertEqual(https.active_workers, 0)

                    client_ctx = ssl._create_unverified_context()
                    with urllib.request.urlopen(
                        f"https://127.0.0.1:{https_port}/", timeout=2, context=client_ctx
                    ) as resp:
                        self.assertEqual(resp.status, 200)
                        self.assertIn("My WordPress Blog", resp.read().decode("utf-8"))

                    with open(log_path, encoding="utf-8") as fh:
                        entries = [json.loads(line) for line in fh if line.strip()]
                    paths = [entry["path"] for entry in entries]
                    self.assertIn("/wp-login.php", paths)
                    self.assertIn("/", paths)
                finally:
                    if overflow is not None:
                        overflow.close()
                    for sock in stalled:
                        sock.close()
                    try:
                        if https is not None:
                            if https_thread is not None and https_thread.is_alive():
                                https.shutdown()
                                https_thread.join(timeout=2)
                            https.server_close()
                    finally:
                        if http is not None:
                            if http_thread is not None and http_thread.is_alive():
                                http.shutdown()
                                http_thread.join(timeout=2)
                            http.server_close()
            finally:
                if prev_log is None:
                    os.environ.pop("WP_LOG", None)
                else:
                    os.environ["WP_LOG"] = prev_log


if __name__ == "__main__":
    unittest.main()

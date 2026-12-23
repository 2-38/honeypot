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
            with self.assertRaises(ValueError):
                wp_app.Server(
                    ("127.0.0.1", 0),
                    wp_app.Handler,
                    bind_and_activate=False,
                    overflow_log_limit_per_sec=bad,
                )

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
                    rejected = [entry for entry in entries if entry["event"] == "capacity_rejected"]
                    self.assertEqual(len(rejected), 1)
                    self.assertEqual(rejected[0]["src_ip"], "127.0.0.1")
                    self.assertEqual(rejected[0]["listener"], "https")
                    self.assertEqual(rejected[0]["reason"], "max_workers")
                    self.assertEqual(rejected[0]["status"], 503)
                    self.assertEqual(rejected[0]["method"], "")
                    self.assertEqual(rejected[0]["path"], "")
                    self.assertEqual(rejected[0]["query"], "")
                    self.assertEqual(rejected[0]["user_agent"], "")
                    self.assertEqual(rejected[0]["body"], "")

                    # Existing summarizer must parse capacity_rejected records cleanly without polluting top_paths.
                    tokyo_today = subprocess.check_output(
                        [
                            sys.executable,
                            "-c",
                            "import datetime as dt; from zoneinfo import ZoneInfo; "
                            "print(dt.datetime.now(ZoneInfo('Asia/Tokyo')).date().isoformat())",
                        ],
                        text=True,
                    ).strip()
                    summary_env = dict(os.environ, WP_DATE=tokyo_today)
                    summary_out = subprocess.check_output(
                        [sys.executable, str(Path(__file__).resolve().parent / "summarize_wp.py"), log_path],
                        env=summary_env,
                        text=True,
                    )
                    summary = json.loads(summary_out)
                    self.assertEqual(summary["by_event"].get("capacity_rejected"), 1)
                    self.assertEqual(summary["total"], len(entries))
                    self.assertNotIn("", [p for p, _ in summary["top_paths"]])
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

    def test_slow_body_and_header_drip_release_slots_at_total_deadline(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = os.path.join(tmpdir, "wp.jsonl")

            class ShortDeadlineHandler(wp_app.Handler):
                # Per-read timeout (5s) is far longer than the drip interval (0.04s),
                # so only the total request_timeout deadline (0.4s) can terminate slow drips.
                timeout = 5
                request_timeout = 0.4

            prev_log = os.environ.get("WP_LOG")
            http = None
            http_thread = None
            stop_drip = threading.Event()
            drip_threads = []
            drip_sockets = []
            overflow = None
            try:
                os.environ["WP_LOG"] = log_path
                try:
                    http = wp_app.Server(("127.0.0.1", 0), ShortDeadlineHandler, max_workers=2)
                    port = http.server_address[1]
                    http_thread = threading.Thread(
                        target=http.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
                    )
                    http_thread.start()

                    def start_drip(initial, chunk):
                        sock = socket.create_connection(("127.0.0.1", port), timeout=1)
                        sock.sendall(initial)
                        drip_sockets.append(sock)

                        def runner():
                            while not stop_drip.is_set():
                                try:
                                    sock.sendall(chunk)
                                except OSError:
                                    return
                                stop_drip.wait(0.04)

                        t = threading.Thread(target=runner, daemon=True)
                        t.start()
                        drip_threads.append(t)

                    # Occupy both worker slots: one slow-body POST (Content-Length: 65536) and one slow-header GET.
                    start_drip(
                        b"POST /wp-login.php HTTP/1.1\r\nHost: localhost\r\nContent-Length: 65536\r\n\r\nlog=slow&pwd=abc",
                        b"x",
                    )
                    start_drip(b"GET / HTTP/1.1\r\nHost: localhost\r\n", b"X-Slow: a\r\n")

                    deadline = time.monotonic() + 1.0
                    while time.monotonic() < deadline and http.active_workers < 2:
                        time.sleep(0.01)
                    self.assertEqual(http.active_workers, 2)

                    # While saturated by slow drips, an overflow connection is rejected and logged.
                    overflow = socket.create_connection(("127.0.0.1", port), timeout=1)
                    overflow.settimeout(1.0)
                    try:
                        self.assertEqual(overflow.recv(16), b"")
                    except ConnectionResetError:
                        pass
                    overflow.close()
                    overflow = None

                    # Even while clients keep dripping every 0.04s (< timeout=5s), slots must free shortly after 0.4s.
                    start_wait = time.monotonic()
                    deadline = start_wait + 2.0
                    while time.monotonic() < deadline and http.active_workers > 0:
                        time.sleep(0.01)
                    elapsed = time.monotonic() - start_wait
                    self.assertEqual(http.active_workers, 0)
                    self.assertLess(elapsed, 2.0)

                    # New valid request succeeds immediately after deadline recovery.
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=2) as resp:
                        self.assertEqual(resp.status, 200)
                        self.assertIn("My WordPress Blog", resp.read().decode("utf-8"))

                    with open(log_path, encoding="utf-8") as fh:
                        entries = [json.loads(line) for line in fh if line.strip()]
                    self.assertTrue(
                        any(
                            e["event"] == "capacity_rejected" and e["listener"] == "http" and e["status"] == 503
                            for e in entries
                        )
                    )
                    self.assertTrue(
                        any(
                            e["path"] == "/wp-login.php" and e["status"] == 408 and "log=slow" in e["body"]
                            for e in entries
                        )
                    )
                    self.assertTrue(any(e["path"] == "/" and e["status"] == 200 for e in entries))
                finally:
                    stop_drip.set()
                    if overflow is not None:
                        overflow.close()
                    for sock in drip_sockets:
                        sock.close()
                    for t in drip_threads:
                        t.join(timeout=1)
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

    def test_slow_tls_handshake_drip_releases_slot_and_overflow_logging_is_rate_limited(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cert, key = _generate_cert(tmpdir)
            log_path = os.path.join(tmpdir, "wp.jsonl")

            class ShortDeadlineHandler(wp_app.Handler):
                timeout = 5
                request_timeout = 0.4

            prev_log = os.environ.get("WP_LOG")
            https = None
            https_thread = None
            stop_drip = threading.Event()
            drip_thread = None
            drip_sock = None
            overflow_socks = []
            try:
                os.environ["WP_LOG"] = log_path
                try:
                    https = wp_app.build_https_server(
                        ("127.0.0.1", 0),
                        cert,
                        key,
                        handler_cls=ShortDeadlineHandler,
                        max_workers=1,
                        overflow_log_limit_per_sec=2,
                    )
                    port = https.server_address[1]
                    https_thread = threading.Thread(
                        target=https.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
                    )
                    https_thread.start()

                    # Send a TLS ClientHello record header claiming 512 bytes, then drip 1 byte every 0.04s.
                    drip_sock = socket.create_connection(("127.0.0.1", port), timeout=1)
                    drip_sock.sendall(b"\x16\x03\x01\x02\x00")

                    def drip_tls():
                        while not stop_drip.is_set():
                            try:
                                drip_sock.sendall(b"\x01")
                            except OSError:
                                return
                            stop_drip.wait(0.04)

                    drip_thread = threading.Thread(target=drip_tls, daemon=True)
                    drip_thread.start()

                    deadline = time.monotonic() + 1.0
                    while time.monotonic() < deadline and https.active_workers < 1:
                        time.sleep(0.01)
                    self.assertEqual(https.active_workers, 1)

                    # Burst 5 overflow connections while saturated; overflow logging must cap at 2 in this window.
                    for _ in range(5):
                        s = socket.create_connection(("127.0.0.1", port), timeout=1)
                        overflow_socks.append(s)
                        s.settimeout(1.0)
                        try:
                            self.assertEqual(s.recv(16), b"")
                        except ConnectionResetError:
                            pass
                        s.close()
                    overflow_socks.clear()

                    # Slot must free after the 0.4s total deadline despite continuous TLS byte dripping.
                    deadline = time.monotonic() + 2.0
                    while time.monotonic() < deadline and https.active_workers > 0:
                        time.sleep(0.01)
                    self.assertEqual(https.active_workers, 0)

                    client_ctx = ssl._create_unverified_context()
                    with urllib.request.urlopen(
                        f"https://127.0.0.1:{port}/", timeout=2, context=client_ctx
                    ) as resp:
                        self.assertEqual(resp.status, 200)
                        self.assertIn("My WordPress Blog", resp.read().decode("utf-8"))

                    with open(log_path, encoding="utf-8") as fh:
                        entries = [json.loads(line) for line in fh if line.strip()]
                    rejected = [e for e in entries if e["event"] == "capacity_rejected"]
                    self.assertEqual(len(rejected), 2)
                    self.assertEqual(https.suppressed_overflow_logs, 3)
                finally:
                    stop_drip.set()
                    for s in overflow_socks:
                        s.close()
                    if drip_sock is not None:
                        drip_sock.close()
                    if drip_thread is not None:
                        drip_thread.join(timeout=1)
                    if https is not None:
                        if https_thread is not None and https_thread.is_alive():
                            https.shutdown()
                            https_thread.join(timeout=2)
                        https.server_close()
            finally:
                if prev_log is None:
                    os.environ.pop("WP_LOG", None)
                else:
                    os.environ["WP_LOG"] = prev_log


if __name__ == "__main__":
    unittest.main()

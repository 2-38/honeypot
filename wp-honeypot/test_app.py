import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import app as wp_app


@unittest.skipUnless(shutil.which("openssl"), "openssl is required to generate an ephemeral test cert")
class HttpsHandshakeTests(unittest.TestCase):
    def test_stalled_tcp_client_does_not_block_concurrent_https_requests(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cert = os.path.join(tmpdir, "cert.pem")
            key = os.path.join(tmpdir, "key.pem")
            log_path = os.path.join(tmpdir, "wp.jsonl")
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

            class FastTimeoutHandler(wp_app.Handler):
                timeout = 1

            prev_log = os.environ.get("WP_LOG")
            os.environ["WP_LOG"] = log_path
            https = wp_app.build_https_server(("127.0.0.1", 0), cert, key, handler_cls=FastTimeoutHandler)
            port = https.server_address[1]
            thread = threading.Thread(
                target=https.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
            )
            thread.start()
            stalled = socket.create_connection(("127.0.0.1", port), timeout=1)
            try:
                client_ctx = ssl._create_unverified_context()
                with urllib.request.urlopen(
                    f"https://127.0.0.1:{port}/", timeout=2, context=client_ctx
                ) as response:
                    body = response.read().decode("utf-8")
                    self.assertEqual(response.status, 200)
                    self.assertIn("My WordPress Blog", body)
            finally:
                stalled.close()
                https.shutdown()
                thread.join(timeout=2)
                https.server_close()
                if prev_log is None:
                    os.environ.pop("WP_LOG", None)
                else:
                    os.environ["WP_LOG"] = prev_log


if __name__ == "__main__":
    unittest.main()

"""Offline regressions for opencanary/summarize_canary.py."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import summarize_canary


class SummarizeCanaryTests(unittest.TestCase):
    def test_parses_whole_second_and_fractional_timestamps_with_jst_rollover(self):
        lines = [
            json.dumps({
                "utc_time": "2026-01-01 14:59:59",
                "dst_port": 22,
                "src_host": "198.51.100.1",
            }),
            json.dumps({
                "utc_time": "2026-01-01 15:00:00",
                "dst_port": 21,
                "src_host": "198.51.100.2",
                "logdata": {"USERNAME": "root", "PASSWORD": "secret"},
            }),
            json.dumps({
                "utc_time": "2026-01-02 00:12:00.123456",
                "dst_port": 80,
                "src_host": "198.51.100.2",
                "logdata": {"PATH": "/wp-login.php"},
            }),
            json.dumps({
                "utc_time": "2026-01-02 00:13:00",
                "logtype": 1001,
                "dst_port": 80,
            }),
        ]
        out = summarize_canary.summarize_stream(lines, "2026-01-02")
        self.assertEqual(out["events"], 2)
        self.assertEqual(out["unique_ips"], 1)
        self.assertEqual(out["top_ips"], [("198.51.100.2", 2)])
        self.assertEqual(out["top_credentials"], [("root/secret", 1)])
        self.assertEqual(out["top_http_paths"], [("/wp-login.php", 1)])

    def test_tolerates_malformed_timestamps_logdata_and_unhashable_fields(self):
        lines = [
            "not json\n",
            "[]\n",
            json.dumps({"utc_time": None, "dst_port": 80}),
            json.dumps({"utc_time": "9999-12-31 23:59:59.0", "dst_port": 80}),
            json.dumps({
                "utc_time": "2026-01-02 00:10:00",
                "dst_port": 6379,
                "src_host": ["unhashable"],
                "logdata": "not-a-dict",
            }),
            json.dumps({
                "utc_time": "2026-01-02 00:11:00.500",
                "dst_port": 6379,
                "src_host": "203.0.113.5",
                "logdata": {"CMD": "INFO"},
            }),
        ]
        out = summarize_canary.summarize_stream(lines, "2026-01-02")
        self.assertEqual(out["events"], 2)
        self.assertEqual(out["unique_ips"], 1)
        self.assertEqual(out["top_ips"], [("203.0.113.5", 1)])
        self.assertEqual(out["top_redis_cmds"], [("INFO", 1)])

    def test_cli_reads_file_cleanly(self):
        script = Path(__file__).with_name("summarize_canary.py")
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / "canary.log"
            log.write_text(
                json.dumps({
                    "utc_time": "2026-01-02 00:12:00",
                    "dst_port": 21,
                    "src_host": "198.51.100.9",
                }) + "\n",
                encoding="utf-8",
            )
            proc = subprocess.run(
                [sys.executable, str(script), str(log), "2026-01-02"],
                check=True,
                capture_output=True,
                text=True,
            )
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["events"], 1)
        self.assertEqual(payload["top_ips"], [["198.51.100.9", 1]])


if __name__ == "__main__":
    unittest.main()

"""Offline status regressions. No real sensor files or lookups are used."""
import datetime
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import producer


class StatusReaderTests(unittest.TestCase):
    def test_unrepresentable_jst_date_does_not_stop_either_report(self):
        report = self.build(
            [{"timestamp": "9999-12-31T23:59:59Z"},
             {"timestamp": "2026-01-02T00:11:00Z", "eventid": "cowrie.session.connect"}],
            [{"utc_time": "9999-12-31 23:59:59"}, {"utc_time": "2026-01-02 00:11:00"}],
        )
        self.assertEqual(report["cowrie"]["sessions_today"], 1)
        self.assertEqual(report["canary"]["events_today"], 1)

    def test_tail_preserves_a_complete_first_line_at_the_byte_limit(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "events"
            path.write_bytes(b"old\none\ntwo\n")
            self.assertEqual(producer.tail_lines(path, 8), ["one", "two"])
            self.assertEqual(producer.tail_lines(path, 7), ["two"])

    def build(self, cowrie, canary, geo_cache=None):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name, rows in (("cowrie", cowrie), ("canary", canary)):
                (root / name).write_text("".join(json.dumps(row) + "\n" for row in rows))
            now = datetime.datetime(2026, 1, 2, 9, 30, tzinfo=producer.JST)
            cache = {} if geo_cache is None else geo_cache
            with patch.multiple(
                producer, COWRIE_LOG=root / "cowrie", CANARY_LOG=root / "canary",
                OUT_DIR=folder, now_jst=lambda: now, load_geo_cache=lambda: dict(cache),
            ), patch.object(producer, "geo_lookup", side_effect=AssertionError("unexpected lookup")):
                self.assertEqual(producer.main(), 0)
            return json.loads((root / "status.json").read_text())

    def test_cowrie_skips_non_object_rows(self):
        report = self.build([None, [], 3, {"timestamp": "2026-01-02T00:11:00.123Z",
                                          "eventid": "cowrie.session.connect"}], [])
        self.assertEqual(report["cowrie"]["sessions_today"], 1)

    def test_canary_skips_non_object_rows(self):
        report = self.build([], [None, [], 3, {"utc_time": "2026-01-02 00:11:00.123"}])
        self.assertEqual(report["canary"]["events_today"], 1)

    def test_null_timestamp_does_not_block_the_next_report(self):
        report = self.build([{"timestamp": None}], [{"utc_time": None}])
        self.assertEqual(report["cowrie"]["sessions_1h"], 0)
        self.assertEqual(report["canary"]["events_1h"], 0)

    def test_japan_midnight_excludes_the_previous_second_from_today(self):
        report = self.build(
            [{"timestamp": stamp, "eventid": "cowrie.session.connect"}
             for stamp in ("2026-01-01T14:59:59Z", "2026-01-01T15:00:00Z")],
            [{"utc_time": stamp}
             for stamp in ("2026-01-01 14:59:59", "2026-01-01 15:00:00")],
        )
        self.assertEqual(report["cowrie"]["sessions_today"], 1)
        self.assertEqual(report["canary"]["events_today"], 1)
        self.assertEqual(report["cowrie"]["sessions_1h"], 0)
        self.assertEqual(report["canary"]["events_1h"], 0)

    def test_rolling_hour_includes_exactly_sixty_minutes_ago(self):
        report = self.build(
            [{"timestamp": stamp, "eventid": "cowrie.session.connect"}
             for stamp in ("2026-01-01T23:29:59Z", "2026-01-01T23:30:00Z")],
            [{"utc_time": stamp}
             for stamp in ("2026-01-01 23:29:59", "2026-01-01 23:30:00")],
        )
        self.assertEqual(report["cowrie"]["sessions_1h"], 1)
        self.assertEqual(report["canary"]["events_1h"], 1)
        self.assertEqual(report["cowrie"]["sessions_today"], 2)
        self.assertEqual(report["canary"]["events_today"], 2)

    def test_whole_seconds_and_japan_date_rollover(self):
        report = self.build([{"timestamp": "2026-01-01T15:02:00Z",
                              "eventid": "cowrie.session.connect"}],
                            [{"utc_time": "2026-01-02 00:12:00"}])
        self.assertEqual(report["cowrie"]["sessions_today"], 1)
        self.assertEqual(report["cowrie"]["sessions_1h"], 0)
        self.assertEqual(report["canary"]["events_1h"], 1)

    def test_malformed_nested_fields_do_not_crash_status_generation(self):
        now_ts = datetime.datetime(2026, 1, 2, 9, 30, tzinfo=producer.JST).timestamp()
        report = self.build(
            [
                {"timestamp": "2026-01-02T00:10:00Z", "eventid": "cowrie.session.connect",
                 "session": ["bad"], "src_ip": {"nested": "bad"}},
                {"timestamp": "2026-01-02T00:11:00Z", "eventid": "cowrie.command.input",
                 "src_ip": ["bad"], "input": 12345},
                {"timestamp": "2026-01-02T00:12:00Z", "eventid": "cowrie.session.file_download",
                 "src_ip": "198.51.100.10", "url": 999},
                {"timestamp": "2026-01-02T00:13:00Z", "eventid": "cowrie.session.file_upload",
                 "src_ip": "198.51.100.10", "filename": ["bad.bin"]},
                {"timestamp": "2026-01-02T00:14:00Z", "eventid": "cowrie.session.connect",
                 "session": "s1", "src_ip": "198.51.100.10"},
            ],
            [
                {"utc_time": "2026-01-02 00:10:00", "dst_port": 80,
                 "src_host": {"bad": 1}, "logdata": "unexpected-string"},
                {"utc_time": "2026-01-02 00:11:00", "dst_port": 21,
                 "src_host": "203.0.113.5", "logdata": ["not-a-dict"]},
            ],
            geo_cache={
                "198.51.100.10": {"country": "JP", "ts": now_ts},
                "203.0.113.5": {"country": "US", "ts": now_ts},
            },
        )
        self.assertEqual(report["cowrie"]["sessions_today"], 2)
        self.assertEqual(report["canary"]["events_today"], 2)
        self.assertEqual(report["cowrie"]["top_ips"], [["198.51.100.10", 1]])
        self.assertEqual(report["canary"]["top_ips"], [["203.0.113.5", 1]])

    def test_non_object_geo_cache_falls_back_to_empty_dict(self):
        with tempfile.TemporaryDirectory() as folder:
            cache_path = Path(folder) / "geo_cache.json"
            cache_path.write_text('["not", "a", "dict"]')
            with patch.object(producer, "GEO_CACHE_PATH", str(cache_path)):
                self.assertEqual(producer.load_geo_cache(), {})

    def test_non_numeric_geo_cache_ts_triggers_refresh_without_crashing(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "cowrie").write_text(json.dumps({
                "timestamp": "2026-01-02T00:14:00Z",
                "eventid": "cowrie.session.connect",
                "session": "s1",
                "src_ip": "198.51.100.10",
            }) + "\n")
            (root / "canary").write_text("")
            now = datetime.datetime(2026, 1, 2, 9, 30, tzinfo=producer.JST)
            seen = []

            def fake_lookup(ips):
                seen.extend(ips)
                return {"198.51.100.10": {"country": "JP", "country_name": "Japan", "city": "Tokyo", "lat": 35.6, "lon": 139.7}}

            with patch.multiple(
                producer, COWRIE_LOG=root / "cowrie", CANARY_LOG=root / "canary",
                OUT_DIR=folder, GEO_CACHE_PATH=str(root / "geo_cache.json"),
                now_jst=lambda: now,
                load_geo_cache=lambda: {"198.51.100.10": {"country": "JP", "ts": "bad"}},
                geo_lookup=fake_lookup,
            ):
                self.assertEqual(producer.main(), 0)
            self.assertEqual(seen, ["198.51.100.10"])

    def test_geo_lookup_ignores_non_list_and_malformed_batch_rows(self):
        class FakeResponse:
            def __init__(self, payload):
                self._raw = json.dumps(payload).encode()

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return self._raw

        for bad_payload in ({"status": "fail", "message": "rate limited"}, None, "oops"):
            with patch.object(
                producer.urllib.request, "urlopen", return_value=FakeResponse(bad_payload)
            ):
                self.assertEqual(producer.geo_lookup(["198.51.100.10"]), {})

        mixed_payload = [
            None,
            "not-a-dict",
            {"status": "success"},
            {"status": "success", "query": ["unhashable"]},
            {"status": "success", "query": ""},
            {
                "status": "success",
                "query": "198.51.100.10",
                "countryCode": "JP",
                "country": "Japan",
                "city": "Tokyo",
                "lat": 35.68,
                "lon": 139.76,
            },
        ]
        with patch.object(
            producer.urllib.request, "urlopen", return_value=FakeResponse(mixed_payload)
        ):
            self.assertEqual(
                producer.geo_lookup(["198.51.100.10"]),
                {
                    "198.51.100.10": {
                        "country": "JP",
                        "country_name": "Japan",
                        "city": "Tokyo",
                        "lat": 35.68,
                        "lon": 139.76,
                    }
                },
            )


if __name__ == "__main__":
    unittest.main()

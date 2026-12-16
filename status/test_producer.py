"""Offline status regressions. No real sensor files or lookups are used."""
import datetime
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import producer


class StatusReaderTests(unittest.TestCase):
    def build(self, cowrie, canary):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name, rows in (("cowrie", cowrie), ("canary", canary)):
                (root / name).write_text("".join(json.dumps(row) + "\n" for row in rows))
            now = datetime.datetime(2026, 1, 2, 9, 30, tzinfo=producer.JST)
            with patch.multiple(
                producer, COWRIE_LOG=root / "cowrie", CANARY_LOG=root / "canary",
                OUT_DIR=folder, now_jst=lambda: now, load_geo_cache=lambda: {},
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


if __name__ == "__main__":
    unittest.main()

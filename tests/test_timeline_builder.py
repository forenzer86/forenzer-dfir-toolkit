import csv
import os
import tempfile
import unittest
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path

from forenzer_dfir import timeline_builder as tb


def make_event(epoch: float, path: str) -> dict:
    from datetime import datetime, timezone

    moment = datetime.fromtimestamp(epoch, timezone.utc)
    return {
        "path": path,
        "axis": "mtime",
        "ts_epoch": epoch,
        "time_utc": tb.iso_utc(moment),
        "time_local": tb.iso_local(moment),
        "local_hour": moment.astimezone().hour,
        "size_bytes": 1,
        "extension": Path(path).suffix.lower(),
        "mtime_utc": tb.iso_utc(moment),
        "ctime_utc": tb.iso_utc(moment),
        "atime_utc": tb.iso_utc(moment),
        "night": None,
        "burst_id": None,
    }


class TimelineBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "case"
        (self.root / "sub").mkdir(parents=True)
        self.files = {
            self.root / "early.txt": 1_790_000_000.0,
            self.root / "mid.log": 1_790_000_600.0,
            self.root / "sub" / "late.csv": 1_790_100_000.0,
        }
        for path, epoch in self.files.items():
            path.write_text(f"{path.name}\n", encoding="utf-8")
            os.utime(path, (epoch, epoch))

    def tearDown(self):
        self._tmp.cleanup()


class CollectTests(TimelineBase):
    def test_events_sorted_by_axis(self):
        events = tb.collect_events(self.root, axis="mtime")
        self.assertEqual(len(events), 3)
        stamps = [event["ts_epoch"] for event in events]
        self.assertEqual(stamps, sorted(stamps))
        self.assertEqual(Path(events[0]["path"]).name, "early.txt")
        self.assertEqual(events[-1]["path"], "sub/late.csv")
        for event in events:
            self.assertTrue(event["time_utc"].endswith("Z"))

    def test_collect_respects_exclude(self):
        events = tb.collect_events(self.root, exclude=["*.log"])
        self.assertEqual([Path(e["path"]).name for e in events], ["early.txt", "late.csv"])

    def test_invalid_axis(self):
        with self.assertRaises(ValueError):
            tb.collect_events(self.root, axis="dokument")


class FilterTests(TimelineBase):
    def test_time_window_is_start_inclusive_end_exclusive(self):
        events = tb.collect_events(self.root)
        selected = tb.filter_events(events, start=1_790_000_000.0, end=1_790_000_600.0)
        self.assertEqual(len(selected), 1)
        self.assertEqual(Path(selected[0]["path"]).name, "early.txt")

    def test_extension_filter(self):
        events = tb.collect_events(self.root)
        selected = tb.filter_events(events, extensions=[".csv", "log"])
        self.assertEqual(len(selected), 2)

    def test_night_window_wraps_midnight(self):
        window = tb.parse_night_window("22:00-06:00")
        self.assertTrue(tb.in_night_window(23, window))
        self.assertTrue(tb.in_night_window(3, window))
        self.assertFalse(tb.in_night_window(12, window))
        self.assertFalse(tb.in_night_window(6, window))

    def test_night_window_same_day(self):
        window = tb.parse_night_window("01:00-05:00")
        self.assertTrue(tb.in_night_window(2, window))
        self.assertFalse(tb.in_night_window(22, window))

    def test_only_night_uses_local_time(self):
        daytime = tb.parse_datetime("2026-12-01 10:00")
        for path in self.files:
            os.utime(path, (daytime.timestamp(), daytime.timestamp()))
        moment = tb.parse_datetime("2026-12-01 23:30")
        os.utime(self.root / "early.txt", (moment.timestamp(), moment.timestamp()))
        events = tb.collect_events(self.root)
        selected = tb.filter_events(events, only_night=True, night_window=(22, 6))
        self.assertEqual([Path(e["path"]).name for e in selected], ["early.txt"])
        self.assertTrue(selected[0]["night"])

    def test_invalid_night_window(self):
        with self.assertRaises(ValueError):
            tb.parse_night_window("25:00-06:00")
        with self.assertRaises(ValueError):
            tb.parse_night_window("야간")


class BurstTests(unittest.TestCase):
    def test_dense_cluster_detected(self):
        events = [
            make_event(1000.0, "a"),
            make_event(1010.0, "b"),
            make_event(1020.0, "c"),
            make_event(5000.0, "d"),
        ]
        bursts = tb.detect_bursts(events, window_seconds=60, min_count=3)
        self.assertEqual(len(bursts), 1)
        self.assertEqual(bursts[0]["count"], 3)
        self.assertEqual(bursts[0]["paths"], ["a", "b", "c"])
        self.assertEqual([e["burst_id"] for e in events], ["B1", "B1", "B1", None])

    def test_sparse_events_not_burst(self):
        events = [make_event(1000.0 + index * 100, str(index)) for index in range(4)]
        self.assertEqual(tb.detect_bursts(events, window_seconds=10, min_count=2), [])

    def test_two_separate_bursts(self):
        events = [
            make_event(0.0, "a"),
            make_event(5.0, "b"),
            make_event(10.0, "c"),
            make_event(500.0, "d"),
            make_event(505.0, "e"),
            make_event(510.0, "f"),
        ]
        bursts = tb.detect_bursts(events, window_seconds=10, min_count=3)
        self.assertEqual([burst["burst_id"] for burst in bursts], ["B1", "B2"])
        self.assertEqual(bursts[1]["paths"], ["d", "e", "f"])

    def test_invalid_parameters(self):
        with self.assertRaises(ValueError):
            tb.detect_bursts([], window_seconds=0, min_count=3)
        with self.assertRaises(ValueError):
            tb.detect_bursts([], window_seconds=10, min_count=1)


class SummaryAndOutputTests(TimelineBase):
    def test_summary_counts(self):
        events = tb.collect_events(self.root)
        tb.filter_events(events, night_window=(22, 6))
        bursts = tb.detect_bursts(events, window_seconds=300, min_count=5)
        summary = tb.summarize(events, bursts)
        self.assertEqual(summary["event_count"], 3)
        self.assertEqual(summary["burst_count"], 0)
        self.assertEqual(summary["top_extensions"][0]["count"], 1)
        self.assertEqual(sum(item["count"] for item in summary["top_extensions"]), 3)

    def test_csv_output_has_header_and_rows(self):
        events = tb.collect_events(self.root)
        target = Path(self._tmp.name) / "timeline.csv"
        tb.write_timeline(events, target, "csv")
        with open(target, encoding="utf-8-sig", newline="") as handle:
            rows = list(csv.DictReader(handle))
        self.assertEqual(len(rows), 3)
        self.assertEqual(list(rows[0].keys()), tb.CSV_FIELDS)

    def test_json_output_roundtrip(self):
        import json

        events = tb.collect_events(self.root)
        target = Path(self._tmp.name) / "timeline.json"
        tb.write_timeline(events, target, "json")
        loaded = json.loads(target.read_text(encoding="utf-8"))
        self.assertEqual(len(loaded), 3)


class CliTests(TimelineBase):
    def _run(self, argv):
        out, err = StringIO(), StringIO()
        from contextlib import redirect_stdout

        with redirect_stdout(out), redirect_stderr(err):
            code = tb.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_build_writes_timeline_and_summary(self):
        target = Path(self._tmp.name) / "out" / "timeline.csv"
        summary = Path(self._tmp.name) / "out" / "summary.json"
        code, _, err = self._run(
            [
                "build",
                str(self.root),
                "-o",
                str(target),
                "--summary-json",
                str(summary),
                "--burst-window",
                "60",
                "--burst-min-count",
                "2",
            ]
        )
        self.assertEqual(code, 0)
        self.assertTrue(target.is_file())
        self.assertIn("이벤트 3건", err)
        self.assertIn("burst_count", summary.read_text(encoding="utf-8"))

    def test_filter_that_matches_nothing(self):
        out_path = Path(self._tmp.name) / "empty.csv"
        code, _, err = self._run(
            ["build", str(self.root), "-o", str(out_path), "--start", "2030-01-01"]
        )
        self.assertEqual(code, 0)
        self.assertIn("이벤트 0건", err)


if __name__ == "__main__":
    unittest.main()

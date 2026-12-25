import contextlib
import io
import json
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from forenzer_dfir.clock_order import (Calibration, Event, classify, evaluate,
    interval, load_calibrations, load_events, main, ms, timestamp)

class ClockOrderTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.t = timestamp("2026-12-01T01:00:00Z")
        self.c = Calibration(self.t-timedelta(seconds=10), self.t+timedelta(seconds=10), 2000, 100)

    def write(self, name, body):
        p = self.base / name
        p.write_text(body, encoding="utf-8")
        return p

    def test_timezone_equivalent(self):
        self.assertEqual(timestamp("2026-12-01T10:00:00+09:00"), self.t)

    def test_naive_rejected(self):
        with self.assertRaises(ValueError):
            timestamp("2026-12-01T01:00:00")

    def test_invalid_offset_minutes(self):
        with self.assertRaises(ValueError):
            timestamp("2026-12-01T01:00:00+00:60")

    def test_unknown_offset(self):
        with self.assertRaises(ValueError):
            timestamp("2026-12-01T01:00:00-00:00")

    def test_signed_offset(self):
        self.assertEqual(ms("-2000", True), -2000)

    def test_negative_uncertainty_rejected(self):
        with self.assertRaises(ValueError):
            ms("-1")

    def test_unreasonable_value_rejected(self):
        with self.assertRaises(ValueError):
            ms("86400001")

    def test_positive_offset_corrects_backwards(self):
        e = Event(1, "s", self.t, 50)
        b, reason = interval(e, {"s": [self.c]})
        self.assertIsNone(reason)
        self.assertEqual(b[0], self.t-timedelta(milliseconds=2150))
        self.assertEqual(b[1], self.t-timedelta(milliseconds=1850))

    def test_negative_offset_corrects_forward(self):
        c = Calibration(self.c.start,self.c.end,-2000,0)
        b, _ = interval(Event(1,"s",self.t,0),{"s":[c]})
        self.assertEqual(b,(self.t+timedelta(seconds=2),)*2)

    def test_unknown_error(self):
        self.assertEqual(interval(Event(1,"s",self.t,None),{"s":[self.c]})[1],"event_error_unknown")

    def test_missing_calibration(self):
        self.assertIsNone(interval(Event(1,"s",self.t,0),{})[0])

    def test_half_open_end(self):
        self.assertIsNone(interval(Event(1,"s",self.c.end,0),{"s":[self.c]})[0])

    def test_uncertainty_crosses_validity_end(self):
        x = Event(1,"s",self.c.end-timedelta(milliseconds=1),1)
        self.assertIsNone(interval(x,{"s":[self.c]})[0])

    def test_touch_not_ordered(self):
        self.assertEqual(classify((self.t,self.t),(self.t,self.t)),"intervals_overlap_or_touch")

    def test_strict_reverse(self):
        self.assertEqual(classify((self.t+timedelta(seconds=1),)*2,(self.t,self.t)),"b_before_a")

    def test_duplicate_event_id(self):
        x=self.write("e.csv","event_id,source,logged_at,event_error_ms\na,s,2026-12-01T01:00:00Z,0\na,s,2026-12-01T01:00:00Z,1\n")
        with self.assertRaises(ValueError):
            load_events(x)

    def test_overlapping_calibrations(self):
        x=self.write("c.csv","source,valid_from,valid_until,offset_ms,max_error_ms\ns,2026-12-01T01:00:00Z,2026-12-01T01:00:05Z,0,0\ns,2026-12-01T01:00:04Z,2026-12-01T01:00:08Z,0,0\n")
        with self.assertRaises(ValueError):
            load_calibrations(x)

    def test_malformed_header(self):
        with self.assertRaises(ValueError):
            load_events(self.write("bad.csv","xx,yy\n1,2\n"))

    def test_example(self):
        p=Path(__file__).resolve().parents[1]/"examples"/"sample_clock_order"
        result=evaluate(p/"events.csv",p/"calibrations.csv",p/"pairs.csv")
        self.assertEqual(result["counts"],{"a_before_b":1,"b_before_a":0,"intervals_overlap_or_touch":1,"undetermined":3})
        self.assertNotIn("event_id",result["comparisons"][0]["a"])
        self.assertEqual(result["comparisons"][-1]["b"]["reason"],"event_missing")
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            self.assertEqual(main([str(p/"events.csv"),str(p/"calibrations.csv"),str(p/"pairs.csv"),"--include-ids"]),1)
        self.assertEqual(json.loads(stdout.getvalue())["comparisons"][0]["a"]["event_id"],"e01")

    def test_bad_cli_input(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["missing.csv","missing.csv","missing.csv"]),2)

if __name__ == "__main__":
    unittest.main()

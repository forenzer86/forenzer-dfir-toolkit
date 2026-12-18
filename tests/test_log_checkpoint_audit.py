import io
import json
from pathlib import Path
import subprocess
import sys
import unittest

from forenzer_dfir.log_checkpoint_audit import inspect, parse_time

START = "2026-12-18T00:00:00Z"
END = "2026-12-18T00:20:00Z"
HEADER = "source_id,ack_at\n"


def run_rows(rows="", sources=None, end=END, minutes=5):
    return inspect(io.StringIO(HEADER + rows), sources if sources is not None else ["demo"],
                   parse_time(START), parse_time(end), minutes)


class CheckpointTests(unittest.TestCase):
    def test_empty_export_preserves_entire_gap(self):
        result = run_rows()
        self.assertEqual(result["sources"][0]["gaps"], [
            {"start": START, "end_exclusive": END, "windows": 4}
        ])

    def test_fully_covered_out_of_order_with_offset(self):
        result = run_rows(
            "demo,2026-12-18T00:16:00Z\ndemo,2026-12-18T09:05:00+09:00\n"
            "demo,2026-12-18T00:10:00Z\ndemo,2026-12-18T00:00:00Z\n"
        )
        self.assertEqual(result["missing_windows"], 0)
        self.assertEqual(result["sources"][0]["observed"], 4)

    def test_end_excluded_and_before_start_excluded(self):
        result = run_rows("demo," + END + "\ndemo,2026-12-17T23:59:59.999999Z\n")
        self.assertEqual(result["input_counts"]["outside"], 2)
        self.assertEqual(result["missing_windows"], 4)

    def test_same_bin_does_not_hide_adjacent_gap(self):
        result = run_rows("demo," + START + "\ndemo," + START + "\ndemo,2026-12-18T00:01:00Z\n")
        self.assertEqual(result["input_counts"]["accepted"], 3)
        self.assertEqual(result["sources"][0]["observed"], 1)
        self.assertEqual(result["missing_windows"], 3)

    def test_internal_gap_is_joined_and_other_source_cannot_fill_it(self):
        result = run_rows("demo," + START + "\ndemo,2026-12-18T00:19:00Z\n"
                          "other,2026-12-18T00:05:00Z\n")
        self.assertEqual(result["input_counts"]["unknown_source"], 1)
        self.assertEqual(result["sources"][0]["gaps"], [
            {"start": "2026-12-18T00:05:00Z", "end_exclusive": "2026-12-18T00:15:00Z", "windows": 2}
        ])

    def test_known_sources_are_separate_and_ordered(self):
        result = run_rows("beta," + START + "\n", ["beta", "alpha"])
        self.assertEqual([(s["source_id"], s["observed"]) for s in result["sources"]],
                         [("alpha", 0), ("beta", 1)])

    def test_plain_local_time_and_unknown_offset_fail(self):
        for invalid in ("2026-12-18T00:05:00", "2026-12-18T00:05:00-00:00",
                        "2026-12-18T00:05:00+00:60", "2026-02-30T00:05:00Z"):
            with self.subTest(invalid=invalid):
                with self.assertRaisesRegex(ValueError, "2행"):
                    run_rows("demo," + invalid + "\n")

    def test_empty_or_wrong_header_fails(self):
        for body in ("", "source_id,ack_at,extra\n", "source_id,source_id\n"):
            with self.subTest(body=body):
                with self.assertRaisesRegex(ValueError, "CSV 열"):
                    inspect(io.StringIO(body), ["demo"], parse_time(START), parse_time(END), 5)

    def test_malformed_row_or_quoting_fails(self):
        for body in ("demo,\n", "demo," + START + ",extra\n", 'demo,"truncated'):
            with self.subTest(body=body):
                with self.assertRaisesRegex(ValueError, "CSV"):
                    run_rows(body)

    def test_partial_window_rejected(self):
        with self.assertRaisesRegex(ValueError, "정수배"):
            run_rows(end="2026-12-18T00:21:00Z")

    def test_invalid_config_rejected(self):
        for kwargs in ({"sources": ["demo", "demo"]}, {"sources": ["wrong label"]},
                       {"minutes": 0}, {"end": START}):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    run_rows(**kwargs)

    def test_cli_exit_codes_and_json(self):
        root = Path(__file__).resolve().parents[1]
        base = [sys.executable, "-m", "forenzer_dfir.log_checkpoint_audit",
                "examples/log_checkpoint_audit/checkpoints.csv", "--start", START, "--end", END,
                "--interval-minutes", "5", "--source", "demo-a"]
        for extra, expected in (([], 0), (["--source", "demo-b"], 1), (["--source", "demo-a"], 2)):
            with self.subTest(expected=expected):
                result = subprocess.run(base + extra, cwd=root, capture_output=True,
                                        text=True, encoding="utf-8", check=False)
                self.assertEqual(result.returncode, expected, result.stderr)
                if expected < 2:
                    self.assertEqual(json.loads(result.stdout)["missing_windows"], 2 * expected)
                else:
                    self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()

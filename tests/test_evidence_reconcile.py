import csv
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
from forenzer_dfir.evidence_reconcile import main


class ReconcileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def file(self, filename, data):
        p = self.root / filename
        p.write_text(data, encoding="utf-8")
        return str(p)

    def invoke(self, source, received, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main([self.file("s.csv", source), self.file("r.csv", received), *args])
        return code, json.loads(out.getvalue()) if out.getvalue() else None, err.getvalue()

    def test_exact_match_order_independent_bom(self):
        code, result, _ = self.invoke("\ufeffevent_id\nA\nB\n", "event_id\nB\nA\n")
        self.assertEqual(code, 0)
        self.assertEqual(result["counts"]["matched_unique"], 2)

    def test_detects_equal_count_different_keys(self):
        code, result, _ = self.invoke("event_id\nA\n", "event_id\nB\n")
        self.assertEqual(code, 1)
        self.assertEqual(result["details"]["missing"], ["A"])
        self.assertEqual(result["details"]["unexpected"], ["B"])

    def test_approved_exclusion(self):
        x = self.file("x.csv", "event_id\nB\n")
        code, r, _ = self.invoke("event_id\nA\nB\n", "event_id\nA\n", "--exclude", x)
        self.assertEqual(code, 0)
        self.assertEqual(r["counts"]["excluded_source_unique"], 1)

    def test_stale_exclusion_and_excluded_present(self):
        x = self.file("x.csv", "event_id\nA\nZ\n")
        code, r, _ = self.invoke("event_id\nA\nB\n", "event_id\nA\nB\n", "--exclude", x)
        self.assertEqual(code, 1)
        self.assertEqual(r["details"]["excluded_but_received"], ["A"])
        self.assertEqual(r["details"]["exclusion_not_in_source"], ["Z"])

    def test_duplicate_rows_not_clean_match(self):
        code, r, _ = self.invoke("event_id\nA\nA\n", "event_id\nA\nA\n")
        self.assertEqual(code, 1)
        self.assertEqual(r["counts"]["duplicate_source_ids"], 1)
        self.assertEqual(r["counts"]["duplicate_received_ids"], 1)

    def test_empty_source_requires_override(self):
        self.assertEqual(self.invoke("event_id\n", "event_id\n")[0], 2)
        self.assertEqual(self.invoke("event_id\n", "event_id\n", "--allow-empty-source")[0], 0)

    def test_bad_header_blank_id_ragged_row_and_invalid_csv(self):
        for source in ("other\nA\n", "event_id,event_id\nA,A\n", "event_id,note\n ,n\n",
                       "event_id,note\nA\n", 'event_id\n"unclosed\n'):
            with self.subTest(source=source):
                c, r, e = self.invoke(source, "event_id\nA\n")
                self.assertEqual(c, 2)
                self.assertIsNone(r)
                self.assertIn("input error", e)

    def test_summary_only_omits_ids(self):
        code, r, _ = self.invoke("event_id\nSECRET\n", "event_id\nOTHER\n", "--summary-only")
        self.assertEqual(code, 1)
        self.assertNotIn("SECRET", json.dumps(r))
        self.assertNotIn("details", r)

    def test_custom_column_exact_case_and_padding(self):
        code, r, _ = self.invoke("case_id\n a \n", "case_id\nA\n", "--column", "case_id")
        self.assertEqual(code, 1)
        self.assertEqual(r["details"]["missing"], ["a"])

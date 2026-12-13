import csv
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from io import StringIO
from pathlib import Path

from forenzer_dfir import m365_audit_triage as triage

HEADER = [
    "CreationDate", "UserId", "Operation", "Workload", "ClientIP", "ObjectId", "Parameters",
]


def row(time, user, operation, ip="203.0.113.45", object_id="obj-1", parameters="", workload="Exchange"):
    return [time, user, operation, workload, ip, object_id, parameters]


class TriageTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def write_csv(self, rows, name="audit.csv"):
        path = self.root / name
        with open(path, "w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(HEADER)
            writer.writerows(rows)
        return path

    def analyze(self, rows, **config_kwargs):
        path = self.write_csv(rows)
        config = triage.TriageConfig(**config_kwargs)
        return triage.analyze(triage.load_records(path), config)


class LoadTests(TriageTestBase):
    def test_csv_aliases_normalized(self):
        path = self.write_csv([row("2026-12-01 01:00:00", "u@example.com", "UserLoggedIn")])
        records = triage.load_records(path)
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record.user, "u@example.com")
        self.assertEqual(record.operation, "UserLoggedIn")
        self.assertEqual(record.ip, "203.0.113.45")
        self.assertEqual(record.time_utc, "2026-12-01T01:00:00Z")

    def test_json_value_wrapper_and_alternate_keys(self):
        path = self.root / "audit.json"
        payload = {
            "value": [
                {
                    "CreationTime": "2026-12-01T02:00:00Z",
                    "UserPrincipalName": "u@example.com",
                    "Activity": "FileDownloaded",
                    "ActorIpAddress": "198.51.100.7",
                    "ObjectId": "file.xlsx",
                }
            ]
        }
        path.write_text(json.dumps(payload), encoding="utf-8")
        records = triage.load_records(path)
        self.assertEqual(records[0].operation, "FileDownloaded")
        self.assertEqual(records[0].user, "u@example.com")
        self.assertEqual(records[0].ip, "198.51.100.7")

    def test_slash_date_and_missing_time(self):
        self.assertIsNotNone(triage._parse_audit_time("2026/12/01 13:22:11"))
        self.assertIsNone(triage._parse_audit_time(""))
        self.assertEqual(
            triage._parse_audit_time("2026/12/01 13:22:11"),
            datetime(2026, 12, 1, 13, 22, 11, tzinfo=timezone.utc),
        )

    def test_missing_file_raises(self):
        with self.assertRaises(FileNotFoundError):
            triage.load_records(self.root / "nope.csv")


class RuleTests(TriageTestBase):
    def test_bulk_download_detected(self):
        rows = [
            row(
                f"2026-12-01 02:1{index // 10}:{index % 10:02d}",
                "user1@example.com",
                "FileDownloaded",
                object_id=f"file-{index}.xlsx",
            )
            for index in range(22)
        ]
        result = self.analyze(rows, bulk_threshold=20, bulk_window_minutes=10)
        rules = [item["rule"] for item in result["findings"]]
        self.assertIn("bulk_file_download", rules)
        finding = next(item for item in result["findings"] if item["rule"] == "bulk_file_download")
        self.assertEqual(finding["severity"], "high")
        self.assertEqual(finding["count"], 22)
        self.assertLessEqual(len(finding["evidence"]), 10)

    def test_bulk_download_below_threshold_is_quiet(self):
        rows = [
            row(f"2026-12-01 02:00:{index:02d}", "user1@example.com", "FileDownloaded")
            for index in range(5)
        ]
        result = self.analyze(rows)
        self.assertEqual(result["summary"]["finding_count"], 0)

    def test_bulk_download_separated_by_window(self):
        rows = [
            row("2026-12-01 02:00:00", "user1@example.com", "FileDownloaded"),
            row("2026-12-01 02:00:30", "user1@example.com", "FileDownloaded"),
            row("2026-12-01 04:00:00", "user1@example.com", "FileDownloaded"),
        ]
        result = self.analyze(rows, bulk_threshold=2, bulk_window_minutes=1)
        finding = next(item for item in result["findings"] if item["rule"] == "bulk_file_download")
        self.assertEqual(finding["count"], 2)
        self.assertEqual(finding["first_seen_utc"], "2026-12-01T02:00:00Z")

    def test_off_hours_and_trusted_ip(self):
        # 11:00 UTC = 20:00 KST (업무 시간 밖)
        rows = [row("2026-12-01 11:00:00", "user1@example.com", "UserLoggedIn")]
        result = self.analyze(rows, work_start=8, work_end=19, workdays=(0, 1, 2, 3, 4))
        rules = [item["rule"] for item in result["findings"]]
        self.assertIn("signin_off_hours", rules)

    def test_in_business_hours_is_quiet(self):
        # 2026-12-01(화) 01:00 UTC = 10:00 KST
        rows = [row("2026-12-01 01:00:00", "user1@example.com", "UserLoggedIn")]
        result = self.analyze(rows)
        self.assertEqual(result["summary"]["finding_count"], 0)

    def test_weekend_flagged_as_off_hours(self):
        # 2026-12-05(토) 02:00 UTC = 11:00 KST
        rows = [row("2026-12-05 02:00:00", "user1@example.com", "UserLoggedIn")]
        result = self.analyze(rows)
        self.assertEqual([item["rule"] for item in result["findings"]], ["signin_off_hours"])

    def test_untrusted_ip(self):
        import ipaddress

        rows = [row("2026-12-01 01:00:00", "user1@example.com", "UserLoggedIn", ip="198.51.100.7")]
        config = {"allow_networks": [ipaddress.ip_network("203.0.113.0/24")]}
        result = self.analyze(rows, **config)
        rules = [item["rule"] for item in result["findings"]]
        self.assertIn("signin_untrusted_ip", rules)
        self.assertEqual(
            next(i for i in result["findings"] if i["rule"] == "signin_untrusted_ip")["severity"],
            "high",
        )

    def test_failed_signin_burst(self):
        rows = [
            row(f"2026-12-02 03:41:{second:02d}", "svc@example.com", "UserLoginFailed", ip="192.0.2.77")
            for second in range(0, 8, 2)
        ]
        result = self.analyze(rows, failed_threshold=3)
        rules = [item["rule"] for item in result["findings"]]
        self.assertIn("signin_failed_burst", rules)

    def test_inbox_rule_with_forward_is_high(self):
        rows = [
            row(
                "2026-12-01 18:40:11",
                "user1@example.com",
                "New-InboxRule",
                parameters="Name=ForwardTo;Value=archive@example.net",
            )
        ]
        result = self.analyze(rows)
        finding = result["findings"][0]
        self.assertEqual(finding["rule"], "inbox_rule_forward")
        self.assertEqual(finding["severity"], "high")

    def test_plain_inbox_rule_is_medium(self):
        rows = [row("2026-12-01 01:00:00", "user1@example.com", "Set-InboxRule", parameters="Name=MoveToFolder")]
        result = self.analyze(rows)
        self.assertEqual(result["findings"][0]["severity"], "medium")

    def test_mailbox_permission(self):
        rows = [
            row(
                "2026-12-01 01:00:00",
                "admin@example.com",
                "Add-MailboxPermission",
                parameters="AccessRights=FullAccess;User=temp@example.com",
            )
        ]
        result = self.analyze(rows)
        self.assertEqual(result["findings"][0]["rule"], "mailbox_permission_change")
        self.assertEqual(result["findings"][0]["severity"], "high")

    def test_app_consent_and_role_change(self):
        rows = [
            row("2026-12-02 06:20:00", "admin@example.com", "Consent to application", parameters="Scope=Mail.Read"),
            row("2026-12-02 06:31:00", "admin@example.com", "New-ManagementRoleAssignment", parameters="Role=Exchange Administrator"),
        ]
        result = self.analyze(rows)
        rules = {item["rule"] for item in result["findings"]}
        self.assertEqual(rules, {"app_consent", "admin_role_change"})
        self.assertTrue(all(item["severity"] == "high" for item in result["findings"]))

    def test_mass_delete(self):
        rows = [
            row(f"2026-12-02 05:00:{second:02d}", "temp@example.com", "HardDelete", object_id=f"msg-{second}")
            for second in range(0, 30, 1)
        ]
        result = self.analyze(rows, delete_threshold=25)
        finding = next(item for item in result["findings"] if item["rule"] == "mass_delete")
        self.assertEqual(finding["count"], 30)

    def test_summary_and_sorting(self):
        rows = [
            row("2026-12-02 06:20:00", "admin@example.com", "Consent to application"),
            row("2026-12-01 11:00:00", "user1@example.com", "UserLoggedIn"),
            row("2026-12-01 11:00:00", "user1@example.com", "UserLoggedIn"),
        ]
        result = self.analyze(rows)
        self.assertEqual(result["summary"]["by_severity"]["high"], 1)
        self.assertEqual(result["summary"]["by_severity"]["medium"], 1)
        self.assertEqual(result["findings"][0]["severity"], "high")
        self.assertEqual(result["source"]["records"], 3)


class HelperTests(unittest.TestCase):
    def test_densest_window(self):
        start = datetime(2026, 12, 1, tzinfo=timezone.utc)
        records = [
            triage.normalize_record({"CreationDate": (start + timedelta(seconds=offset)).isoformat(), "UserId": "u"}, index)
            for index, offset in enumerate([0, 5, 10, 100, 105], start=1)
        ]
        cluster = triage.densest_window(records, 60)
        self.assertEqual(len(cluster), 3)
        self.assertEqual(cluster[0].time_utc, "2026-12-01T00:00:00Z")

    def test_work_hours_parser(self):
        self.assertEqual(triage._parse_work_hours("9:00-18:00"), (9, 18))
        with self.assertRaises(ValueError):
            triage._parse_work_hours("18:00-9:00")


class CliTests(TriageTestBase):
    def _run(self, argv):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = triage.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_markdown_report_and_fail_on(self):
        rows = [
            row("2026-12-02 06:20:00", "admin@example.com", "Consent to application"),
        ]
        path = self.write_csv(rows)
        target = self.root / "triage.md"
        code, _, err = self._run([str(path), "--format", "markdown", "-o", str(target), "--fail-on", "high"])
        self.assertEqual(code, 1)
        text = target.read_text(encoding="utf-8")
        self.assertIn("# M365 감사 로그 트리아지", text)
        self.assertIn("app_consent", text)
        self.assertIn("결과 저장", err)

    def test_console_quiet_case(self):
        path = self.write_csv([row("2026-12-01 01:00:00", "u@example.com", "FileAccessed")])
        code, out, _ = self._run([str(path)])
        self.assertEqual(code, 0)
        self.assertIn("확인 항목 0건", out)

    def test_allow_cidr_file(self):
        cidr = self.root / "allow.txt"
        cidr.write_text("# 허용 대역\n203.0.113.0/24\n", encoding="utf-8")
        path = self.write_csv(
            [row("2026-12-01 01:00:00", "u@example.com", "UserLoggedIn", ip="8.8.8.8")]
        )
        code, out, _ = self._run([str(path), "--allow-cidr", str(cidr), "--format", "json"])
        self.assertEqual(code, 0)
        result = json.loads(out)
        self.assertEqual(result["findings"][0]["rule"], "signin_untrusted_ip")


if __name__ == "__main__":
    unittest.main()

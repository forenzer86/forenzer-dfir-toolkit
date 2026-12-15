import csv
import datetime as dt
import json
import re
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path

from forenzer_dfir import access_audit_diff as audit

HEADER = [
    "account", "name", "employee_id", "department", "status", "email",
    "system", "entitlement", "role", "granted_at",
]
ROSTER_HEADER = [
    "employee_id", "name", "department", "status", "email", "termination_date", "account",
]


def row(account, entitlement, system="ERP", name="", employee_id="", department="",
        status="재직", role="", granted_at=""):
    return [account, name, employee_id, department, status, "", system, entitlement, role, granted_at]


def roster_row(employee_id, name="", department="", status="재직", email="",
               termination_date="", account=""):
    return [employee_id, name, department, status, email, termination_date, account]


class AuditTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.config = audit.AuditConfig(as_of=dt.date(2026, 12, 15))

    def tearDown(self):
        self._tmp.cleanup()

    def write_csv(self, rows, name="snapshot.csv", header=None):
        path = self.root / name
        with open(path, "w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(header or HEADER)
            writer.writerows(rows)
        return path

    def write_roster(self, rows, name="roster.csv"):
        return self.write_csv(rows, name=name, header=ROSTER_HEADER)

    def snapshot(self, rows, name="snapshot.csv", config=None):
        return audit.load_snapshot(self.write_csv(rows, name=name), config=config or self.config)

    def roster(self, rows, name="roster.csv"):
        return audit.load_roster(self.write_roster(rows, name=name), as_of=self.config.as_of)

    def diff(self, before_rows, after_rows, roster_rows=None, config=None):
        config = config or self.config
        before = self.snapshot(before_rows, name="before.csv", config=config)
        after = self.snapshot(after_rows, name="after.csv", config=config)
        roster = self.roster(roster_rows) if roster_rows is not None else None
        return audit.analyse_diff(before, after, roster, config)

    @staticmethod
    def rules(result):
        return [finding["rule"] for finding in result["findings"]]

    @staticmethod
    def finding(result, rule, subject=None):
        for item in result["findings"]:
            if item["rule"] == rule and (subject is None or subject in item["subject"]):
                return item
        raise AssertionError(f"{rule} / {subject} 항목이 없습니다: {result['findings']}")


class LoadTests(AuditTestBase):
    def test_korean_headers_are_mapped(self):
        path = self.root / "korean.csv"
        path.write_text(
            "계정,성명,사번,부서,상태,시스템,권한,부여일\n"
            "hong.gildong,홍길동,EMP-1,보안팀,재직,AD,AD.DOMAIN.ADMIN,2026-01-02\n",
            encoding="utf-8",
        )
        snapshot = audit.load_snapshot(path, config=self.config)
        info = snapshot.accounts["hong.gildong"]
        self.assertEqual(info.name, "홍길동")
        self.assertEqual(info.employee_id, "EMP-1")
        self.assertEqual(info.department, "보안팀")
        self.assertEqual(info.status_class, "active")
        self.assertEqual(len(info.grants), 1)
        self.assertEqual(info.grants[0].granted_at, "2026-01-02")
        self.assertTrue(info.grants[0].privileged)

    def test_role_is_used_when_entitlement_column_missing(self):
        path = self.root / "roles.csv"
        path.write_text("계정,시스템,역할\nuser1,SAP,SAP.FI.POST\n", encoding="utf-8")
        snapshot = audit.load_snapshot(path, config=self.config)
        self.assertEqual(snapshot.grants[("user1", "sap", "sap.fi.post")].entitlement, "SAP.FI.POST")

    def test_missing_account_column_raises(self):
        path = self.write_csv([["x", "y"]], header=["a", "b"])
        with self.assertRaises(ValueError):
            audit.load_snapshot(path)

    def test_missing_file_raises(self):
        with self.assertRaises(FileNotFoundError):
            audit.load_snapshot(self.root / "nope.csv")

    def test_header_only_snapshot_is_allowed(self):
        path = self.write_csv([])
        snapshot = audit.load_snapshot(path)
        self.assertEqual(snapshot.account_count(), 0)
        self.assertEqual(snapshot.grants, {})

    def test_empty_file_raises(self):
        path = self.root / "empty.csv"
        path.write_text("", encoding="utf-8")
        with self.assertRaises(ValueError):
            audit.load_snapshot(path)

    def test_empty_account_value_raises(self):
        path = self.write_csv([row("", "ERP.AP.REQUEST")])
        with self.assertRaises(ValueError):
            audit.load_snapshot(path)

    def test_comment_and_blank_lines_skipped(self):
        path = self.root / "commented.csv"
        path.write_text(
            "# 내보내기 메모\n\naccount,system,entitlement\nuser1,ERP,ERP.AP.REQUEST\n\n",
            encoding="utf-8",
        )
        snapshot = audit.load_snapshot(path)
        self.assertEqual(len(snapshot.rows), 1)

    def test_account_metadata_first_row_wins_and_grants_grouped(self):
        rows = [
            row("user1", "ERP.AP.REQUEST", name="김가명", employee_id="EMP-9", department="재무팀"),
            row("user1", "DB.CUSTOMER.READ", system="CRM", name="다른이름", department="영업팀"),
        ]
        snapshot = self.snapshot(rows)
        info = snapshot.accounts["user1"]
        self.assertEqual(info.name, "김가명")
        self.assertEqual(info.department, "재무팀")
        self.assertEqual(len(info.grants), 2)
        self.assertEqual(len(snapshot.grants), 2)

    def test_duplicate_grant_rows_collapse(self):
        rows = [row("user1", "ERP.AP.REQUEST"), row("user1", "erp.ap.request")]
        snapshot = self.snapshot(rows)
        self.assertEqual(len(snapshot.grants), 1)
        self.assertEqual(len(snapshot.accounts["user1"].grants), 1)

    def test_status_classification(self):
        cases = {
            "재직": "active",
            "Active": "active",
            "퇴직": "terminated",
            "Resigned": "terminated",
            "휴직": "suspended",
            "disabled": "suspended",
            "알 수 없음": "unknown",
            "": "unknown",
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(audit.classify_status(text), expected)


class RosterTests(AuditTestBase):
    def test_match_by_employee_id(self):
        snapshot = self.snapshot([row("user1", "X.Y", employee_id="EMP-1")])
        roster = self.roster([roster_row("EMP-1", account="other.account")])
        self.assertIsNotNone(roster.match(snapshot.accounts["user1"]))

    def test_match_by_email_when_employee_id_missing(self):
        path = self.root / "with_email.csv"
        path.write_text(
            "account,email,entitlement\nuser1,user1@example.com,ERP.AP.REQUEST\n", encoding="utf-8"
        )
        snapshot = audit.load_snapshot(path)
        roster = self.roster([roster_row("EMP-2", email="user1@example.com")])
        self.assertEqual(roster.match(snapshot.accounts["user1"]).employee_id, "EMP-2")

    def test_termination_date_marks_terminated(self):
        roster = self.roster([roster_row("EMP-1", status="재직", termination_date="2026-12-01")])
        self.assertEqual(roster.entries[0].effective_status(dt.date(2026, 12, 15)), "terminated")

    def test_future_termination_date_stays_active(self):
        roster = self.roster([roster_row("EMP-1", status="재직", termination_date="2027-01-31")])
        self.assertEqual(roster.entries[0].effective_status(dt.date(2026, 12, 15)), "active")

    def test_unparsable_termination_date_ignored(self):
        roster = self.roster([roster_row("EMP-1", status="재직", termination_date="미정")])
        self.assertIsNone(roster.entries[0].termination_date)
        self.assertEqual(roster.entries[0].effective_status(dt.date(2026, 12, 15)), "active")

    def test_roster_requires_key_column(self):
        path = self.write_csv([["a"]], header=["something"])
        with self.assertRaises(ValueError):
            audit.load_roster(path)

    def test_roster_row_without_key_raises(self):
        with self.assertRaises(ValueError):
            self.roster([roster_row("", email="")])


class DiffTests(AuditTestBase):
    def test_new_account_detected(self):
        result = self.diff([row("user1", "ERP.AP.REQUEST")],
                           [row("user1", "ERP.AP.REQUEST"), row("user2", "ERP.AP.REQUEST")])
        finding = self.finding(result, "new_account", "user2")
        self.assertEqual(finding["severity"], "medium")
        self.assertEqual(result["summary"]["new_accounts"], 1)

    def test_removed_account_recorded(self):
        result = self.diff([row("user1", "ERP.AP.REQUEST"), row("gone", "ERP.AP.REQUEST")],
                           [row("user1", "ERP.AP.REQUEST")])
        self.assertEqual(result["summary"]["removed_accounts"], 1)
        self.assertEqual(result["changes"]["removed_accounts"][0]["account"], "gone")
        self.assertNotIn("removed_account", self.rules(result))

    def test_new_grant_grouped_per_account(self):
        result = self.diff(
            [row("user1", "ERP.AP.REQUEST")],
            [row("user1", "ERP.AP.REQUEST"), row("user1", "DB.CUSTOMER.READ", system="CRM")],
        )
        finding = self.finding(result, "new_grant", "user1")
        self.assertEqual(finding["severity"], "low")
        self.assertEqual(len(finding["evidence"]), 1)
        self.assertEqual(result["summary"]["new_grants"], 1)

    def test_revoked_grant_recorded_without_finding(self):
        result = self.diff(
            [row("user1", "ERP.AP.REQUEST"), row("user1", "DB.CUSTOMER.READ")],
            [row("user1", "ERP.AP.REQUEST")],
        )
        self.assertEqual(result["summary"]["revoked_grants"], 1)
        self.assertEqual(result["changes"]["revoked_grants"][0]["entitlement"], "DB.CUSTOMER.READ")
        self.assertEqual(result["findings"], [])

    def test_identical_snapshots_are_quiet(self):
        rows = [row("user1", "ERP.AP.REQUEST")]
        result = self.diff(rows, rows)
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["summary"]["by_severity"], {"high": 0, "medium": 0, "low": 0})

    def test_new_privileged_grant_is_high(self):
        result = self.diff(
            [row("user1", "DB.CUSTOMER.READ")],
            [row("user1", "DB.CUSTOMER.READ"), row("user1", "DB.ADMIN", system="DB")],
        )
        finding = self.finding(result, "new_privileged_grant", "user1")
        self.assertEqual(finding["severity"], "high")
        self.assertIn("DB.ADMIN", finding["evidence"][0])
        self.assertNotIn("new_grant", self.rules(result))

    def test_privileged_pattern_can_be_extended(self):
        config = audit.AuditConfig(
            as_of=self.config.as_of, privileged_patterns=[re.compile("^DB\\.REPORT", re.I)]
        )
        result = self.diff(
            [row("user1", "ERP.AP.REQUEST")],
            [row("user1", "ERP.AP.REQUEST"), row("user1", "DB.REPORT.EXPORT", system="DB")],
            config=config,
        )
        self.assertEqual(self.finding(result, "new_privileged_grant")["severity"], "high")

    def test_new_privileged_role_is_high(self):
        result = self.diff(
            [row("user1", "ERP.AP.REQUEST", role="IT 운영")],
            [row("user1", "ERP.AP.REQUEST", role="IT 관리자")],
        )
        finding = self.finding(result, "new_privileged_role", "user1")
        self.assertEqual(finding["severity"], "high")
        self.assertIn("IT 관리자", finding["evidence"][0])

    def test_non_privileged_role_change_is_quiet(self):
        result = self.diff(
            [row("user1", "ERP.AP.REQUEST", role="재무 담당")],
            [row("user1", "ERP.AP.REQUEST", role="재무 팀장")],
        )
        self.assertEqual(result["findings"], [])

    def test_new_account_and_grant_both_reported(self):
        result = self.diff([], [row("newbie", "ERP.AP.REQUEST")])
        self.assertEqual(set(self.rules(result)), {"new_account", "new_grant"})

    def test_new_account_change_entry_counts_privileges(self):
        result = self.diff([], [row("newbie", "AD.DOMAIN.ADMIN", system="AD")])
        entry = result["changes"]["new_accounts"][0]
        self.assertEqual(entry["privileged_grants"], 1)

    def test_change_limit_truncates_and_flags(self):
        config = audit.AuditConfig(as_of=self.config.as_of, change_limit=1)
        rows = [row(f"user{index}", "ERP.AP.REQUEST") for index in range(3)]
        result = self.diff([], rows, config=config)
        self.assertEqual(len(result["changes"]["new_accounts"]), 1)
        self.assertTrue(result["changes"]["truncated"]["new_accounts"])
        self.assertEqual(result["summary"]["new_accounts"], 3)

    def test_evidence_limit_truncates(self):
        config = audit.AuditConfig(as_of=self.config.as_of, evidence_limit=2)
        rows = [row("user1", f"ERP.AP.GRANT{index}") for index in range(5)]
        result = self.diff([], rows, config=config)
        finding = self.finding(result, "new_privileged_grant", "user1")
        self.assertEqual(finding["evidence"][-1], "… 외 3건")


class RetentionTests(AuditTestBase):
    def test_terminated_roster_account_is_high(self):
        result = self.diff(
            [row("user1", "DB.PAYMENT.WRITE", employee_id="EMP-1")],
            [row("user1", "DB.PAYMENT.WRITE", employee_id="EMP-1")],
            roster_rows=[roster_row("EMP-1", name="가명", status="퇴직", termination_date="2026-11-30")],
        )
        finding = self.finding(result, "retained_terminated_account", "user1")
        self.assertEqual(finding["severity"], "high")
        self.assertIn("인사 원장", finding["evidence"][0])

    def test_suspended_roster_account_is_medium(self):
        result = self.diff(
            [row("user1", "X.Y", employee_id="EMP-1")],
            [row("user1", "X.Y", employee_id="EMP-1")],
            roster_rows=[roster_row("EMP-1", status="휴직")],
        )
        self.assertEqual(self.finding(result, "retained_suspended_account")["severity"], "medium")

    def test_snapshot_status_used_without_roster(self):
        result = self.diff([row("user1", "X.Y", status="퇴직")], [row("user1", "X.Y", status="퇴직")])
        finding = self.finding(result, "retained_terminated_account")
        self.assertIn("스냅샷 상태", finding["evidence"][0])

    def test_status_conflict_is_low(self):
        result = self.diff(
            [row("user1", "X.Y", employee_id="EMP-1", status="퇴직")],
            [row("user1", "X.Y", employee_id="EMP-1", status="퇴직")],
            roster_rows=[roster_row("EMP-1", status="재직")],
        )
        self.assertEqual(self.finding(result, "status_conflict")["severity"], "low")
        self.assertEqual(self.finding(result, "retained_terminated_account")["severity"], "high")

    def test_unmatched_account_is_medium(self):
        result = self.diff(
            [row("svc-1", "X.Y")], [row("svc-1", "X.Y")],
            roster_rows=[roster_row("EMP-1")],
        )
        self.assertEqual(self.finding(result, "unmatched_account")["severity"], "medium")

    def test_no_unmatched_findings_without_roster(self):
        result = self.diff([row("svc-1", "X.Y")], [row("svc-1", "X.Y")])
        self.assertNotIn("unmatched_account", self.rules(result))

    def test_exclude_pattern_hides_findings_but_keeps_counts(self):
        config = audit.AuditConfig(as_of=self.config.as_of, exclude_patterns=[re.compile("^svc-")])
        result = self.diff(
            [row("svc-etl", "X.Y", status="퇴직")],
            [row("svc-etl", "X.Y", status="퇴직")],
            roster_rows=[roster_row("EMP-1")],
            config=config,
        )
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["summary"]["accounts_after"], 1)

    def test_roster_mode_reports_retention(self):
        snapshot = self.snapshot([row("user1", "X.Y", status="퇴직")])
        roster = self.roster([roster_row("EMP-1", status="퇴직")])
        result = audit.analyse_roster(snapshot, roster, self.config)
        self.assertEqual(result["mode"], "roster")
        self.assertIn("retained_terminated_account", self.rules(result))
        self.assertIsNone(result["summary"]["accounts_before"])


class SodTests(AuditTestBase):
    def test_generic_request_approve_same_domain(self):
        result = self.diff(
            [row("user1", "ERP.AP.REQUEST")],
            [row("user1", "ERP.AP.REQUEST"), row("user1", "ERP.AP.APPROVE")],
        )
        finding = self.finding(result, "sod_violation", "user1")
        self.assertEqual(finding["severity"], "high")
        self.assertIn("erp.ap", finding["detail"])

    def test_generic_rule_requires_same_domain(self):
        result = self.diff(
            [], [row("user1", "ERP.AP.REQUEST"), row("user1", "ERP.AR.APPROVE")],
        )
        self.assertNotIn("sod_violation", self.rules(result))

    def test_entitlement_without_separator_is_ignored(self):
        result = self.diff([], [row("user1", "REQUEST"), row("user1", "APPROVE")])
        self.assertNotIn("sod_violation", self.rules(result))

    def test_korean_actions_detected(self):
        result = self.diff([], [row("user1", "ERP.AP.요청"), row("user1", "ERP.AP.승인")])
        self.assertIn("sod_violation", self.rules(result))

    def test_builtin_policy_rule(self):
        config = audit.AuditConfig(as_of=self.config.as_of, sod_rules=list(audit.DEFAULT_SOD_RULES))
        result = self.diff(
            [], [row("user1", "ERP.VENDOR.MASTER"), row("user1", "ERP.PAYMENT.EXECUTE")],
            config=config,
        )
        finding = self.finding(result, "sod_violation")
        self.assertIn("vendor_master_vs_payment", finding["detail"])

    def test_custom_policy_rule(self):
        policy = self.root / "policy.json"
        policy.write_text(json.dumps([
            {"id": "payroll_split", "title": "급여 겸직",
             "left": ["HR.PAYROLL.MASTER"], "right": ["HR.PAYROLL.EXECUTE"]},
        ]), encoding="utf-8")
        config = audit.AuditConfig(
            as_of=self.config.as_of, sod_rules=audit.load_sod_policy(str(policy))
        )
        result = self.diff([], [row("user1", "HR.PAYROLL.MASTER"), row("user1", "HR.PAYROLL.EXECUTE")],
                           config=config)
        self.assertIn("payroll_split", self.finding(result, "sod_violation")["detail"])

    def test_policy_without_hit_is_quiet(self):
        policy = self.root / "policy.json"
        policy.write_text('[{"id": "p1", "left": "A.ONE", "right": "A.TWO"}]', encoding="utf-8")
        config = audit.AuditConfig(
            as_of=self.config.as_of, sod_rules=audit.load_sod_policy(str(policy))
        )
        result = self.diff([], [row("user1", "A.ONE")], config=config)
        self.assertNotIn("sod_violation", self.rules(result))

    def test_generic_can_be_disabled(self):
        config = audit.AuditConfig(as_of=self.config.as_of, generic_sod=False)
        result = self.diff(
            [], [row("user1", "ERP.AP.REQUEST"), row("user1", "ERP.AP.APPROVE")], config=config
        )
        self.assertNotIn("sod_violation", self.rules(result))

    def test_existing_violation_reported_even_when_unchanged(self):
        rows = [row("user1", "ERP.AP.REQUEST"), row("user1", "ERP.AP.APPROVE")]
        result = self.diff(rows, rows)
        self.assertIn("sod_violation", self.rules(result))


class PolicyLoadingTests(AuditTestBase):
    def test_dict_wrapper_accepted(self):
        path = self.root / "policy.json"
        path.write_text('{"rules": [{"id": "x", "left": ["A.B"], "right": "C.D, E.F"}]}',
                        encoding="utf-8")
        rules = audit.load_sod_policy(str(path))
        self.assertEqual(rules[0].id, "x")
        self.assertEqual(rules[0].right, ["C.D", "E.F"])

    def test_missing_sides_raise(self):
        path = self.root / "policy.json"
        path.write_text('[{"id": "x", "left": ["A.B"]}]', encoding="utf-8")
        with self.assertRaises(ValueError):
            audit.load_sod_policy(str(path))

    def test_non_list_raises(self):
        path = self.root / "policy.json"
        path.write_text('{"rules": "nope"}', encoding="utf-8")
        with self.assertRaises(ValueError):
            audit.load_sod_policy(str(path))

    def test_invalid_json_raises(self):
        path = self.root / "policy.json"
        path.write_text("{not json", encoding="utf-8")
        with self.assertRaises(ValueError):
            audit.load_sod_policy(str(path))

    def test_missing_file_raises(self):
        with self.assertRaises(FileNotFoundError):
            audit.load_sod_policy(str(self.root / "nope.json"))


class CliTests(AuditTestBase):
    def _run(self, argv):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = audit.main(argv)
        return code, out.getvalue(), err.getvalue()

    def _base_args(self):
        before = self.write_csv([row("user1", "ERP.AP.REQUEST")], name="before.csv")
        after = self.write_csv(
            [row("user1", "ERP.AP.REQUEST"), row("user1", "DB.ADMIN", system="DB")],
            name="after.csv",
        )
        roster = self.write_roster([roster_row("EMP-1", account="user1")], name="roster.csv")
        return before, after, roster

    def test_markdown_output_and_fail_on(self):
        before, after, roster = self._base_args()
        target = self.root / "report.md"
        code, _, err = self._run([
            "diff", str(before), str(after), "--roster", str(roster),
            "--format", "markdown", "-o", str(target), "--fail-on", "high",
        ])
        self.assertEqual(code, 1)
        text = target.read_text(encoding="utf-8")
        self.assertIn("# 계정·권한 감사 Diff", text)
        self.assertIn("new_privileged_grant", text)
        self.assertIn("결과 저장", err)

    def test_md_alias_and_json_flag(self):
        before, after, roster = self._base_args()
        code, out, _ = self._run(["diff", str(before), str(after), "--roster", str(roster),
                                  "--format", "md"])
        self.assertEqual(code, 0)
        self.assertIn("## 읽는 법", out)
        code, out, _ = self._run(["diff", str(before), str(after), "--roster", str(roster), "--json"])
        result = json.loads(out)
        self.assertEqual(result["schema"], audit.SCHEMA)
        self.assertEqual(result["mode"], "diff")

    def test_quiet_case_exits_zero(self):
        rows = [row("user1", "ERP.AP.REQUEST")]
        path = self.write_csv(rows)
        code, out, _ = self._run(["diff", str(path), str(path)])
        self.assertEqual(code, 0)
        self.assertIn("확인 항목 0건", out)

    def test_roster_subcommand(self):
        path = self.write_csv([row("user1", "X.Y", status="퇴직")])
        roster = self.write_roster([roster_row("EMP-1", status="퇴직")])
        target = self.root / "roster.md"
        code, _, _ = self._run(["roster", str(path), "--roster", str(roster), "-o", str(target),
                                "--format", "markdown", "--fail-on", "high"])
        self.assertEqual(code, 1)
        self.assertIn("퇴직자 계정", target.read_text(encoding="utf-8"))

    def test_roster_subcommand_requires_roster_argument(self):
        path = self.write_csv([row("user1", "X.Y")])
        with self.assertRaises(SystemExit):
            self._run(["roster", str(path)])

    def test_missing_file_exits_two(self):
        path = self.write_csv([row("user1", "X.Y")])
        code, _, err = self._run(["diff", str(self.root / "nope.csv"), str(path)])
        self.assertEqual(code, 2)
        self.assertIn("오류", err)

    def test_fail_on_change(self):
        before, after, roster = self._base_args()
        code, _, _ = self._run(["diff", str(before), str(after), "--roster", str(roster),
                                "--fail-on-change"])
        self.assertEqual(code, 1)
        code, _, _ = self._run(["diff", str(before), str(before), "--roster", str(roster),
                                "--fail-on-change"])
        self.assertEqual(code, 0)

    def test_invalid_as_of_exits_two(self):
        before, after, roster = self._base_args()
        code, _, err = self._run(["diff", str(before), str(after), "--roster", str(roster),
                                  "--as-of", "어제"])
        self.assertEqual(code, 2)
        self.assertIn("--as-of", err)

    def test_as_of_changes_termination_judgement(self):
        snapshot = [row("user1", "X.Y", employee_id="EMP-1")]
        path = self.write_csv(snapshot)
        roster = self.write_roster([roster_row("EMP-1", status="재직", termination_date="2027-01-31")])
        code, out, _ = self._run(["roster", str(path), "--roster", str(roster), "--as-of",
                                  "2027-02-01", "--json"])
        self.assertEqual(code, 0)
        result = json.loads(out)
        self.assertIn("retained_terminated_account", [item["rule"] for item in result["findings"]])

    def test_exclude_account_and_sod_policy_options(self):
        before, after, roster = self._base_args()
        policy = self.root / "policy.json"
        policy.write_text('[{"id": "p1", "left": ["DB.ADMIN"], "right": ["DB.ADMIN"]}]',
                          encoding="utf-8")
        code, out, _ = self._run([
            "diff", str(before), str(after), "--roster", str(roster),
            "--exclude-account", "^svc-", "--sod-policy", str(policy),
            "--no-default-sod", "--no-generic-sod", "--format", "json",
        ])
        self.assertEqual(code, 0)
        result = json.loads(out)
        self.assertEqual(result["config"]["exclude_patterns"], ["^svc-"])
        self.assertEqual([rule["id"] for rule in result["config"]["sod_rules"]], ["p1"])


class MarkdownTests(AuditTestBase):
    def test_empty_result_text(self):
        rows = [row("user1", "ERP.AP.REQUEST")]
        result = self.diff(rows, rows)
        text = audit.to_markdown(result)
        self.assertIn("_두 시점 사이에 새로 생긴 계정·권한도", text)
        self.assertIn("## 변경 목록", text)

    def test_console_mentions_severity_counts(self):
        result = self.diff([], [row("user1", "AD.DOMAIN.ADMIN", system="AD")])
        text = audit.format_console(result)
        self.assertIn("high 1", text)
        self.assertIn("new_privileged_grant", text)

    def test_markdown_lists_truncated_change_note(self):
        config = audit.AuditConfig(as_of=self.config.as_of, change_limit=1)
        result = self.diff([], [row("a", "X.Y"), row("b", "X.Y")], config=config)
        text = audit.to_markdown(result)
        self.assertIn("앞 1건만 표시", text)


if __name__ == "__main__":
    unittest.main()

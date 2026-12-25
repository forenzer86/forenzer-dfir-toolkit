import csv
import datetime as dt
import io
import ipaddress
import json
import re
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path

from forenzer_dfir import cloud_iam_audit as ca

UTC = dt.timezone.utc
AS_OF = dt.datetime(2026, 12, 25, tzinfo=UTC)

CRED_FIELDS = [
    "user", "arn", "user_creation_time", "password_enabled", "password_last_used",
    "password_last_changed", "password_next_rotation", "mfa_active",
    "access_key_1_active", "access_key_1_last_rotated", "access_key_1_last_used_date",
    "access_key_1_last_used_region", "access_key_1_last_used_service",
    "access_key_2_active", "access_key_2_last_rotated", "access_key_2_last_used_date",
    "access_key_2_last_used_region", "access_key_2_last_used_service",
]


def cred_row(user, **overrides):
    row = {name: "" for name in CRED_FIELDS}
    arn = (
        "arn:aws:iam::111122223333:root"
        if user == "<root_account>"
        else f"arn:aws:iam::111122223333:user/{user}"
    )
    row.update({
        "user": user,
        "arn": arn,
        "user_creation_time": "2025-01-01T00:00:00+00:00",
        "password_enabled": "true",
        "password_last_used": "N/A",
        "password_last_changed": "N/A",
        "password_next_rotation": "N/A",
        "mfa_active": "false",
        "access_key_1_active": "false",
        "access_key_1_last_rotated": "N/A",
        "access_key_1_last_used_date": "N/A",
        "access_key_1_last_used_region": "",
        "access_key_1_last_used_service": "",
        "access_key_2_active": "false",
        "access_key_2_last_rotated": "N/A",
        "access_key_2_last_used_date": "N/A",
        "access_key_2_last_used_region": "",
        "access_key_2_last_used_service": "",
    })
    row.update(overrides)
    return row


def cred_csv(*rows):
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=CRED_FIELDS, lineterminator="\n")
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    return out.getvalue()


def policy_document(*statements, version="2012-10-17"):
    return {"Version": version, "Statement": list(statements)}


def sg_group(group_id="sg-111", group_name="test-sg", permissions=None):
    return {
        "GroupId": group_id,
        "GroupName": group_name,
        "VpcId": "vpc-0abc1234",
        "IpPermissions": permissions if permissions is not None else [],
    }


def sg_permission(protocol="tcp", from_port=22, to_port=22, cidr="0.0.0.0/0", **extra):
    permission = {
        "IpProtocol": protocol,
        "FromPort": from_port,
        "ToPort": to_port,
        "IpRanges": [{"CidrIp": cidr}],
    }
    permission.update(extra)
    return permission


class CloudTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.config = ca.CloudIamConfig(key_age_days=90, as_of=AS_OF)

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, text, name="input.json"):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def write_json(self, data, name="input.json"):
        return self.write(json.dumps(data, ensure_ascii=False), name=name)

    def analyze_paths(self, paths, config=None, fmt="auto"):
        inputs = ca.load_inputs(paths, fmt=fmt)
        return ca.analyze(inputs, config or self.config)

    @staticmethod
    def rules(result):
        return [item["rule"] for item in result["findings"]]

    @staticmethod
    def finding(result, rule, **matches):
        for item in result["findings"]:
            if item["rule"] != rule:
                continue
            if all(item.get(key) == value for key, value in matches.items()):
                return item
        raise AssertionError(f"{rule} / {matches} 항목이 없습니다: {result['findings']}")

    @staticmethod
    def findings_named(result, rule):
        return [item for item in result["findings"] if item["rule"] == rule]

    @staticmethod
    def warnings_named(result, code):
        return [item for item in result["warnings"] if item.get("code") == code]


# --------------------------------------------------------------------------
# 헬퍼·판별
# --------------------------------------------------------------------------


class HelperTests(unittest.TestCase):
    def test_parse_bool(self):
        for value in (True, "true", "TRUE", "1", "yes", "Active", "enabled"):
            self.assertIs(ca._parse_bool(value), True, msg=value)
        for value in (False, "false", "0", "no", "Inactive", "disabled"):
            self.assertIs(ca._parse_bool(value), False, msg=value)
        for value in (None, "", "maybe", "N/A"):
            self.assertIsNone(ca._parse_bool(value))

    def test_parse_date(self):
        self.assertEqual(ca._parse_date("2026-06-01T00:00:00+00:00"), dt.datetime(2026, 6, 1, tzinfo=UTC))
        self.assertEqual(ca._parse_date("2026-06-01T09:00:00+09:00"), dt.datetime(2026, 6, 1, 0, 0, tzinfo=UTC))
        self.assertEqual(ca._parse_date("2026-06-01"), dt.datetime(2026, 6, 1, tzinfo=UTC))
        self.assertEqual(ca._parse_date(0), dt.datetime(1970, 1, 1, tzinfo=UTC))
        for value in (None, "", "N/A", "not_supported", "garbage", True):
            self.assertIsNone(ca._parse_date(value), msg=value)

    def test_parse_policy_document(self):
        doc = {"Version": "2012-10-17", "Statement": []}
        self.assertEqual(ca.parse_policy_document(doc), doc)
        self.assertEqual(ca.parse_policy_document(json.dumps(doc)), doc)
        self.assertEqual(ca.parse_policy_document("%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%5B%5D%7D"), doc)
        self.assertIsNone(ca.parse_policy_document("not json"))
        self.assertIsNone(ca.parse_policy_document("[]"))
        self.assertIsNone(ca.parse_policy_document(None))

    def test_as_port(self):
        self.assertEqual(ca._as_port(22), 22)
        self.assertEqual(ca._as_port("443"), 443)
        self.assertEqual(ca._as_port(22.0), 22)
        self.assertIsNone(ca._as_port(22.5))
        self.assertIsNone(ca._as_port("all"))
        self.assertIsNone(ca._as_port("abc"))
        self.assertIsNone(ca._as_port(True))
        self.assertIsNone(ca._as_port(None))

    def test_is_root_credential(self):
        self.assertTrue(ca._is_root_credential("<root_account>", ""))
        self.assertTrue(ca._is_root_credential("root", ""))
        self.assertTrue(ca._is_root_credential("x", "arn:aws:iam::111122223333:root"))
        self.assertFalse(ca._is_root_credential("alice", "arn:aws:iam::111122223333:user/alice"))

    def test_is_admin_policy_name(self):
        self.assertTrue(ca._is_admin_policy_name("AdministratorAccess"))
        self.assertTrue(ca._is_admin_policy_name("arn:aws:iam::aws:policy/AdministratorAccess"))
        self.assertFalse(ca._is_admin_policy_name("PowerUserAccess"))
        self.assertFalse(ca._is_admin_policy_name(""))

    def test_classify_deny_and_invalid(self):
        self.assertIsNone(ca.classify_statement({"Effect": "Deny", "Action": "*", "Resource": "*"}))
        self.assertIsNone(ca.classify_statement({"Effect": "Allow"}))
        self.assertIsNone(ca.classify_statement("not a statement"))

    def test_evidence_line_keeps_false_and_zero(self):
        line = ca._evidence_line({"mfa_active": False, "from_port": 0, "empty": "", "none": None, "cidr": "0.0.0.0/0"})
        self.assertIn("mfa_active=false", line)
        self.assertIn("from_port=0", line)
        self.assertNotIn("empty=", line)
        self.assertNotIn("none=", line)
        self.assertEqual(ca._evidence_line({}), "-")

    def test_detect_json_kind(self):
        self.assertEqual(ca.detect_json_kind({"bindings": []}), "gcp_iam")
        self.assertEqual(ca.detect_json_kind({"resources": [{"resource": "projects/x", "bindings": []}]}), "gcp_iam")
        self.assertEqual(ca.detect_json_kind({"policy": {"bindings": []}, "resource": "projects/x"}), "gcp_iam")
        self.assertEqual(ca.detect_json_kind({"SecurityGroups": []}), "aws_security_groups")
        self.assertEqual(ca.detect_json_kind({"security_groups": []}), "aws_security_groups")
        self.assertEqual(ca.detect_json_kind({"group_id": "sg-1", "rules": []}), "aws_security_groups")
        self.assertEqual(ca.detect_json_kind({"UserDetailList": []}), "aws_authorization_details")
        self.assertEqual(ca.detect_json_kind({"users": [{"user_name": "a", "attached_policies": []}]}), "aws_policy_report")
        self.assertEqual(ca.detect_json_kind({"users": [{"user": "a", "mfa_active": False}]}), "aws_credentials_json")
        self.assertEqual(ca.detect_json_kind({"Statement": []}), "aws_policy_document")
        self.assertEqual(ca.detect_json_kind({"CredentialReport": []}), "aws_credentials_json")
        self.assertEqual(ca.detect_json_kind({"mfa": {"user:a@example.com": False}}), "gcp_mfa")
        self.assertEqual(ca.detect_json_kind([{"role": "roles/owner", "members": []}]), "gcp_iam")
        self.assertEqual(ca.detect_json_kind([{"IpPermissions": []}]), "aws_security_groups")
        self.assertEqual(ca.detect_json_kind([{"Statement": []}]), "aws_policy_document")
        self.assertEqual(
            ca.detect_json_kind([{"user": "a", "password_enabled": True, "mfa_active": False}]),
            "aws_credentials_json",
        )
        self.assertEqual(
            ca.detect_json_kind([{"user_name": "a", "attached_policies": ["AdministratorAccess"]}]),
            "aws_policy_report",
        )
        self.assertIsNone(ca.detect_json_kind({"foo": "bar"}))
        self.assertIsNone(ca.detect_json_kind([]))
        self.assertIsNone(ca.detect_json_kind([1, 2, 3]))


# --------------------------------------------------------------------------
# 자격증명 리포트
# --------------------------------------------------------------------------


class CredentialTests(CloudTestBase):
    def test_root_flags(self):
        path = self.write(cred_csv(cred_row(
            "<root_account>",
            mfa_active="false",
            access_key_1_active="true",
            access_key_1_last_rotated="2024-03-15T00:00:00+00:00",
        )), "creds.csv")
        result = self.analyze_paths(path)
        self.assertEqual(
            set(self.rules(result)),
            {"root_mfa_disabled", "root_access_key_active"},
        )
        for item in result["findings"]:
            self.assertEqual(item["severity"], "CRITICAL")
            self.assertEqual(item["subject"], "user:<root_account>")
        self.assertEqual(result["source"]["kinds"], {"aws_credentials_csv": 1})

    def test_root_with_mfa_and_no_active_key_no_finding(self):
        path = self.write(cred_csv(cred_row(
            "<root_account>", mfa_active="true", password_enabled="not_supported",
        )), "creds.csv")
        result = self.analyze_paths(path)
        self.assertEqual(result["findings"], [])

    def test_old_key_threshold_boundary(self):
        # 2026-12-25 기준 90일 전은 2026-09-26, 89일 전은 2026-09-27
        at_threshold = self.write(cred_csv(cred_row(
            "alice", access_key_1_active="true",
            access_key_1_last_rotated="2026-09-26T00:00:00+00:00",
            access_key_1_last_used_date="2026-12-01T00:00:00+00:00",
        )), "at.csv")
        result = self.analyze_paths(at_threshold)
        old = self.finding(result, "access_key_old")
        self.assertEqual(old["severity"], "HIGH")
        self.assertEqual(old["evidence"][0]["age_days"], 90.0)

        below_threshold = self.write(cred_csv(cred_row(
            "alice", access_key_1_active="true",
            access_key_1_last_rotated="2026-09-27T00:00:00+00:00",
            access_key_1_last_used_date="2026-12-01T00:00:00+00:00",
        )), "below.csv")
        result = self.analyze_paths(below_threshold)
        self.assertNotIn("access_key_old", self.rules(result))

    def test_custom_key_age_days(self):
        path = self.write(cred_csv(cred_row(
            "alice", access_key_1_active="true",
            access_key_1_last_rotated="2026-11-01T00:00:00+00:00",
            access_key_1_last_used_date="2026-12-20T00:00:00+00:00",
        )), "creds.csv")
        default_result = self.analyze_paths(path)
        self.assertEqual(default_result["findings"], [])
        strict = ca.CloudIamConfig(key_age_days=30, as_of=AS_OF)
        result = self.analyze_paths(path, config=strict)
        self.assertIn("access_key_old", self.rules(result))
        self.assertEqual(result["config"]["key_age_days"], 30.0)

        loose = ca.CloudIamConfig(key_age_days=60, as_of=AS_OF)
        self.assertNotIn("access_key_old", self.rules(self.analyze_paths(path, config=loose)))

    def test_unused_previously_used_is_medium(self):
        path = self.write(cred_csv(cred_row(
            "alice", access_key_1_active="true",
            access_key_1_last_rotated="2026-12-10T00:00:00+00:00",
            access_key_1_last_used_date="2026-09-01T00:00:00+00:00",
        )), "creds.csv")
        result = self.analyze_paths(path)
        unused = self.finding(result, "access_key_unused")
        self.assertEqual(unused["severity"], "MEDIUM")
        self.assertFalse(unused["evidence"][0]["never_used"])
        self.assertEqual(unused["evidence"][0]["unused_days"], 115.0)

    def test_never_used_key_is_high_and_also_old(self):
        path = self.write(cred_csv(cred_row(
            "carol", access_key_1_active="true",
            access_key_1_last_rotated="2026-01-15T00:00:00+00:00",
            access_key_1_last_used_date="N/A",
        )), "creds.csv")
        result = self.analyze_paths(path)
        unused = self.finding(result, "access_key_unused")
        self.assertEqual(unused["severity"], "HIGH")
        self.assertTrue(unused["evidence"][0]["never_used"])
        self.assertEqual(unused["evidence"][0]["unused_days"], 344.0)
        self.assertIn("access_key_old", self.rules(result))

    def test_never_used_recent_key_no_finding(self):
        path = self.write(cred_csv(cred_row(
            "carol", access_key_1_active="true",
            access_key_1_last_rotated="2026-12-01T00:00:00+00:00",
            access_key_1_last_used_date="N/A",
        )), "creds.csv")
        self.assertEqual(self.analyze_paths(path)["findings"], [])

    def test_inactive_key_ignored(self):
        path = self.write(cred_csv(cred_row(
            "alice", access_key_1_active="false",
            access_key_1_last_rotated="2020-01-01T00:00:00+00:00",
            access_key_1_last_used_date="2020-01-02T00:00:00+00:00",
        )), "creds.csv")
        self.assertEqual(self.analyze_paths(path)["findings"], [])

    def test_second_key_checked(self):
        path = self.write(cred_csv(cred_row(
            "alice", access_key_2_active="true",
            access_key_2_last_rotated="2026-01-01T00:00:00+00:00",
            access_key_2_last_used_date="2026-12-20T00:00:00+00:00",
        )), "creds.csv")
        result = self.analyze_paths(path)
        old = self.finding(result, "access_key_old")
        self.assertEqual(old["evidence"][0]["slot"], "access_key_2")

    def test_future_date_warning_without_finding(self):
        path = self.write(cred_csv(cred_row(
            "alice", access_key_1_active="true",
            access_key_1_last_rotated="2027-01-01T00:00:00+00:00",
            access_key_1_last_used_date="2027-01-01T00:00:00+00:00",
        )), "creds.csv")
        result = self.analyze_paths(path)
        self.assertEqual(result["findings"], [])
        self.assertTrue(self.warnings_named(result, "date_in_future"))

    def test_missing_dates_warning(self):
        path = self.write(cred_csv(cred_row(
            "alice", access_key_1_active="true",
            access_key_1_last_rotated="N/A", access_key_1_last_used_date="N/A",
        )), "creds.csv")
        result = self.analyze_paths(path)
        self.assertEqual(result["findings"], [])
        self.assertTrue(self.warnings_named(result, "access_key_date_missing"))

    def test_malformed_date_warning(self):
        path = self.write(cred_csv(cred_row(
            "alice", access_key_1_active="true",
            access_key_1_last_rotated="not-a-date", access_key_1_last_used_date="2026-12-01T00:00:00+00:00",
        )), "creds.csv")
        result = self.analyze_paths(path)
        self.assertEqual(result["findings"], [])
        self.assertTrue(self.warnings_named(result, "invalid_date"))

    def test_status_unknown_warning(self):
        path = self.write(cred_csv(cred_row(
            "alice", access_key_1_active="maybe",
            access_key_1_last_rotated="2025-01-01T00:00:00+00:00",
        )), "creds.csv")
        result = self.analyze_paths(path)
        self.assertEqual(result["findings"], [])
        self.assertTrue(self.warnings_named(result, "access_key_status_unknown"))

    def test_json_credential_report_and_simplified_access_keys(self):
        data = {
            "users": [
                {
                    "user_name": "alice",
                    "arn": "arn:aws:iam::111122223333:user/alice",
                    "password_enabled": True,
                    "mfa_active": True,
                    "access_keys": [
                        {"slot": "primary", "active": True,
                         "last_rotated": "2026-01-01T00:00:00Z",
                         "last_used": "2026-12-20T00:00:00Z"},
                        {"slot": "backup", "status": "Inactive",
                         "last_rotated": "2020-01-01T00:00:00Z"},
                    ],
                },
            ],
        }
        path = self.write_json(data, "creds.json")
        result = self.analyze_paths(path)
        self.assertEqual(result["source"]["kinds"], {"aws_credentials_json": 1})
        old = self.finding(result, "access_key_old")
        self.assertEqual(old["evidence"][0]["slot"], "primary")
        self.assertEqual(len(self.findings_named(result, "access_key_old")), 1)

    def test_json_credential_report_list(self):
        data = [{"user": "bob", "mfa_active": True, "password_enabled": True}]
        path = self.write_json(data, "creds.json")
        result = self.analyze_paths(path)
        self.assertEqual(result["source"]["users"], 1)
        self.assertEqual(result["findings"], [])

    def test_invalid_csv_header_error(self):
        path = self.write("name,value\nalice,1\n", "bad.csv")
        with self.assertRaises(ValueError):
            ca.load_inputs(path)

    def test_empty_csv_error(self):
        path = self.write("  \n", "empty.csv")
        with self.assertRaises(ValueError):
            ca.load_inputs(path)

    def test_duplicate_credential_warning(self):
        path = self.write(cred_csv(
            cred_row("alice", mfa_active="true"),
            cred_row("alice", mfa_active="false"),
        ), "creds.csv")
        result = self.analyze_paths(path)
        self.assertEqual(result["source"]["users"], 1)
        self.assertTrue(self.warnings_named(result, "credential_duplicate"))
        # 마지막 값(mfa false)이 남는다
        self.assertIs(result["findings"], result["findings"])
        self.assertEqual(result["findings"], [])

    def test_config_validation(self):
        with self.assertRaises(ValueError):
            ca.CloudIamConfig(key_age_days=0)
        with self.assertRaises(ValueError):
            ca.CloudIamConfig(key_age_days=-5)
        with self.assertRaises(ValueError):
            ca.CloudIamConfig(key_age_days=float("nan"))
        with self.assertRaises(ValueError):
            ca.CloudIamConfig(key_age_days=float("inf"))


# --------------------------------------------------------------------------
# 정책 문 분석·리포트 로딩
# --------------------------------------------------------------------------


class PolicyStatementTests(CloudTestBase):
    def _analyze_doc(self, *statements, name="policy.json", config=None):
        path = self.write_json(policy_document(*statements), name)
        return self.analyze_paths(path, config=config)

    def test_wildcard_admin_critical(self):
        result = self._analyze_doc({"Effect": "Allow", "Action": "*", "Resource": "*"})
        item = self.finding(result, "policy_wildcard_admin")
        self.assertEqual(item["severity"], "CRITICAL")
        self.assertEqual(item["subject"], "policy:policy")
        self.assertEqual(item["evidence"][0]["statement_index"], 1)

    def test_condition_downgrades_one_level(self):
        result = self._analyze_doc({
            "Effect": "Allow", "Action": "*", "Resource": "*",
            "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
        })
        item = self.finding(result, "policy_wildcard_admin")
        self.assertEqual(item["severity"], "HIGH")
        self.assertTrue(item["evidence"][0]["has_condition"])
        self.assertIn("condition", item["evidence"][0])
        self.assertIn("Condition", item["detail"])

    def test_wildcard_action_specific_resource(self):
        result = self._analyze_doc({
            "Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::example-bucket/*",
        })
        item = self.finding(result, "policy_wildcard_action")
        self.assertEqual(item["severity"], "HIGH")

    def test_sensitive_service_wildcard(self):
        result = self._analyze_doc({"Effect": "Allow", "Action": "iam:*", "Resource": "*"})
        item = self.finding(result, "policy_sensitive_service_wildcard")
        self.assertEqual(item["severity"], "CRITICAL")
        result2 = self._analyze_doc(
            {"Effect": "Allow", "Action": "iam:*", "Resource": "arn:aws:iam::111122223333:user/*"},
            name="p2.json",
        )
        self.assertEqual(
            self.finding(result2, "policy_sensitive_service_wildcard")["severity"], "HIGH"
        )

    def test_non_sensitive_service_wildcard(self):
        result = self._analyze_doc({
            "Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::example-bucket/*",
        })
        item = self.finding(result, "policy_service_wildcard")
        self.assertEqual(item["severity"], "MEDIUM")
        result2 = self._analyze_doc(
            {"Effect": "Allow", "Action": "s3:*", "Resource": "*"}, name="p2.json"
        )
        self.assertEqual(
            self.finding(result2, "policy_service_wildcard")["severity"], "HIGH"
        )

    def test_sensitive_service_wildcard_with_condition_downgraded(self):
        result = self._analyze_doc({
            "Effect": "Allow", "Action": "iam:*", "Resource": "*",
            "Condition": {"StringEquals": {"aws:RequestedRegion": "ap-northeast-2"}},
        })
        item = self.finding(result, "policy_sensitive_service_wildcard")
        self.assertEqual(item["severity"], "HIGH")

    def test_assume_role_wildcard(self):
        result = self._analyze_doc({"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "*"})
        item = self.finding(result, "policy_assume_role_wildcard")
        self.assertEqual(item["severity"], "HIGH")

    def test_assume_role_specific_resource_no_finding(self):
        result = self._analyze_doc({
            "Effect": "Allow", "Action": "sts:AssumeRole",
            "Resource": "arn:aws:iam::111122223333:role/example-role",
        })
        self.assertEqual(result["findings"], [])

    def test_privilege_escalation_action_wildcard(self):
        result = self._analyze_doc({"Effect": "Allow", "Action": ["iam:PassRole", "iam:AttachUserPolicy"], "Resource": "*"})
        item = self.finding(result, "policy_privilege_escalation_wildcard")
        self.assertEqual(item["severity"], "HIGH")
        self.assertEqual(len(item["evidence"][0]["actions"]), 2)

    def test_wildcard_resource_medium(self):
        result = self._analyze_doc({
            "Effect": "Allow", "Action": ["s3:GetObject", "ec2:DescribeInstances"], "Resource": "*",
        })
        item = self.finding(result, "policy_wildcard_resource")
        self.assertEqual(item["severity"], "MEDIUM")

    def test_wildcard_resource_with_condition_low(self):
        result = self._analyze_doc({
            "Effect": "Allow", "Action": "s3:GetObject", "Resource": "*",
            "Condition": {"Bool": {"aws:SecureTransport": "true"}},
        })
        item = self.finding(result, "policy_wildcard_resource")
        self.assertEqual(item["severity"], "LOW")

    def test_deny_statement_ignored(self):
        result = self._analyze_doc({"Effect": "Deny", "Action": "*", "Resource": "*"})
        self.assertEqual(result["findings"], [])

    def test_not_action_allow(self):
        result = self._analyze_doc({
            "Effect": "Allow", "NotAction": ["iam:*", "organizations:*"], "Resource": "*",
        })
        item = self.finding(result, "policy_not_action_allow")
        self.assertEqual(item["severity"], "HIGH")
        self.assertEqual(item["evidence"][0]["actions"], ["iam:*", "organizations:*"])

    def test_not_resource_treated_as_all(self):
        result = self._analyze_doc({
            "Effect": "Allow", "Action": "*",
            "NotResource": "arn:aws:s3:::example-bucket/*",
        })
        item = self.finding(result, "policy_wildcard_admin")
        self.assertEqual(item["severity"], "CRITICAL")
        self.assertTrue(item["evidence"][0]["resources"])

    def test_specific_policy_no_finding(self):
        result = self._analyze_doc({
            "Effect": "Allow", "Action": ["s3:GetObject"],
            "Resource": "arn:aws:s3:::example-docs/*",
        })
        self.assertEqual(result["findings"], [])

    def test_statement_as_single_dict(self):
        path = self.write_json({
            "Version": "2012-10-17",
            "Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"},
        })
        result = self.analyze_paths(path)
        self.assertIn("policy_wildcard_admin", self.rules(result))

    def test_invalid_statements_warnings(self):
        path = self.write_json({
            "Statement": [
                "not-a-dict",
                {"Effect": "Maybe", "Action": "s3:*", "Resource": "*"},
                {"Effect": "Allow", "Resource": "*"},
                {"Effect": "Allow", "Action": {"bad": "shape"}, "Resource": "*"},
            ],
        }, "weird.json")
        result = self.analyze_paths(path)
        self.assertTrue(self.warnings_named(result, "statement_invalid"))
        self.assertTrue(self.warnings_named(result, "policy_effect_unknown"))
        self.assertTrue(self.warnings_named(result, "statement_without_action"))
        self.assertEqual(result["findings"], [])

    def test_missing_statement_warning(self):
        path = self.write_json({"Version": "2012-10-17"}, "nostmt.json")
        # Statement가 없으면 정책 문서로 판별되지 않아 명시적 입력이면 오류
        with self.assertRaises(ValueError):
            ca.load_inputs(path)
        # 손으로 만든 PolicyRef로는 경고만 남는다
        inputs = ca.AuditInputs()
        ref = ca.PolicyRef("broken", {"Version": "2012-10-17"}, kind="standalone", source="manual")
        findings = ca._policy_ref_findings("policy:broken", "policy", "", ref, inputs)
        self.assertEqual(findings, [])
        self.assertTrue(inputs.warnings)

    def test_url_encoded_policy_document(self):
        encoded = (
            "%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%5B%7B%22Effect%22%3A"
            "%22Allow%22%2C%22Action%22%3A%22%2A%22%2C%22Resource%22%3A%22%2A%22%7D%5D%7D"
        )
        data = {
            "users": [{
                "user_name": "alice",
                "attached_policies": ["AdministratorAccess"],
                "inline_policies": [{"policy_name": "InlineAdmin", "policy_document": encoded}],
                "mfa_active": True,
            }],
            "policies": [],
        }
        path = self.write_json(data, "report.json")
        result = self.analyze_paths(path)
        item = self.finding(result, "policy_wildcard_admin", subject="user:alice")
        self.assertEqual(item["severity"], "CRITICAL")


class PolicyReportLoadingTests(CloudTestBase):
    def test_authorization_details_default_version_and_admin_flow(self):
        data = {
            "UserDetailList": [
                {
                    "UserName": "alice",
                    "Arn": "arn:aws:iam::111122223333:user/alice",
                    "Groups": [{"GroupName": "Administrators"}],
                    "AttachedManagedPolicies": [],
                    "UserPolicyList": [],
                },
                {
                    "UserName": "bob",
                    "Arn": "arn:aws:iam::111122223333:user/bob",
                    "Groups": [],
                    "AttachedManagedPolicies": [
                        {"PolicyName": "OpsReadOnly", "PolicyArn": "arn:aws:iam::111122223333:policy/OpsReadOnly"}
                    ],
                    "UserPolicyList": [],
                },
            ],
            "GroupDetailList": [{
                "GroupName": "Administrators",
                "AttachedManagedPolicies": [
                    {"PolicyName": "AdministratorAccess", "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}
                ],
                "GroupPolicyList": [],
            }],
            "RoleDetailList": [{
                "RoleName": "deployer",
                "Arn": "arn:aws:iam::111122223333:role/deployer",
                "AttachedManagedPolicies": [{"PolicyName": "DeployPolicy"}],
                "RolePolicyList": [],
            }],
            "Policies": [
                {
                    "PolicyName": "OpsReadOnly",
                    "PolicyVersionList": [
                        {"VersionId": "v1", "IsDefaultVersion": False,
                         "Document": policy_document({"Effect": "Allow", "Action": "ec2:DescribeInstances",
                                                      "Resource": "arn:aws:ec2:::instance/*"})},
                        {"VersionId": "v2", "IsDefaultVersion": True,
                         "Document": policy_document({"Effect": "Allow", "Action": "s3:GetObject",
                                                      "Resource": "*"})},
                    ],
                },
                {
                    "PolicyName": "DeployPolicy",
                    "PolicyVersionList": [
                        {"VersionId": "v1", "IsDefaultVersion": True,
                         "Document": policy_document({"Effect": "Allow", "Action": "iam:*", "Resource": "*"})},
                    ],
                },
            ],
        }
        creds = self.write(cred_csv(
            cred_row("alice", mfa_active="false"),
            cred_row("bob", mfa_active="true"),
        ), "creds.csv")
        report = self.write_json(data, "authz.json")
        result = self.analyze_paths([creds, report])
        self.assertEqual(result["source"]["kinds"], {
            "aws_credentials_csv": 1,
            "aws_authorization_details": 1,
        })
        self.assertEqual(result["source"]["policies"], 2)
        self.assertEqual(result["source"]["principals"], 4)

        admin = self.finding(result, "admin_without_mfa", subject="user:alice")
        self.assertEqual(admin["severity"], "CRITICAL")
        self.assertEqual(admin["evidence"][0]["via"], "group:Administrators")
        self.assertEqual(admin["evidence"][0]["mfa_active"], False)

        group_admin = self.finding(result, "admin_privilege_granted", subject="group:Administrators")
        self.assertEqual(group_admin["severity"], "MEDIUM")

        wildcard = self.finding(result, "policy_wildcard_resource", subject="user:bob")
        self.assertEqual(wildcard["severity"], "MEDIUM")
        self.assertEqual(wildcard["evidence"][0]["actions"], ["s3:getobject"])

        deploy = self.finding(result, "policy_sensitive_service_wildcard", subject="role:deployer")
        self.assertEqual(deploy["severity"], "CRITICAL")
        # AWS 관리형 정책(AdministratorAccess)은 문서가 없어도 경고하지 않는다
        self.assertFalse(self.warnings_named(result, "policy_document_missing"))

    def test_missing_policy_document_warning(self):
        data = {
            "users": [{
                "user_name": "bob",
                "attached_policies": ["MissingCustomPolicy"],
                "mfa_active": True,
            }],
            "policies": [],
        }
        path = self.write_json(data, "report.json")
        result = self.analyze_paths(path)
        self.assertTrue(self.warnings_named(result, "policy_document_missing"))

    def test_simplified_report_embedded_credentials_and_admin_mfa_variants(self):
        data = {
            "users": [
                {"user_name": "noMfaAdmin", "attached_policies": ["AdministratorAccess"], "mfa_active": False},
                {"user_name": "withMfaAdmin", "attached_policies": ["AdministratorAccess"], "mfa_active": True},
                {"user_name": "unknownAdmin", "attached_policies": ["AdministratorAccess"]},
            ],
            "roles": [{"role_name": "admin-role", "attached_policies": ["AdministratorAccess"]}],
            "groups": [{"group_name": "admin-group", "attached_policies": ["AdministratorAccess"]}],
            "policies": [],
        }
        path = self.write_json(data, "report.json")
        result = self.analyze_paths(path)
        # mfa_active 필드가 있는 두 사용자만 자격증명 레코드로 등록된다
        self.assertEqual(result["source"]["users"], 2)
        self.assertEqual(result["source"]["principals"], 5)
        crit = self.finding(result, "admin_without_mfa", subject="user:noMfaAdmin")
        self.assertEqual(crit["severity"], "CRITICAL")
        high = self.finding(result, "admin_privilege_granted", subject="user:withMfaAdmin")
        self.assertEqual(high["severity"], "HIGH")
        unknown = self.finding(result, "admin_mfa_unknown", subject="user:unknownAdmin")
        self.assertEqual(unknown["severity"], "MEDIUM")
        self.assertTrue(self.warnings_named(result, "admin_mfa_unknown"))
        self.assertEqual(
            self.finding(result, "admin_privilege_granted", subject="role:admin-role")["severity"],
            "HIGH",
        )
        self.assertEqual(
            self.finding(result, "admin_privilege_granted", subject="group:admin-group")["severity"],
            "MEDIUM",
        )

    def test_admin_inline_wildcard_not_treated_as_named_admin(self):
        # 이름 있는 관리자 정책(AdministratorAccess)만 MFA 검사를 적용한다
        data = {
            "users": [{
                "user_name": "alice",
                "inline_policies": [{"policy_name": "MyAdmin", "policy_document": policy_document(
                    {"Effect": "Allow", "Action": "*", "Resource": "*"}
                )}],
                "mfa_active": False,
            }],
        }
        path = self.write_json(data, "report.json")
        result = self.analyze_paths(path)
        self.assertEqual(self.rules(result), ["policy_wildcard_admin"])
        self.assertNotIn("admin_without_mfa", self.rules(result))

    def test_standalone_policy_document_and_list(self):
        single = self.write_json(
            policy_document({"Effect": "Allow", "Action": "iam:*", "Resource": "*"}),
            "single.json",
        )
        result = self.analyze_paths(single)
        item = self.finding(result, "policy_sensitive_service_wildcard")
        self.assertEqual(item["subject"], "policy:single")
        self.assertEqual(result["source"]["standalone_policies"], 1)

        multiple = self.write_json([
            {"policy_name": "P1", "policy_document": policy_document(
                {"Effect": "Allow", "Action": "*", "Resource": "*"}
            )},
            {"policy_name": "P2", "policy_document": policy_document(
                {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::example/*"}
            )},
        ], "multi.json")
        result2 = self.analyze_paths(multiple)
        subjects = {item["subject"] for item in result2["findings"]}
        self.assertEqual(subjects, {"policy:P1"})

    def test_attached_policy_by_arn_tail(self):
        data = {
            "users": [{
                "user_name": "alice",
                "attached_policies": [{"arn": "arn:aws:iam::111122223333:policy/OpenS3"}],
                "mfa_active": True,
            }],
            "policies": [{
                "policy_name": "OpenS3",
                "policy_document": policy_document({"Effect": "Allow", "Action": "s3:*", "Resource": "*"}),
            }],
        }
        path = self.write_json(data, "report.json")
        result = self.analyze_paths(path)
        self.assertIn("policy_service_wildcard", self.rules(result))

    def test_group_inheritance_and_missing_group_warning(self):
        data = {
            "users": [{
                "user_name": "alice",
                "groups": ["Administrators", "ghost-group"],
                "mfa_active": False,
            }],
            "groups": [{"group_name": "Administrators", "attached_policies": ["AdministratorAccess"]}],
            "policies": [],
        }
        path = self.write_json(data, "report.json")
        result = self.analyze_paths(path)
        self.assertEqual(
            self.finding(result, "admin_without_mfa", subject="user:alice")["severity"], "CRITICAL"
        )
        self.assertTrue(self.warnings_named(result, "group_not_found"))


# --------------------------------------------------------------------------
# GCP IAM
# --------------------------------------------------------------------------


class GcpIamTests(CloudTestBase):
    def _analyze(self, policy, name="gcp.json", mfa_file=None, config=None):
        paths = [self.write_json(policy, name)]
        if mfa_file is not None:
            paths.append(self.write_json(mfa_file, "gcp_mfa.json"))
        return self.analyze_paths(paths, config=config)

    def test_owner_without_mfa_critical(self):
        result = self._analyze({
            "resource": "projects/example-project",
            "bindings": [{"role": "roles/owner", "members": ["user:alice@example.com"]}],
            "mfa": {"user:alice@example.com": False},
        })
        item = self.finding(result, "admin_without_mfa")
        self.assertEqual(item["severity"], "CRITICAL")
        self.assertEqual(item["provider"], "gcp")
        self.assertEqual(item["subject"], "user:alice@example.com")
        self.assertEqual(item["evidence"][0]["mfa_enrolled"], False)

    def test_editor_without_mfa_high(self):
        result = self._analyze({
            "bindings": [{"role": "roles/editor", "members": ["user:erin@example.com"]}],
            "mfa": {"user:erin@example.com": False},
        })
        item = self.finding(result, "admin_without_mfa")
        self.assertEqual(item["severity"], "HIGH")

    def test_admin_with_mfa_privilege_granted(self):
        result = self._analyze({
            "bindings": [
                {"role": "roles/owner", "members": ["user:alice@example.com"]},
                {"role": "roles/editor", "members": ["user:erin@example.com"]},
            ],
            "mfa": {"user:alice@example.com": True, "user:erin@example.com": True},
        })
        owner = self.finding(result, "admin_privilege_granted", subject="user:alice@example.com")
        editor = self.finding(result, "admin_privilege_granted", subject="user:erin@example.com")
        self.assertEqual(owner["severity"], "HIGH")
        self.assertEqual(editor["severity"], "MEDIUM")

    def test_admin_mfa_unknown_medium_and_warning(self):
        result = self._analyze({
            "bindings": [{"role": "roles/owner", "members": ["user:frank@example.com"]}],
        })
        item = self.finding(result, "admin_mfa_unknown")
        self.assertEqual(item["severity"], "MEDIUM")
        self.assertTrue(self.warnings_named(result, "admin_mfa_unknown"))

    def test_service_account_admin(self):
        result = self._analyze({
            "bindings": [{
                "role": "roles/owner",
                "members": ["serviceAccount:ci@example-project.iam.gserviceaccount.com"],
            }],
        })
        item = self.finding(result, "gcp_service_account_admin")
        self.assertEqual(item["severity"], "HIGH")
        self.assertEqual(item["subject"], "serviceAccount:ci@example-project.iam.gserviceaccount.com")

    def test_public_binding_any_role(self):
        result = self._analyze({
            "bindings": [
                {"role": "roles/viewer", "members": ["allUsers"]},
                {"role": "roles/storage.objectViewer", "members": ["allAuthenticatedUsers"]},
            ],
        })
        public = self.findings_named(result, "gcp_public_binding")
        self.assertEqual(len(public), 2)
        for item in public:
            self.assertEqual(item["severity"], "CRITICAL")

    def test_group_and_domain_admin_medium(self):
        result = self._analyze({
            "bindings": [{
                "role": "roles/editor",
                "members": ["group:developers@example.com", "domain:example.com"],
            }],
        })
        findings = self.findings_named(result, "admin_privilege_granted")
        self.assertEqual(len(findings), 2)
        for item in findings:
            self.assertEqual(item["severity"], "MEDIUM")

    def test_non_admin_role_no_finding(self):
        result = self._analyze({
            "bindings": [{"role": "roles/viewer", "members": ["user:bob@example.com"]}],
        })
        self.assertEqual(result["findings"], [])

    def test_wrapped_resources_and_policy_format(self):
        policy = {
            "resources": [
                {"resource": "projects/example-project", "policy": {
                    "bindings": [{"role": "roles/owner", "members": ["user:alice@example.com"]}],
                }},
                {"resource": "folders/1234", "bindings": [
                    {"role": "roles/viewer", "members": ["allUsers"]},
                ]},
            ],
            "mfa": {"user:alice@example.com": False},
        }
        result = self._analyze(policy)
        self.assertEqual(result["source"]["gcp_bindings"], 2)
        self.assertEqual(
            self.finding(result, "admin_without_mfa")["evidence"][0]["resource"],
            "projects/example-project",
        )
        public = self.finding(result, "gcp_public_binding")
        self.assertEqual(public["evidence"][0]["resource"], "folders/1234")

    def test_list_of_bindings_format(self):
        result = self._analyze([
            {"role": "roles/owner", "members": ["user:alice@example.com"]},
            {"role": "roles/viewer", "members": ["user:bob@example.com"]},
        ])
        self.assertEqual(result["source"]["gcp_bindings"], 2)
        self.assertTrue(self.warnings_named(result, "admin_mfa_unknown"))

    def test_mfa_list_and_separate_file(self):
        policy = {
            "bindings": [{"role": "roles/owner", "members": ["user:alice@example.com"]}],
        }
        mfa = {"mfa": [{"member": "user:alice@example.com", "mfa": True}]}
        result = self._analyze(policy, mfa_file=mfa)
        self.assertEqual(result["source"]["kinds"], {"gcp_iam": 1, "gcp_mfa": 1})
        item = self.finding(result, "admin_privilege_granted")
        self.assertEqual(item["severity"], "HIGH")
        self.assertEqual(item["evidence"][0]["mfa_enrolled"], True)

    def test_gcp_mfa_only_file_detected(self):
        path = self.write_json({"mfa": {"user:alice@example.com": False}}, "mfa.json")
        result = self.analyze_paths(path)
        self.assertEqual(result["source"]["kinds"], {"gcp_mfa": 1})
        self.assertEqual(result["findings"], [])

    def test_invalid_gcp_entries_warn(self):
        data = {
            "bindings": [
                {"role": "roles/owner"},
                {"members": ["user:a@example.com"]},
                {"role": "roles/viewer", "members": ["", 123]},
                "not-a-dict",
            ],
        }
        result = self._analyze(data)
        self.assertTrue(self.warnings_named(result, "gcp_binding_invalid"))
        self.assertTrue(self.warnings_named(result, "gcp_member_invalid"))
        self.assertTrue(self.warnings_named(result, "gcp_binding_empty"))
        self.assertEqual(result["findings"], [])

    def test_invalid_gcp_mfa_values_warn(self):
        result = self._analyze({
            "bindings": [{"role": "roles/owner", "members": ["user:alice@example.com"]}],
            "mfa": {"user:alice@example.com": "maybe"},
        })
        self.assertTrue(self.warnings_named(result, "gcp_mfa_invalid"))
        self.assertIn("admin_mfa_unknown", self.rules(result))

    def test_gcp_without_bindings_not_gcp(self):
        path = self.write_json({"resources": [{"foo": "bar"}]}, "weird.json")
        with self.assertRaises(ValueError):
            ca.load_inputs(path)


# --------------------------------------------------------------------------
# 보안그룹
# --------------------------------------------------------------------------


class SecurityGroupTests(CloudTestBase):
    def _analyze_groups(self, *groups, name="sg.json", config=None):
        path = self.write_json({"SecurityGroups": list(groups)}, name)
        return self.analyze_paths(path, config=config)

    def test_public_ssh_critical(self):
        result = self._analyze_groups(sg_group(permissions=[sg_permission()]))
        item = self.finding(result, "public_high_risk_port")
        self.assertEqual(item["severity"], "CRITICAL")
        self.assertEqual(item["subject"], "sg-111")
        self.assertEqual(item["evidence"][0]["cidr"], "0.0.0.0/0")
        self.assertIn("22(SSH)", item["detail"])

    def test_port_range_covers_high_risk_ports(self):
        result = self._analyze_groups(sg_group(permissions=[
            sg_permission(protocol="tcp", from_port=20, to_port=25),
        ]))
        item = self.finding(result, "public_high_risk_port")
        self.assertIn("22(SSH)", item["detail"])
        self.assertIn("23(Telnet)", item["detail"])

    def test_high_risk_ports_table(self):
        for port in (22, 3389, 3306, 5432, 1433, 27017, 6379, 1521, 9200, 11211, 445):
            with self.subTest(port=port):
                result = self._analyze_groups(sg_group(
                    group_id=f"sg-{port}",
                    permissions=[sg_permission(from_port=port, to_port=port)],
                ))
                item = self.finding(result, "public_high_risk_port")
                self.assertIn(f"/{port}(", item["detail"])

    def test_public_https_medium(self):
        result = self._analyze_groups(sg_group(permissions=[
            sg_permission(from_port=443, to_port=443),
        ]))
        item = self.finding(result, "security_group_public")
        self.assertEqual(item["severity"], "MEDIUM")

    def test_ipv6_public_rdp_critical(self):
        permission = {
            "IpProtocol": "tcp",
            "FromPort": 3389,
            "ToPort": 3389,
            "IpRanges": [],
            "Ipv6Ranges": [{"CidrIpv6": "::/0", "Description": "v6 open"}],
        }
        result = self._analyze_groups(sg_group(permissions=[permission]))
        item = self.finding(result, "public_high_risk_port")
        self.assertEqual(item["severity"], "CRITICAL")
        self.assertEqual(item["evidence"][0]["cidr"], "::/0")

    def test_all_protocols_critical(self):
        permission = {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
        result = self._analyze_groups(sg_group(permissions=[permission]))
        item = self.finding(result, "public_all_protocols")
        self.assertEqual(item["severity"], "CRITICAL")

    def test_full_port_range_critical(self):
        result = self._analyze_groups(sg_group(permissions=[
            sg_permission(from_port=0, to_port=65535),
        ]))
        item = self.finding(result, "public_open_all_ports")
        self.assertEqual(item["severity"], "CRITICAL")

    def test_missing_port_range_treated_as_all_ports(self):
        permission = {"IpProtocol": "tcp", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
        result = self._analyze_groups(sg_group(permissions=[permission]))
        self.assertIn("public_open_all_ports", self.rules(result))
        self.assertTrue(self.warnings_named(result, "port_range_missing"))

    def test_invalid_port_range(self):
        result = self._analyze_groups(sg_group(permissions=[
            sg_permission(from_port=100, to_port=10),
        ]))
        self.assertIn("public_open_all_ports", self.rules(result))
        self.assertTrue(self.warnings_named(result, "invalid_port_range"))

    def test_invalid_cidr_warning(self):
        result = self._analyze_groups(sg_group(permissions=[
            sg_permission(cidr="999.999.999.999/24"),
        ]))
        self.assertEqual(result["findings"], [])
        self.assertTrue(self.warnings_named(result, "invalid_cidr"))

    def test_non_public_cidr_ignored(self):
        result = self._analyze_groups(sg_group(permissions=[
            sg_permission(from_port=22, to_port=22, cidr="192.0.2.0/24"),
            sg_permission(from_port=5432, to_port=5432, cidr="10.0.0.0/8"),
        ]))
        self.assertEqual(result["findings"], [])

    def test_simplified_group_format_with_port_alias(self):
        data = {
            "security_groups": [{
                "group_id": "sg-simple",
                "group_name": "simple-sg",
                "rules": [
                    {"protocol": "tcp", "port": 6379, "cidr": "0.0.0.0/0"},
                    {"protocol": "tcp", "from_port": "3306", "to_port": "3306", "cidr": "0.0.0.0/0"},
                ],
            }],
        }
        path = self.write_json(data, "sg_simple.json")
        result = self.analyze_paths(path)
        high = self.findings_named(result, "public_high_risk_port")
        self.assertEqual(len(high), 2)
        self.assertEqual(result["source"]["security_groups"], 1)
        self.assertEqual(result["source"]["security_group_rules"], 2)

    def test_missing_group_identifier_warning(self):
        result = self._analyze_groups({
            "IpPermissions": [sg_permission()],
        })
        self.assertTrue(self.warnings_named(result, "security_group_unidentified"))
        item = self.finding(result, "public_high_risk_port")
        self.assertEqual(item["subject"], "sg-unknown-1")

    def test_missing_protocol_treated_as_all(self):
        permission = {"FromPort": 80, "ToPort": 80, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
        result = self._analyze_groups(sg_group(permissions=[permission]))
        self.assertIn("public_all_protocols", self.rules(result))
        self.assertTrue(self.warnings_named(result, "protocol_missing"))

    def test_public_icmp_medium(self):
        permission = {
            "IpProtocol": "icmp", "FromPort": -1, "ToPort": -1,
            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
        }
        result = self._analyze_groups(sg_group(permissions=[permission]))
        item = self.finding(result, "security_group_public")
        self.assertEqual(item["severity"], "MEDIUM")
        self.assertIn("ICMP", item["title"])

    def test_invalid_port_string_warning(self):
        result = self._analyze_groups(sg_group(permissions=[
            sg_permission(protocol="tcp", from_port="abc", to_port="22"),
        ]))
        self.assertTrue(self.warnings_named(result, "invalid_port"))
        self.assertIn("public_open_all_ports", self.rules(result))

    def test_single_group_object_detected(self):
        path = self.write_json(sg_group(permissions=[sg_permission()]), "single_sg.json")
        result = self.analyze_paths(path)
        self.assertEqual(result["source"]["security_groups"], 1)
        self.assertIn("public_high_risk_port", self.rules(result))


# --------------------------------------------------------------------------
# 로딩·디렉터리·CLI
# --------------------------------------------------------------------------


class LoaderTests(CloudTestBase):
    def test_directory_mixed_warnings(self):
        folder = self.root / "mixed"
        folder.mkdir()
        (folder / "creds.csv").write_text(cred_csv(cred_row("alice", mfa_active="true")), encoding="utf-8")
        (folder / "sg.json").write_text(json.dumps({"SecurityGroups": [sg_group(permissions=[sg_permission()])]}), encoding="utf-8")
        (folder / "unknown.json").write_text(json.dumps({"hello": "world"}), encoding="utf-8")
        (folder / "broken.json").write_text("{not json", encoding="utf-8")
        (folder / "notes.txt").write_text("ignored", encoding="utf-8")
        result = self.analyze_paths(folder)
        self.assertEqual(result["source"]["kinds"], {
            "aws_credentials_csv": 1,
            "aws_security_groups": 1,
        })
        self.assertTrue(self.warnings_named(result, "unrecognized_input"))
        self.assertTrue(self.warnings_named(result, "file_parse_error"))

    def test_explicit_malformed_json_raises(self):
        path = self.write("{not json", "broken.json")
        with self.assertRaises(ValueError):
            ca.load_inputs(path)

    def test_explicit_unrecognized_json_raises(self):
        path = self.write_json({"hello": "world"}, "unknown.json")
        with self.assertRaises(ValueError):
            ca.load_inputs(path)

    def test_no_recognized_inputs_raises(self):
        folder = self.root / "emptyish"
        folder.mkdir()
        (folder / "unknown.json").write_text(json.dumps({"hello": "world"}), encoding="utf-8")
        with self.assertRaises(ValueError):
            ca.load_inputs(folder)

    def test_missing_path_and_empty_dir(self):
        with self.assertRaises(FileNotFoundError):
            ca.load_inputs(self.root / "nope.json")
        empty = self.root / "empty"
        empty.mkdir()
        with self.assertRaises(FileNotFoundError):
            ca.load_inputs(empty)

    def test_duplicate_paths_deduplicated(self):
        path = self.write(cred_csv(cred_row("alice", mfa_active="true")), "creds.csv")
        result = self.analyze_paths([path, path])
        self.assertEqual(len(result["source"]["files"]), 1)

    def test_forced_input_formats(self):
        gcp = self.write_json({"bindings": [{"role": "roles/viewer", "members": ["user:a@example.com"]}]}, "gcp.json")
        result = self.analyze_paths(gcp, fmt="gcp-iam")
        self.assertEqual(result["source"]["kinds"], {"gcp_iam": 1})

        sg = self.write_json({"SecurityGroups": [sg_group(permissions=[sg_permission()])]}, "sg.json")
        result = self.analyze_paths(sg, fmt="aws-security-groups")
        self.assertEqual(result["source"]["kinds"], {"aws_security_groups": 1})

        pol = self.write_json(policy_document({"Effect": "Allow", "Action": "*", "Resource": "*"}), "p.json")
        result = self.analyze_paths(pol, fmt="aws-policies")
        self.assertEqual(result["source"]["kinds"], {"aws_policy_document": 1})

        creds_json = self.write_json({"users": [{"user": "alice", "mfa_active": True}]}, "c.json")
        result = self.analyze_paths(creds_json, fmt="aws-credentials")
        self.assertEqual(result["source"]["kinds"], {"aws_credentials_json": 1})

        with self.assertRaises(ValueError):
            ca.load_inputs(sg, fmt="gcp-iam")
        with self.assertRaises(ValueError):
            ca.load_inputs(gcp, fmt="aws-credentials")
        with self.assertRaises(ValueError):
            ca.load_inputs(pol, fmt="aws-security-groups")
        with self.assertRaises(ValueError):
            ca.load_inputs(self.write("a,b\n1,2\n", "x.csv"), fmt="aws-policies")

    def test_unknown_format_raises(self):
        path = self.write(cred_csv(cred_row("alice")), "creds.csv")
        with self.assertRaises(ValueError):
            ca.load_inputs(path, fmt="oops")

    def test_unsupported_explicit_suffix_raises(self):
        path = self.write("plain text", "notes.txt")
        with self.assertRaises(ValueError):
            ca.load_inputs(path)


class CliTests(CloudTestBase):
    def _run(self, args):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = ca.main([str(arg) for arg in args])
        return code, out.getvalue(), err.getvalue()

    def _sg_file(self):
        return self.write_json(
            {"SecurityGroups": [sg_group(permissions=[sg_permission()])]},
            "sg.json",
        )

    def test_json_stdout_schema_and_exit_zero(self):
        code, out, err = self._run([self._sg_file(), "--format", "json", "--as-of", "2026-12-25"])
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        result = json.loads(out)
        self.assertEqual(result["schema"], "forenzer.cloud_iam_audit/1")
        self.assertEqual(result["tool"], "forenzer_dfir.cloud_iam_audit")
        self.assertEqual(result["config"]["as_of"], "2026-12-25T00:00:00Z")
        self.assertEqual(result["config"]["key_age_days"], 90.0)
        self.assertEqual(result["summary"]["by_severity"]["CRITICAL"], 1)
        self.assertIn("findings", result)
        self.assertIn("warnings", result)

    def test_markdown_out_file_and_fail_on_critical(self):
        target = self.root / "out" / "cloud.md"
        code, out, err = self._run([
            self._sg_file(), "--format", "md", "--out", target,
            "--as-of", "2026-12-25", "--fail-on", "critical",
        ])
        self.assertEqual(code, 1)
        text = target.read_text(encoding="utf-8")
        self.assertIn("# 클라우드 IAM·보안그룹 정책 점검", text)
        self.assertIn("public_high_risk_port", text)
        self.assertIn("## CRITICAL (1)", text)
        self.assertIn("결과 저장", err)
        self.assertEqual(out, "")

    def test_fail_on_levels(self):
        # 조건부 Resource * 정책 → LOW만 존재
        path = self.write_json(policy_document({
            "Effect": "Allow", "Action": "s3:GetObject", "Resource": "*",
            "Condition": {"Bool": {"aws:SecureTransport": "true"}},
        }), "low.json")
        base = [path, "--format", "json", "--as-of", "2026-12-25"]
        code, out, _ = self._run(base)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["summary"]["by_severity"]["LOW"], 1)
        code, _, _ = self._run(base + ["--fail-on", "low"])
        self.assertEqual(code, 1)
        code, _, _ = self._run(base + ["--fail-on", "medium"])
        self.assertEqual(code, 0)
        code, _, _ = self._run(base + ["--fail-on", "high"])
        self.assertEqual(code, 0)

    def test_key_age_days_option_changes_findings(self):
        path = self.write(cred_csv(cred_row(
            "alice", mfa_active="true", access_key_1_active="true",
            access_key_1_last_rotated="2026-11-01T00:00:00+00:00",
            access_key_1_last_used_date="2026-12-20T00:00:00+00:00",
        )), "creds.csv")
        base = [path, "--format", "json", "--as-of", "2026-12-25"]
        code, out, _ = self._run(base + ["--key-age-days", "30"])
        self.assertEqual(code, 0)
        self.assertIn("access_key_old", [f["rule"] for f in json.loads(out)["findings"]])
        code, out, _ = self._run(base + ["--key-age-days", "90"])
        self.assertEqual(json.loads(out)["findings"], [])

    def test_json_flag_and_output_alias(self):
        target = self.root / "res.json"
        code, out, err = self._run([self._sg_file(), "--json", "--output", target, "--as-of", "2026-12-25"])
        self.assertEqual(code, 0)
        self.assertEqual(out, "")
        self.assertEqual(json.loads(target.read_text(encoding="utf-8"))["schema"], "forenzer.cloud_iam_audit/1")
        self.assertIn("결과 저장", err)

    def test_console_output(self):
        code, out, _ = self._run([self._sg_file(), "--as-of", "2026-12-25"])
        self.assertEqual(code, 0)
        self.assertIn("[cloud-iam]", out)
        self.assertIn("public_high_risk_port", out)

    def test_invalid_options_exit_two(self):
        path = self._sg_file()
        for args in (
            [path, "--key-age-days", "0"],
            [path, "--key-age-days", "-3"],
            [path, "--as-of", "not-a-date"],
            [path, "--input-format", "gcp-iam"],
            [self.root / "missing.json"],
        ):
            code, _, err = self._run(args)
            self.assertEqual(code, 2, msg=args)
            self.assertIn("오류:", err)

    def test_console_truncation_of_long_findings(self):
        many = []
        for index in range(25):
            many.append(sg_group(
                group_id=f"sg-{index:02d}",
                permissions=[sg_permission(from_port=22, to_port=22)],
            ))
        path = self.write_json({"SecurityGroups": many}, "many.json")
        code, out, _ = self._run([path, "--as-of", "2026-12-25"])
        self.assertEqual(code, 0)
        self.assertIn("… 외 5건", out)


# --------------------------------------------------------------------------
# 예제 자료
# --------------------------------------------------------------------------


class SampleTests(CloudTestBase):
    def setUp(self):
        super().setUp()
        self.sample_dir = Path(__file__).resolve().parent.parent / "examples" / "sample_cloud"
        self.sample_config = ca.CloudIamConfig(key_age_days=90, as_of=AS_OF)

    def _sample_result(self):
        inputs = ca.load_inputs(self.sample_dir)
        return ca.analyze(inputs, self.sample_config)

    def test_sample_directory_exists(self):
        self.assertTrue(self.sample_dir.is_dir())
        names = {path.name for path in self.sample_dir.iterdir()}
        self.assertEqual(names, {
            "aws_credential_report.csv",
            "aws_iam_policies.json",
            "aws_security_groups.json",
            "gcp_iam_policy.json",
        })

    def test_sample_loads_all_four_kinds(self):
        result = self._sample_result()
        self.assertEqual(result["source"]["kinds"], {
            "aws_credentials_csv": 1,
            "aws_authorization_details": 1,
            "aws_security_groups": 1,
            "gcp_iam": 1,
        })
        self.assertEqual(result["source"]["users"], 5)
        self.assertEqual(result["source"]["principals"], 5)
        self.assertEqual(result["source"]["policies"], 4)
        self.assertEqual(result["source"]["security_groups"], 5)
        self.assertEqual(result["source"]["security_group_rules"], 9)
        self.assertEqual(result["source"]["gcp_bindings"], 8)
        self.assertEqual(result["source"]["warnings"], 1)

    def test_sample_expected_rules_and_severities(self):
        result = self._sample_result()
        self.assertEqual(
            set(self.rules(result)),
            {
                "admin_without_mfa",
                "admin_mfa_unknown",
                "admin_privilege_granted",
                "gcp_public_binding",
                "gcp_service_account_admin",
                "policy_sensitive_service_wildcard",
                "policy_service_wildcard",
                "policy_wildcard_admin",
                "policy_wildcard_resource",
                "public_all_protocols",
                "public_high_risk_port",
                "root_access_key_active",
                "root_mfa_disabled",
                "security_group_public",
                "access_key_old",
                "access_key_unused",
            },
        )
        by_severity = result["summary"]["by_severity"]
        self.assertEqual(by_severity["CRITICAL"], 10)
        self.assertEqual(by_severity["HIGH"], 5)
        self.assertEqual(by_severity["MEDIUM"], 8)
        self.assertEqual(by_severity["LOW"], 0)
        self.assertEqual(result["summary"]["finding_count"], 23)

        admin = self.finding(result, "admin_without_mfa", subject="user:alice.admin")
        self.assertEqual(admin["severity"], "CRITICAL")
        gcp_admin = self.finding(result, "admin_without_mfa", subject="user:alice.admin@example.com")
        self.assertEqual(gcp_admin["severity"], "CRITICAL")

        unknown = self.finding(result, "admin_mfa_unknown", subject="user:frank.temp@example.com")
        self.assertEqual(unknown["severity"], "MEDIUM")
        self.assertEqual(len(self.warnings_named(result, "admin_mfa_unknown")), 1)

        public = self.finding(result, "gcp_public_binding")
        self.assertEqual(public["subject"], "allAuthenticatedUsers")
        self.assertEqual(self.finding(result, "gcp_service_account_admin")["severity"], "HIGH")

        condition_policy = self.finding(result, "policy_wildcard_admin", subject="role:break-glass")
        self.assertEqual(condition_policy["severity"], "HIGH")
        self.assertTrue(condition_policy["evidence"][0]["has_condition"])

        deploy = self.finding(result, "policy_sensitive_service_wildcard", subject="role:ci-deployer")
        self.assertEqual(deploy["severity"], "CRITICAL")

        old_keys = {item["subject"] for item in self.findings_named(result, "access_key_old")}
        self.assertEqual(old_keys, {"user:alice.admin", "user:carol.dev"})
        unused_high = [
            item for item in self.findings_named(result, "access_key_unused")
            if item["severity"] == "HIGH"
        ]
        self.assertEqual([item["subject"] for item in unused_high], ["user:carol.dev"])

        sg_high = {item["subject"] for item in self.findings_named(result, "public_high_risk_port")}
        self.assertEqual(
            sg_high,
            {"sg-0a1b2c3d4e5f60002", "sg-0a1b2c3d4e5f60003", "sg-0a1b2c3d4e5f60004"},
        )
        self.assertEqual(
            [item["subject"] for item in self.findings_named(result, "security_group_public")],
            ["sg-0a1b2c3d4e5f60001"],
        )

        # 대조군: dave.contractor, bob.ops, internal-only 그룹, 제한 CIDR 규칙은 High 항목이 없다
        all_subjects = {item["subject"] for item in result["findings"]}
        self.assertNotIn("user:dave.contractor", all_subjects)
        self.assertNotIn("sg-0a1b2c3d4e5f60005", all_subjects)

    def test_sample_findings_are_sorted_and_deterministic(self):
        first = self._sample_result()
        second = self._sample_result()
        self.assertEqual(
            [(f["rule"], f["severity"], f["subject"]) for f in first["findings"]],
            [(f["rule"], f["severity"], f["subject"]) for f in second["findings"]],
        )
        ranks = [ca.SEVERITY_RANK[f["severity"]] for f in first["findings"]]
        self.assertEqual(ranks, sorted(ranks))

    def test_sample_markdown_and_console(self):
        result = self._sample_result()
        markdown = ca.to_markdown(result)
        self.assertIn("# 클라우드 IAM·보안그룹 정책 점검", markdown)
        self.assertIn("## CRITICAL (10)", markdown)
        self.assertIn("## HIGH (5)", markdown)
        self.assertIn("## 경고 (1)", markdown)
        self.assertIn("admin_mfa_unknown", markdown)
        console = ca.format_console(result)
        self.assertIn("[cloud-iam]", console)
        self.assertIn("확인 항목 23건", console)

    def test_sample_cli_exit_zero_and_fail_on(self):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = ca.main([
                str(self.sample_dir), "--as-of", "2026-12-25", "--format", "json",
            ])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out.getvalue())["summary"]["finding_count"], 23)

        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = ca.main([
                str(self.sample_dir), "--as-of", "2026-12-25", "--format", "json",
                "--fail-on", "critical",
            ])
        self.assertEqual(code, 1)

    def test_sample_data_is_synthetic(self):
        allowed_networks = [
            ipaddress.ip_network("192.0.2.0/24"),
            ipaddress.ip_network("198.51.100.0/24"),
            ipaddress.ip_network("203.0.113.0/24"),
            ipaddress.ip_network("192.168.0.0/16"),
            ipaddress.ip_network("10.0.0.0/8"),
            ipaddress.ip_network("0.0.0.0/0"),
            ipaddress.ip_network("::/0"),
        ]
        ip_pattern = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
        email_pattern = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+")
        aws_key_pattern = re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}")
        for path in sorted(self.sample_dir.iterdir()):
            text = path.read_text(encoding="utf-8")
            self.assertFalse(aws_key_pattern.search(text), f"실제 키 패턴: {path.name}")
            for address in ip_pattern.findall(text):
                ip = ipaddress.ip_address(address)
                self.assertTrue(
                    any(ip in network for network in allowed_networks),
                    f"예약 대역이 아닌 IP: {address} ({path.name})",
                )
            for email in email_pattern.findall(text):
                self.assertTrue(
                    email.endswith("@example.com")
                    or email.endswith(".example.com")
                    or email.endswith(".gserviceaccount.com"),
                    f"예제가 아닌 이메일: {email} ({path.name})",
                )
            self.assertNotIn("16년", text)


if __name__ == "__main__":
    unittest.main()

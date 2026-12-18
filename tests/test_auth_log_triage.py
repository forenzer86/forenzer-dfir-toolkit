import io
import json
import re
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path

from forenzer_dfir import auth_log_triage as auth


def sys_line(ts, msg, host="web01", proc="sshd[100]"):
    return f"{ts} {host} {proc}: {msg}"


def failed(ts, user, ip, invalid=False):
    who = f"invalid user {user}" if invalid else user
    return sys_line(ts, f"Failed password for {who} from {ip} port 51000 ssh2")


def accepted(ts, user, ip):
    return sys_line(ts, f"Accepted publickey for {user} from {ip} port 51001 ssh2")


class AuthTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.config = auth.AuthTriageConfig(site_tz="Asia/Seoul", syslog_year=2026)

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, text, name="auth.log"):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def load(self, text, name="auth.log", config=None, **kwargs):
        path = self.write(text, name=name)
        return auth.load_events(path, config=config or self.config, **kwargs)

    def analyze(self, text, name="auth.log", config=None):
        config = config or self.config
        loaded = self.load(text, name=name, config=config)
        return auth.analyze(loaded.events, config, loaded)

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

    def jsonl_text(self, records):
        return "\n".join(json.dumps(item, ensure_ascii=False) for item in records) + "\n"


# --------------------------------------------------------------------------
# 로딩: SSH syslog
# --------------------------------------------------------------------------


class SyslogLoadTests(AuthTestBase):
    def test_failed_accepted_invalid_lines_parsed(self):
        text = "\n".join([
            failed("Dec 18 02:15:01", "root", "203.0.113.5"),
            sys_line("Dec 18 02:15:30", "Invalid user admin from 203.0.113.5 port 51240"),
            failed("Dec 18 02:15:33", "admin", "203.0.113.5", invalid=True),
            accepted("Dec 18 02:31:12", "deploy", "203.0.113.9"),
        ]) + "\n"
        loaded = self.load(text)
        self.assertEqual(len(loaded.events), 4)
        self.assertEqual(loaded.unparsed_lines, 0)
        self.assertEqual(loaded.formats["syslog"], 4)

        first = loaded.events[0]
        self.assertEqual(first.action, "failure")
        self.assertEqual(first.user, "root")
        self.assertEqual(first.src_ip, "203.0.113.5")
        self.assertEqual(first.host, "web01")
        self.assertEqual(first.service, "ssh")
        self.assertEqual(first.time_utc, "2026-12-17T17:15:01Z")
        self.assertEqual(first.time_local_text(self.config.tzinfo), "2026-12-18T02:15:01+09:00")
        self.assertEqual(first.source_ref, f"{self.root / 'auth.log'}:1")

        invalid = loaded.events[1]
        self.assertEqual(invalid.action, "invalid_user")
        self.assertTrue(invalid.invalid_user)
        self.assertEqual(invalid.user, "admin")

        failed_invalid = loaded.events[2]
        self.assertEqual(failed_invalid.action, "failure")
        self.assertTrue(failed_invalid.invalid_user)

        success = loaded.events[3]
        self.assertEqual(success.action, "success")
        self.assertEqual(success.user, "deploy")

    def test_failed_publickey_and_keyboard_interactive(self):
        text = "\n".join([
            sys_line("Dec 18 09:00:00", "Failed publickey for deploy from 192.0.2.10 port 1 ssh2"),
            sys_line("Dec 18 09:00:05", "Failed keyboard-interactive/pam for deploy from 192.0.2.10 port 2 ssh2"),
            sys_line("Dec 18 09:00:10", "Accepted password for deploy from 192.0.2.10 port 3 ssh2"),
        ]) + "\n"
        loaded = self.load(text)
        self.assertEqual([e.action for e in loaded.events], ["failure", "failure", "success"])

    def test_iso_timestamp_with_offset(self):
        line = "2026-12-18T02:15:01.123456+09:00 web01 sshd[1234]: Failed password for root from 203.0.113.5 port 1 ssh2"
        loaded = self.load(line + "\n")
        self.assertEqual(len(loaded.events), 1)
        self.assertEqual(loaded.events[0].time_utc, "2026-12-17T17:15:01Z")

    def test_naive_iso_timestamp_uses_site_tz(self):
        line = "2026-12-18 02:15:01 web01 sshd[1234]: Accepted password for root from 203.0.113.5 port 1 ssh2"
        loaded = self.load(line + "\n")
        self.assertEqual(loaded.events[0].time_utc, "2026-12-17T17:15:01Z")

    def test_non_auth_and_broken_lines_are_counted_not_fatal(self):
        text = "\n".join([
            "Dec 18 02:00:00 web01 sshd[1]: Connection closed by authenticating user root 203.0.113.5 port 1 [preauth]",
            "Dec 18 02:00:01 web01 CRON[2]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)",
            "garbage line without timestamp",
            "Feb 30 02:00:00 web01 sshd[3]: Failed password for root from 203.0.113.5 port 1 ssh2",
            failed("Dec 18 02:15:01", "root", "203.0.113.5"),
        ]) + "\n"
        loaded = self.load(text)
        self.assertEqual(len(loaded.events), 1)
        self.assertEqual(loaded.unparsed_lines, 4)

    def test_empty_file_is_valid_empty_load(self):
        loaded = self.load("")
        self.assertEqual(loaded.events, [])
        self.assertEqual(loaded.unparsed_lines, 0)
        result = auth.analyze(loaded.events, self.config, loaded)
        self.assertEqual(result["summary"]["finding_count"], 0)
        self.assertEqual(result["source"]["first_event_utc"], "")

    def test_missing_file_raises(self):
        with self.assertRaises(FileNotFoundError):
            auth.load_events(self.root / "nope.log")

    def test_empty_directory_raises(self):
        with self.assertRaises(FileNotFoundError):
            auth.load_events(self.root)


# --------------------------------------------------------------------------
# 로딩: 웹/앱 JSONL·CSV
# --------------------------------------------------------------------------


class WebLoadTests(AuthTestBase):
    def test_jsonl_field_aliases_and_statuses(self):
        records = [
            {"timestamp": "2026-12-18T10:00:00+09:00", "user": "u@example.com",
             "src_ip": "203.0.113.7", "status": "success", "user_agent": "UA/1"},
            {"time": "2026-12-18T10:01:00+09:00", "username": "u@example.com",
             "client_ip": "203.0.113.7", "result": "login_failed", "ua": "UA/2"},
            {"ts": "2026-12-18T10:02:00+09:00", "account": "u@example.com",
             "ip": "203.0.113.7", "outcome": "invalid_user"},
            {"event_time": "2026-12-18T10:03:00+09:00", "email": "u@example.com",
             "source_ip": "203.0.113.7", "event": "denied"},
        ]
        loaded = self.load(self.jsonl_text(records), name="web.jsonl")
        self.assertEqual(len(loaded.events), 4)
        self.assertEqual(loaded.unparsed_lines, 0)
        self.assertEqual([e.action for e in loaded.events], ["success", "failure", "failure", "failure"])
        self.assertTrue(loaded.events[2].invalid_user)
        self.assertEqual(loaded.events[0].user, "u@example.com")
        self.assertEqual(loaded.events[0].src_ip, "203.0.113.7")
        self.assertEqual(loaded.events[0].user_agent, "UA/1")
        self.assertEqual(loaded.events[0].service, "web")

    def test_jsonl_status_and_time_variants(self):
        for value, expected, invalid in [
            ("ok", "success", False),
            ("200", "success", False),
            ("401", "failure", False),
            ("denied", "failure", False),
            ("no_such_user", "failure", True),
            ("unknown", None, False),
        ]:
            self.assertEqual(auth.classify_status(value), (expected, invalid), value)

    def test_jsonl_epoch_and_slash_timestamps(self):
        records = [
            {"timestamp": 1797555600, "user": "u", "src_ip": "203.0.113.7", "status": "success"},
            {"timestamp": "2026/12/18 10:00:00", "user": "u", "src_ip": "203.0.113.7", "status": "success"},
        ]
        loaded = self.load(self.jsonl_text(records), name="web.jsonl")
        self.assertEqual(len(loaded.events), 2)
        self.assertEqual(loaded.events[0].time_utc, "2026-12-18T01:00:00Z")
        self.assertEqual(loaded.events[1].time_utc, "2026-12-18T01:00:00Z")

    def test_jsonl_malformed_and_unknown_lines_are_skipped(self):
        text = "\n".join([
            json.dumps({"timestamp": "2026-12-18T10:00:00+09:00", "user": "u",
                        "src_ip": "203.0.113.7", "status": "success"}),
            '{"timestamp": "2026-12-18T10:01:00+09:00", "user": "broken',
            json.dumps({"timestamp": "2026-12-18T10:02:00+09:00", "user": "u",
                        "src_ip": "203.0.113.7", "status": "weird_state"}),
            json.dumps({"user": "u", "src_ip": "203.0.113.7", "status": "success"}),
            "[1, 2, 3]",
            "",
        ]) + "\n"
        loaded = self.load(text, name="web.jsonl")
        self.assertEqual(len(loaded.events), 1)
        self.assertEqual(loaded.unparsed_lines, 4)

    def test_json_array_file_supported(self):
        payload = [
            {"timestamp": "2026-12-18T10:00:00+09:00", "user": "u",
             "src_ip": "203.0.113.7", "status": "success"},
        ]
        loaded = self.load(json.dumps(payload), name="web.json")
        self.assertEqual(len(loaded.events), 1)

    def test_csv_parsed_with_aliases(self):
        text = (
            "time,account,source_ip,event,ua\n"
            "2026-12-18 10:00:00,u@example.com,203.0.113.7,login_success,UA/1\n"
            "2026-12-18 10:01:00,u@example.com,203.0.113.7,login_failed,UA/1\n"
            "2026-12-18 10:02:00,u@example.com,203.0.113.7,,\n"
        )
        loaded = self.load(text, name="web.csv")
        self.assertEqual(len(loaded.events), 2)
        self.assertEqual(loaded.unparsed_lines, 1)
        self.assertEqual([e.action for e in loaded.events], ["success", "failure"])
        self.assertEqual(loaded.events[0].user_agent, "UA/1")
        self.assertEqual(loaded.events[0].time_utc, "2026-12-18T01:00:00Z")

    def test_csv_missing_required_headers_raises(self):
        with self.assertRaises(ValueError):
            self.load("user,src_ip,status\na,203.0.113.7,success\n", name="bad1.csv")
        with self.assertRaises(ValueError):
            self.load("timestamp,user,src_ip\n2026-12-18 10:00:00,a,203.0.113.7\n", name="bad2.csv")

    def test_csv_custom_delimiter(self):
        text = "timestamp\tuser\tsrc_ip\tstatus\n2026-12-18 10:00:00\tu\t203.0.113.7\tsuccess\n"
        loaded = self.load(text, name="web.tsv", delimiter="\t")
        self.assertEqual(len(loaded.events), 1)

    def test_auto_detection_by_extension_and_content(self):
        jsonl_path = self.write(
            json.dumps({"timestamp": "2026-12-18T10:00:00+09:00", "user": "u",
                        "src_ip": "203.0.113.7", "status": "success"}) + "\n",
            name="events_noext",
        )
        self.assertEqual(auth.detect_format(jsonl_path, '{"a": 1}'), "jsonl")
        csv_path = self.write("timestamp,user,src_ip,status\n", name="rows_noext")
        first = csv_path.read_text(encoding="utf-8").splitlines()[0]
        self.assertEqual(auth.detect_format(csv_path, first), "csv")
        log_path = self.write(failed("Dec 18 02:15:01", "root", "203.0.113.5") + "\n", name="plain")
        self.assertEqual(auth.detect_format(log_path, "Dec 18 02:15:01 web01 sshd: x"), "syslog")
        loaded = auth.load_events(jsonl_path, config=self.config)
        self.assertEqual(len(loaded.events), 1)

    def test_directory_load_skips_txt_and_hidden(self):
        self.write(failed("Dec 18 02:15:01", "root", "203.0.113.5") + "\n", name="sub/auth.log")
        self.write(
            json.dumps({"timestamp": "2026-12-18T10:00:00+09:00", "user": "u",
                        "src_ip": "203.0.113.7", "status": "success"}) + "\n",
            name="sub/web.jsonl",
        )
        self.write("not a log\n", name="sub/allow.txt")
        self.write("not a log\n", name="sub/.hidden.log")
        loaded = auth.load_events(self.root / "sub", config=self.config)
        self.assertEqual(len(loaded.files), 2)
        self.assertEqual(len(loaded.events), 2)
        self.assertEqual(loaded.unparsed_lines, 0)

    def test_explicit_input_format_overrides_extension(self):
        path = self.write("2026-12-18T10:00:00+09:00 host sshd[1]: "
                          "Accepted password for root from 203.0.113.5 port 1 ssh2\n",
                          name="auth.txt")
        loaded = auth.load_events(path, fmt="syslog", config=self.config)
        self.assertEqual(len(loaded.events), 1)


# --------------------------------------------------------------------------
# 탐지 규칙
# --------------------------------------------------------------------------


class DetectionTests(AuthTestBase):
    def test_brute_force_below_threshold_is_quiet(self):
        lines = [failed(f"Dec 18 02:15:0{i}", "root", "203.0.113.5") for i in range(4)]
        result = self.analyze("\n".join(lines) + "\n")
        self.assertNotIn("brute_force_ip", self.rules(result))

    def test_brute_force_at_threshold_is_high(self):
        lines = [failed(f"Dec 18 02:15:0{i}", "root", "203.0.113.5") for i in range(5)]
        result = self.analyze("\n".join(lines) + "\n")
        finding = self.finding(result, "brute_force_ip", ip="203.0.113.5")
        self.assertEqual(finding["severity"], "high")
        self.assertEqual(finding["count"], 5)
        self.assertEqual(finding["distinct_users"], 1)
        self.assertEqual(len(finding["evidence"]), 5)
        self.assertEqual(finding["first_seen_utc"], "2026-12-17T17:15:00Z")
        self.assertEqual(finding["last_seen_utc"], "2026-12-17T17:15:04Z")

    def test_brute_force_window_separates_clusters(self):
        config = auth.AuthTriageConfig(site_tz="Asia/Seoul", syslog_year=2026,
                                       brute_threshold=3, brute_window_minutes=10)
        lines = [
            failed("Dec 18 10:00:00", "root", "203.0.113.5"),
            failed("Dec 18 10:00:10", "root", "203.0.113.5"),
            failed("Dec 18 10:00:20", "root", "203.0.113.5"),
            failed("Dec 18 11:00:00", "root", "203.0.113.5"),
            failed("Dec 18 11:00:10", "root", "203.0.113.5"),
            failed("Dec 18 11:00:20", "root", "203.0.113.5"),
        ]
        result = self.analyze("\n".join(lines) + "\n", config=config)
        findings = [f for f in result["findings"] if f["rule"] == "brute_force_ip"]
        self.assertEqual(len(findings), 2)
        self.assertEqual([f["count"] for f in findings], [3, 3])

    def test_brute_force_evidence_limit(self):
        config = auth.AuthTriageConfig(site_tz="Asia/Seoul", syslog_year=2026, evidence_limit=2)
        lines = [failed(f"Dec 18 02:15:0{i}", "root", "203.0.113.5") for i in range(6)]
        result = self.analyze("\n".join(lines) + "\n", config=config)
        finding = self.finding(result, "brute_force_ip")
        self.assertEqual(len(finding["evidence"]), 2)
        self.assertEqual(finding["count"], 6)

    def test_password_spray_requires_distinct_accounts(self):
        same_user = [failed(f"Dec 18 10:00:0{i}", "root", "203.0.113.7") for i in range(6)]
        result = self.analyze("\n".join(same_user) + "\n")
        self.assertNotIn("password_spray", self.rules(result))

        four = [failed(f"Dec 18 10:00:0{i}", f"user{i}", "203.0.113.7") for i in range(4)]
        result = self.analyze("\n".join(four) + "\n")
        self.assertNotIn("password_spray", self.rules(result))

        five = [failed(f"Dec 18 10:00:0{i}", f"user{i}", "203.0.113.7") for i in range(5)]
        result = self.analyze("\n".join(five) + "\n")
        finding = self.finding(result, "password_spray", ip="203.0.113.7")
        self.assertEqual(finding["severity"], "high")
        self.assertEqual(finding["distinct_users"], 5)
        self.assertEqual(finding["count"], 5)

    def test_password_spray_outside_window_is_quiet(self):
        lines = []
        for index in range(5):
            hour = 10 + index
            lines.append(failed(f"Dec 18 {hour:02d}:00:00", f"user{index}", "203.0.113.7"))
        result = self.analyze("\n".join(lines) + "\n")
        self.assertNotIn("password_spray", self.rules(result))

    def test_brute_force_success_ip_scope(self):
        lines = [
            failed("Dec 18 02:31:02", "admin", "203.0.113.9"),
            failed("Dec 18 02:31:05", "deploy", "203.0.113.9"),
            failed("Dec 18 02:31:08", "test", "203.0.113.9"),
            accepted("Dec 18 02:31:12", "deploy", "203.0.113.9"),
        ]
        result = self.analyze("\n".join(lines) + "\n")
        finding = self.finding(result, "brute_force_success", user="deploy")
        self.assertEqual(finding["severity"], "high")
        self.assertEqual(finding["scope"], "ip")
        self.assertEqual(finding["count"], 3)
        self.assertEqual(finding["ip_failures"], 3)
        self.assertEqual(finding["evidence"][-1]["action"], "success")

    def test_brute_force_success_account_scope_across_ips(self):
        lines = [
            failed("Dec 18 10:00:00", "deploy", "203.0.113.9"),
            failed("Dec 18 10:00:10", "deploy", "203.0.113.10"),
            failed("Dec 18 10:00:20", "deploy", "203.0.113.11"),
            accepted("Dec 18 10:01:00", "deploy", "203.0.113.12"),
        ]
        result = self.analyze("\n".join(lines) + "\n")
        finding = self.finding(result, "brute_force_success", user="deploy")
        self.assertEqual(finding["scope"], "account")
        self.assertEqual(finding["account_failures"], 3)
        self.assertEqual(finding["ip_failures"], 0)

    def test_brute_force_success_both_scopes(self):
        lines = [
            failed("Dec 18 10:00:00", "deploy", "203.0.113.9"),
            failed("Dec 18 10:00:10", "deploy", "203.0.113.9"),
            failed("Dec 18 10:00:20", "deploy", "203.0.113.9"),
            accepted("Dec 18 10:01:00", "deploy", "203.0.113.9"),
        ]
        result = self.analyze("\n".join(lines) + "\n")
        finding = self.finding(result, "brute_force_success")
        self.assertEqual(finding["scope"], "ip+account")
        self.assertEqual(finding["count"], 3)

    def test_brute_force_success_threshold_and_window_boundaries(self):
        two_failures = [
            failed("Dec 18 10:00:00", "deploy", "203.0.113.9"),
            failed("Dec 18 10:00:10", "deploy", "203.0.113.9"),
            accepted("Dec 18 10:01:00", "deploy", "203.0.113.9"),
        ]
        result = self.analyze("\n".join(two_failures) + "\n")
        self.assertNotIn("brute_force_success", self.rules(result))

        old_failures = [
            failed("Dec 18 09:30:00", "deploy", "203.0.113.9"),
            failed("Dec 18 09:30:10", "deploy", "203.0.113.9"),
            failed("Dec 18 09:30:20", "deploy", "203.0.113.9"),
            accepted("Dec 18 10:00:00", "deploy", "203.0.113.9"),
        ]
        result = self.analyze("\n".join(old_failures) + "\n")
        self.assertNotIn("brute_force_success", self.rules(result))

    def test_success_after_failures_from_web_log(self):
        records = [
            {"timestamp": "2026-12-18T03:12:05+09:00", "user": "u@example.com",
             "src_ip": "203.0.113.44", "status": "login_failed"},
            {"timestamp": "2026-12-18T03:12:09+09:00", "user": "u@example.com",
             "src_ip": "203.0.113.44", "status": "login_failed"},
            {"timestamp": "2026-12-18T03:12:14+09:00", "user": "u@example.com",
             "src_ip": "203.0.113.44", "status": "login_failed"},
            {"timestamp": "2026-12-18T03:12:20+09:00", "user": "u@example.com",
             "src_ip": "203.0.113.44", "status": "success"},
        ]
        result = self.analyze(self.jsonl_text(records), name="web.jsonl")
        finding = self.finding(result, "brute_force_success", user="u@example.com")
        self.assertEqual(finding["scope"], "ip+account")

    def test_invalid_user_repeat_per_ip_and_account(self):
        per_ip = [
            sys_line("Dec 18 10:40:01", "Invalid user admin from 198.51.100.7 port 1"),
            sys_line("Dec 18 10:40:04", "Invalid user oracle from 198.51.100.7 port 2"),
            sys_line("Dec 18 10:40:07", "Invalid user test from 198.51.100.7 port 3"),
        ]
        result = self.analyze("\n".join(per_ip) + "\n")
        finding = self.finding(result, "invalid_user_repeat", scope="ip")
        self.assertEqual(finding["severity"], "medium")
        self.assertEqual(finding["count"], 3)
        self.assertNotIn("account", [f["scope"] for f in result["findings"]
                                     if f["rule"] == "invalid_user_repeat"])

        across_ips = [
            sys_line("Dec 18 10:40:01", "Invalid user ghost from 198.51.100.7 port 1"),
            sys_line("Dec 18 10:40:04", "Invalid user ghost from 198.51.100.8 port 2"),
            sys_line("Dec 18 10:40:07", "Invalid user ghost from 198.51.100.7 port 3"),
        ]
        result = self.analyze("\n".join(across_ips) + "\n")
        account = self.finding(result, "invalid_user_repeat", scope="account", user="ghost")
        self.assertEqual(account["count"], 3)
        self.assertEqual(account["distinct_ips"], 2)

    def test_invalid_user_repeat_below_threshold_is_quiet(self):
        lines = [
            sys_line("Dec 18 10:40:01", "Invalid user admin from 198.51.100.7 port 1"),
            sys_line("Dec 18 10:40:04", "Invalid user oracle from 198.51.100.7 port 2"),
        ]
        result = self.analyze("\n".join(lines) + "\n")
        self.assertNotIn("invalid_user_repeat", self.rules(result))

    def test_off_hours_success_boundaries(self):
        # 05:59 KST는 심야, 06:00 KST는 아님
        night = accepted("Dec 18 05:59:59", "deploy", "192.0.2.10")
        result = self.analyze(night + "\n")
        finding = self.finding(result, "success_off_hours", user="deploy")
        self.assertEqual(finding["severity"], "medium")
        self.assertEqual(finding["count"], 1)

        day = accepted("Dec 18 06:00:00", "deploy", "192.0.2.10")
        result = self.analyze(day + "\n")
        self.assertNotIn("success_off_hours", self.rules(result))

    def test_off_hours_uses_site_tz_for_utc_timestamp(self):
        # 17:30Z = 다음날 02:30 KST
        records = [
            {"timestamp": "2026-12-17T17:30:00Z", "user": "u@example.com",
             "src_ip": "192.0.2.10", "status": "success"},
        ]
        result = self.analyze(self.jsonl_text(records), name="web.jsonl")
        self.assertIn("success_off_hours", self.rules(result))

    def test_custom_night_hours_wrap_midnight(self):
        config = auth.AuthTriageConfig(site_tz="Asia/Seoul", syslog_year=2026,
                                       night_hours="22:00-06:00")
        for ts, expected in [
            ("Dec 18 21:59:59", False),
            ("Dec 18 22:00:00", True),
            ("Dec 18 23:30:00", True),
            ("Dec 18 02:00:00", True),
            ("Dec 18 06:00:00", False),
        ]:
            result = self.analyze(accepted(ts, "deploy", "192.0.2.10") + "\n", config=config)
            self.assertEqual("success_off_hours" in self.rules(result), expected, ts)

    def test_new_ip_success_requires_first_appearance_success(self):
        first_success = [
            failed("Dec 18 10:00:00", "deploy", "203.0.113.20"),
            accepted("Dec 18 10:01:00", "deploy", "203.0.113.20"),
        ]
        result = self.analyze("\n".join(first_success) + "\n")
        self.assertNotIn("success_new_ip", self.rules(result))

        brand_new = [
            accepted("Dec 18 10:01:00", "deploy", "203.0.113.21"),
            accepted("Dec 18 10:02:00", "deploy", "203.0.113.21"),
        ]
        result = self.analyze("\n".join(brand_new) + "\n")
        finding = self.finding(result, "success_new_ip", ip="203.0.113.21")
        self.assertEqual(finding["severity"], "medium")
        self.assertEqual(finding["count"], 2)

    def test_new_ip_success_skips_allowed_networks(self):
        config = auth.AuthTriageConfig(
            site_tz="Asia/Seoul", syslog_year=2026,
            allow_networks=[auth.ipaddress.ip_network("192.0.2.0/24")],
        )
        allowed = accepted("Dec 18 10:00:00", "deploy", "192.0.2.10")
        result = self.analyze(allowed + "\n", config=config)
        self.assertNotIn("success_new_ip", self.rules(result))
        self.assertNotIn("success_untrusted_ip", self.rules(result))

        outside = accepted("Dec 18 10:00:00", "deploy", "203.0.113.5")
        result = self.analyze(outside + "\n", config=config)
        self.assertIn("success_new_ip", self.rules(result))
        finding = self.finding(result, "success_untrusted_ip", ip="203.0.113.5")
        self.assertEqual(finding["severity"], "high")

    def test_untrusted_ip_rule_requires_allow_list(self):
        outside = accepted("Dec 18 10:00:00", "deploy", "203.0.113.5")
        result = self.analyze(outside + "\n")
        self.assertNotIn("success_untrusted_ip", self.rules(result))

    def test_mask_private_hides_private_and_reserved_ips(self):
        config = auth.AuthTriageConfig(site_tz="Asia/Seoul", syslog_year=2026, mask_private=True)
        lines = [
            failed("Dec 18 02:00:00", "root", "10.20.30.40"),
            failed("Dec 18 02:00:01", "root", "10.20.30.40"),
            failed("Dec 18 02:00:02", "root", "10.20.30.40"),
            failed("Dec 18 02:00:03", "root", "10.20.30.40"),
            failed("Dec 18 02:00:04", "root", "10.20.30.40"),
            accepted("Dec 18 10:01:00", "deploy", "8.8.8.8"),
        ]
        result = self.analyze("\n".join(lines) + "\n", config=config)
        finding = self.finding(result, "brute_force_ip", ip="10.x.x.x")
        for row in finding["evidence"]:
            self.assertEqual(row["ip"], "10.x.x.x")
        text = json.dumps(result, ensure_ascii=False)
        self.assertNotIn("10.20.30.40", text)
        new_ip = self.finding(result, "success_new_ip", ip="8.8.8.8")
        self.assertEqual(new_ip["ip"], "8.8.8.8")

    def test_summary_sorting_and_top_ips(self):
        lines = [
            failed("Dec 18 02:00:00", "root", "203.0.113.5"),
            failed("Dec 18 02:00:01", "root", "203.0.113.5"),
            failed("Dec 18 02:00:02", "root", "203.0.113.5"),
            failed("Dec 18 02:00:03", "root", "203.0.113.5"),
            failed("Dec 18 02:00:04", "root", "203.0.113.5"),
            accepted("Dec 18 03:00:00", "deploy", "192.0.2.10"),
        ]
        result = self.analyze("\n".join(lines) + "\n")
        severities = [item["severity"] for item in result["findings"]]
        self.assertEqual(severities, sorted(severities, key=lambda s: auth.SEVERITY_RANK[s]))
        self.assertEqual(result["findings"][0]["severity"], "high")
        self.assertEqual(result["summary"]["by_rule"]["brute_force_ip"], 1)
        self.assertEqual(result["summary"]["top_source_ips"][0]["ip"], "203.0.113.5")
        self.assertEqual(result["summary"]["top_source_ips"][0]["failures"], 5)
        self.assertEqual(result["source"]["success_events"], 1)
        self.assertEqual(result["source"]["failure_events"], 5)

    def test_analyze_empty_events(self):
        result = auth.analyze([], self.config)
        self.assertEqual(result["summary"]["finding_count"], 0)
        self.assertEqual(result["source"]["events"], 0)
        self.assertIn("탐지된 항목 없음", auth.to_markdown(result))


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


class CliTests(AuthTestBase):
    def _run(self, argv):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = auth.main(argv)
        return code, out.getvalue(), err.getvalue()

    def _sample_text(self):
        return "\n".join([
            failed(f"Dec 18 02:00:0{i}", "root", "203.0.113.5") for i in range(5)
        ]) + "\n"

    def test_markdown_to_file_and_fail_on_high(self):
        path = self.write(self._sample_text())
        target = self.root / "out" / "auth.md"
        code, _, err = self._run([
            str(path), "--format", "md", "-o", str(target),
            "--syslog-year", "2026", "--fail-on", "high",
        ])
        self.assertEqual(code, 1)
        text = target.read_text(encoding="utf-8")
        self.assertIn("# 인증 로그 트리아지", text)
        self.assertIn("brute_force_ip", text)
        self.assertIn("결과 저장", err)

    def test_json_stdout_schema_and_keys(self):
        path = self.write(self._sample_text())
        code, out, _ = self._run([
            str(path), "--format", "json", "--syslog-year", "2026", "--fail-on", "high",
        ])
        self.assertEqual(code, 1)
        result = json.loads(out)
        self.assertEqual(result["schema"], "forenzer.auth_log_triage/1")
        self.assertEqual(result["tool"], "forenzer_dfir.auth_log_triage")
        self.assertIn("findings", result)
        self.assertIn("summary", result)
        self.assertIn("source", result)
        self.assertEqual(result["config"]["night_hours"], "00:00-06:00")

    def test_json_flag_alias(self):
        path = self.write(self._sample_text())
        code, out, _ = self._run([str(path), "--json", "--syslog-year", "2026"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["schema"], "forenzer.auth_log_triage/1")

    def test_console_quiet_case_exit_zero(self):
        path = self.write(failed("Dec 18 10:00:00", "root", "203.0.113.5") + "\n")
        code, out, _ = self._run([str(path), "--syslog-year", "2026"])
        self.assertEqual(code, 0)
        self.assertIn("확인 항목 0건", out)

    def test_missing_file_exit_two(self):
        code, _, err = self._run([str(self.root / "missing.log")])
        self.assertEqual(code, 2)
        self.assertIn("오류:", err)

    def test_invalid_night_hours_exit_two(self):
        path = self.write(self._sample_text())
        code, _, err = self._run([str(path), "--night-hours", "25:00-26:00"])
        self.assertEqual(code, 2)
        self.assertIn("오류:", err)

    def test_invalid_site_tz_exit_two(self):
        path = self.write(self._sample_text())
        code, _, err = self._run([str(path), "--site-tz", "No/SuchZone"])
        self.assertEqual(code, 2)

    def test_broken_lines_still_exit_zero(self):
        text = "garbage\n" + failed("Dec 18 10:00:00", "root", "203.0.113.5") + "\nmore garbage\n"
        path = self.write(text)
        code, out, _ = self._run([str(path), "--syslog-year", "2026", "--format", "json"])
        self.assertEqual(code, 0)
        result = json.loads(out)
        self.assertEqual(result["source"]["unparsed_lines"], 2)
        self.assertEqual(result["summary"]["finding_count"], 0)

    def test_mask_private_and_allow_cidr_flags(self):
        cidr = self.write("192.0.2.0/24\n", name="allow.txt")
        lines = [
            accepted("Dec 18 10:00:00", "deploy", "203.0.113.5"),
            accepted("Dec 18 10:01:00", "deploy", "10.20.30.40"),
        ]
        path = self.write("\n".join(lines) + "\n")
        code, out, _ = self._run([
            str(path), "--syslog-year", "2026", "--allow-cidr", str(cidr),
            "--mask-private", "--format", "json",
        ])
        self.assertEqual(code, 0)
        self.assertNotIn("10.20.30.40", out)
        self.assertNotIn("203.0.113.5", out)
        result = json.loads(out)
        rules = [item["rule"] for item in result["findings"]]
        self.assertIn("success_untrusted_ip", rules)

    def test_threshold_flags_change_detection(self):
        lines = [failed(f"Dec 18 10:00:0{i}", f"user{i}", "203.0.113.7") for i in range(3)]
        path = self.write("\n".join(lines) + "\n")
        code, out, _ = self._run([
            str(path), "--syslog-year", "2026", "--brute-threshold", "10",
            "--spray-accounts", "10", "--format", "json",
        ])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["summary"]["finding_count"], 0)

        code, out, _ = self._run([
            str(path), "--syslog-year", "2026", "--brute-threshold", "3",
            "--spray-accounts", "3", "--format", "json", "--fail-on", "high",
        ])
        self.assertEqual(code, 1)
        rules = {item["rule"] for item in json.loads(out)["findings"]}
        self.assertEqual(rules, {"brute_force_ip", "password_spray"})


# --------------------------------------------------------------------------
# 예제 자료
# --------------------------------------------------------------------------


class SampleTests(AuthTestBase):
    def setUp(self):
        super().setUp()
        self.sample_dir = Path(__file__).resolve().parent.parent / "examples" / "sample_auth"

    def _sample_result(self):
        config = auth.AuthTriageConfig(
            site_tz="Asia/Seoul",
            syslog_year=2026,
            allow_networks=auth.load_allow_networks(str(self.sample_dir / "allow-cidrs.txt")),
        )
        loaded = auth.load_events(self.sample_dir, config=config)
        return auth.analyze(loaded.events, config, loaded)

    def test_sample_files_load_and_detect_expected_rules(self):
        result = self._sample_result()
        self.assertEqual(len(result["source"]["files"]), 3)
        self.assertEqual(result["source"]["events"], 46)
        self.assertEqual(result["source"]["unparsed_lines"], 5)
        self.assertEqual(result["source"]["formats"], {"syslog": 26, "csv": 12, "jsonl": 8})
        rules = set(self.rules(result))
        self.assertEqual(
            rules,
            {
                "brute_force_ip",
                "password_spray",
                "brute_force_success",
                "invalid_user_repeat",
                "success_off_hours",
                "success_new_ip",
                "success_untrusted_ip",
            },
        )
        spray = self.finding(result, "password_spray", ip="198.51.100.23")
        self.assertEqual(spray["distinct_users"], 6)
        new_ip = self.finding(result, "success_new_ip", ip="203.0.113.60")
        self.assertEqual(new_ip["users"], ["junho.seo@example.com"])

    def test_sample_masked_output_has_no_raw_private_ips(self):
        config = auth.AuthTriageConfig(
            site_tz="Asia/Seoul",
            syslog_year=2026,
            mask_private=True,
            allow_networks=auth.load_allow_networks(str(self.sample_dir / "allow-cidrs.txt")),
        )
        loaded = auth.load_events(self.sample_dir, config=config)
        result = auth.analyze(loaded.events, config, loaded)
        text = json.dumps(result, ensure_ascii=False)
        for ip in ("192.168.10.20", "192.168.10.31", "192.168.10.44", "192.0.2.10", "203.0.113.5"):
            self.assertNotIn(ip, text)

    def test_sample_data_is_synthetic(self):
        allowed_networks = [
            auth.ipaddress.ip_network("192.0.2.0/24"),
            auth.ipaddress.ip_network("198.51.100.0/24"),
            auth.ipaddress.ip_network("203.0.113.0/24"),
            auth.ipaddress.ip_network("192.168.0.0/16"),
            auth.ipaddress.ip_network("10.0.0.0/8"),
        ]
        ip_pattern = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
        email_pattern = re.compile(r"[\w.+-]+@([\w.-]+)")
        for path in sorted(self.sample_dir.iterdir()):
            if not path.is_file() or path.suffix == ".txt":
                continue
            text = path.read_text(encoding="utf-8")
            for address in ip_pattern.findall(text):
                ip = auth.ipaddress.ip_address(address)
                self.assertTrue(
                    any(ip in network for network in allowed_networks),
                    f"{path.name}: 예약·사설 대역이 아닌 IP {address}",
                )
            for domain in email_pattern.findall(text):
                self.assertTrue(
                    domain.endswith("example.com"), f"{path.name}: 예제 도메인이 아닌 {domain}"
                )


if __name__ == "__main__":
    unittest.main()

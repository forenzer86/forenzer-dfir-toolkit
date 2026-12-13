import base64
import hashlib
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from email.header import Header
from io import StringIO
from pathlib import Path
from unittest import mock

from forenzer_dfir import email_forensics as ef

SAMPLES = Path(__file__).resolve().parent.parent / "examples" / "sample_email"

AUTH_PASS = (
    "mx.example.com; spf=pass smtp.mailfrom=example.com; "
    "dkim=pass header.d=example.com; dmarc=pass header.from=example.com"
)


def make_eml(
    *,
    from_value="Example 인사팀 <hr@example.com>",
    reply_to=None,
    return_path="<hr@example.com>",
    auth=AUTH_PASS,
    to="employee@example.com",
    subject="테스트 메일",
    body="본문입니다. https://example.com/notice/1 를 확인하세요.\n",
    attachments=(),
    received=(),
    date="Tue, 9 Dec 2026 02:15:44 +0900",
    message_id="<20261209021544.aaaa11@example.com>",
) -> bytes:
    """테스트용 .eml을 원문 텍스트로 만든다.

    EmailMessage로 만들면 표시 이름에 든 `@`나 `https:`를 다시 쓰면서
    헤더가 변형되므로, 실제 메일과 같은 모양을 유지하려고 직접 조립한다.
    """

    def enc(text: str) -> str:
        return Header(text, "utf-8").encode() if any(ord(ch) > 127 for ch in text) else text

    def attach(filename, maintype, subtype, payload) -> str:
        return (
            f'Content-Type: {maintype}/{subtype}; name="{filename}"\n'
            f'Content-Disposition: attachment; filename="{filename}"\n'
            "Content-Transfer-Encoding: base64\n\n"
            f"{base64.encodebytes(payload).decode('ascii').strip()}\n"
        )

    headers = []
    for hop in received:
        headers.append(f"Received: {hop}")
    if return_path is not None:
        headers.append(f"Return-Path: {return_path}")
    if auth:
        headers.append(f"Authentication-Results: {auth}")
    headers += [
        f"Message-ID: {message_id}",
        f"Date: {date}",
        f"From: {from_value if '<' in from_value else enc(from_value)}",
    ]
    if reply_to:
        headers.append(f"Reply-To: {reply_to}")
    headers += [
        f"To: {to}",
        f"Subject: {enc(subject)}",
        "MIME-Version: 1.0",
    ]

    body_part = (
        'Content-Type: text/plain; charset="utf-8"\n'
        "Content-Transfer-Encoding: base64\n\n"
        f"{base64.encodebytes(body.encode('utf-8')).decode('ascii').strip()}\n"
    )
    headers.append('Content-Type: multipart/mixed; boundary="test-boundary"')
    parts = [body_part] + [
        attach(filename, maintype, subtype, payload)
        for filename, maintype, subtype, payload in attachments
    ]
    text = "\n".join(headers) + "\n\n" + "".join(
        f"--test-boundary\n{part}\n" for part in parts
    ) + "--test-boundary--\n"
    return text.encode("utf-8")


class HeaderHelperTests(unittest.TestCase):
    def test_decode_encoded_word(self):
        encoded = Header("성명 확인 요청", "utf-8").encode()
        self.assertEqual(ef.decode_header_value(encoded), "성명 확인 요청")

    def test_registrable_domain(self):
        self.assertEqual(ef.registrable_domain("mail.example.com"), "example.com")
        self.assertEqual(ef.registrable_domain("it.support.example.co.kr"), "example.co.kr")
        self.assertEqual(ef.registrable_domain("example.com"), "example.com")
        self.assertEqual(ef.registrable_domain("localhost"), "localhost")

    def test_parse_datetime_header(self):
        moment = ef.parse_datetime_header("Tue, 9 Dec 2026 02:15:44 +0900")
        self.assertEqual(ef.iso_utc(moment), "2026-12-08T17:15:44Z")
        self.assertIsNone(ef.parse_datetime_header("not a date"))
        self.assertIsNone(ef.parse_datetime_header(None))

    def test_null_return_path(self):
        message = ef.BytesParser().parsebytes(make_eml(return_path="<>"))
        self.assertEqual(ef.parse_return_path(message), "<>")

    def test_address_list_decoded(self):
        message = ef.BytesParser().parsebytes(
            make_eml(from_value=f"{Header('보안팀', 'utf-8').encode()} <security@example.com>")
        )
        parsed = ef.parse_address_list(message, "From")
        self.assertEqual(parsed[0]["name"], "보안팀")
        self.assertEqual(parsed[0]["address"], "security@example.com")
        self.assertEqual(ef.address_domain(parsed[0]["address"]), "example.com")


class ReceivedTests(unittest.TestCase):
    def test_hops_are_listed_sender_to_receiver(self):
        data = make_eml(
            received=[
                "from mail.example-mailer.org (mail.example-mailer.org [203.0.113.77]) "
                "by mx.example.com with ESMTPS id 4A1B; Tue, 9 Dec 2026 02:15:47 +0900",
                "from relay.example-mailer.org (relay.example-mailer.org [192.0.2.10]) "
                "by mail.example-mailer.org with ESMTP id 1A2B; Tue, 9 Dec 2026 02:15:45 +0900",
            ]
        )
        message = ef.BytesParser().parsebytes(data)
        hops = ef.parse_received_hops(message)
        self.assertEqual([hop["hop"] for hop in hops], [1, 2])
        self.assertEqual(hops[0]["ip"], "192.0.2.10")
        self.assertEqual(hops[0]["from_host"], "relay.example-mailer.org")
        self.assertEqual(hops[0]["timestamp_utc"], "2026-12-08T17:15:45Z")
        self.assertEqual(hops[1]["ip"], "203.0.113.77")
        self.assertEqual(hops[1]["by_host"], "mx.example.com")

    def test_missing_received_is_empty(self):
        message = ef.BytesParser().parsebytes(make_eml())
        self.assertEqual(ef.parse_received_hops(message), [])


class FindingTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def analyse(self, **kwargs):
        path = self.root / "case.eml"
        path.write_bytes(make_eml(**kwargs))
        return ef.analyse_message(path)

    def rules(self, result):
        return [finding["rule"] for finding in result["findings"]]

    def test_clean_message_has_no_findings(self):
        result = self.analyse()
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["severity"], "none")
        self.assertEqual(result["from_domain"], "example.com")

    def test_reply_to_other_domain_is_flagged(self):
        result = self.analyse(reply_to="helpdesk@example-help.net")
        self.assertIn("reply_to_mismatch", self.rules(result))
        severity = {f["rule"]: f["severity"] for f in result["findings"]}
        self.assertEqual(severity["reply_to_mismatch"], "medium")

    def test_reply_to_subdomain_is_not_mismatch(self):
        result = self.analyse(reply_to="helpdesk@mail.example.com")
        self.assertNotIn("reply_to_mismatch", self.rules(result))

    def test_return_path_mismatch(self):
        result = self.analyse(return_path="<bounce@example-mailer.org>")
        self.assertIn("return_path_mismatch", self.rules(result))

    def test_spf_softfail_is_medium(self):
        result = self.analyse(auth="mx.example.com; spf=softfail smtp.mailfrom=example.com")
        severities = {f["rule"]: f["severity"] for f in result["findings"]}
        self.assertEqual(severities.get("spf_softfail"), "medium")
        self.assertEqual(result["auth_results"]["spf"], "softfail")
        self.assertIsNone(result["auth_results"]["dmarc"])

    def test_dmarc_fail_is_high(self):
        result = self.analyse(
            auth="mx.example.com; spf=fail smtp.mailfrom=example-mailer.org; "
                 "dkim=fail header.d=example.com; dmarc=fail header.from=example.com"
        )
        severities = {f["rule"]: f["severity"] for f in result["findings"]}
        self.assertEqual(severities["spf_fail"], "high")
        self.assertEqual(severities["dmarc_fail"], "high")
        self.assertEqual(severities["dkim_fail"], "medium")
        self.assertEqual(result["severity"], "high")

    def test_auth_results_missing_is_low(self):
        result = self.analyse(auth=None)
        self.assertIn("auth_results_missing", self.rules(result))
        severities = {f["rule"]: f["severity"] for f in result["findings"]}
        self.assertEqual(severities["auth_results_missing"], "low")

    def test_received_spf_header_fallback(self):
        data = make_eml(auth=None)
        data = data.replace(
            b"To: employee@example.com",
            b"Received-SPF: pass (example.com: domain of hr@example.com designates 192.0.2.20)\n"
            b"To: employee@example.com",
        )
        path = self.root / "spf.eml"
        path.write_bytes(data)
        result = ef.analyse_message(path)
        self.assertEqual(result["auth_results"]["spf"], "pass")

    def test_display_name_embedded_email(self):
        result = self.analyse(from_value="help@example-help.net <support@example.com>")
        severities = {f["rule"]: f["severity"] for f in result["findings"]}
        self.assertEqual(severities.get("display_name_email"), "high")

    def test_display_name_url(self):
        result = self.analyse(from_value="https://example.net/login <support@example.com>")
        self.assertIn("display_name_url", self.rules(result))

    def test_brand_name_with_matching_domain_is_not_flagged(self):
        with mock.patch.object(ef, "BRAND_KEYWORDS", ("examplebrand",)):
            result = self.analyse(
                from_value="ExampleBrand <hr@examplebrand.com>",
                return_path="<hr@examplebrand.com>",
            )
        self.assertNotIn("brand_impersonation", self.rules(result))

    def test_brand_impersonation(self):
        with mock.patch.object(ef, "BRAND_KEYWORDS", ("examplebrand",)):
            result = self.analyse(from_value="ExampleBrand 지원팀 <notice@example.com>")
        severities = {f["rule"]: f["severity"] for f in result["findings"]}
        self.assertEqual(severities.get("brand_impersonation"), "medium")

    def test_url_ip_literal_and_userinfo(self):
        result = self.analyse(
            body="http://192.0.2.77/login\nhttps://secure@example-check.example.net/a\n"
        )
        severities = {f["rule"]: f["severity"] for f in result["findings"]}
        self.assertEqual(severities.get("url_ip_literal"), "medium")
        self.assertEqual(severities.get("url_userinfo"), "high")
        self.assertEqual(len(result["urls"]), 2)
        self.assertEqual(result["urls"][0]["host"], "192.0.2.77")

    def test_punycode_url(self):
        result = self.analyse(body="https://xn--exmple-9ra.example.net/login\n")
        self.assertIn("url_punycode", self.rules(result))

    def test_attachment_hash_and_risk(self):
        payload = b"MZ\x90\x00synthetic"
        result = self.analyse(
            attachments=[("invoice.pdf.exe", "application", "octet-stream", payload)]
        )
        attachment = result["attachments"][0]
        self.assertEqual(attachment["filename"], "invoice.pdf.exe")
        self.assertEqual(attachment["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(attachment["size_bytes"], len(payload))
        self.assertEqual(attachment["severity"], "high")
        self.assertIn("attachment_double_extension", self.rules(result))

    def test_attachment_content_mismatch(self):
        result = self.analyse(
            attachments=[("notice.pdf", "application", "pdf", b"MZ\x90\x00not-a-pdf")]
        )
        severities = {f["rule"]: f["severity"] for f in result["findings"]}
        self.assertEqual(severities.get("attachment_content_mismatch"), "high")

    def test_attachment_bidi_filename(self):
        result = self.analyse(
            attachments=[("invoice\u202egnp.exe", "application", "octet-stream", b"MZ\x90\x00")]
        )
        self.assertIn("attachment_bidi", self.rules(result))

    def test_text_attachment_not_in_body_preview(self):
        result = self.analyse(
            body="본문만 보여야 합니다.\n",
            attachments=[("notes.txt", "text", "plain", "첨부 내용입니다.".encode("utf-8"))],
        )
        self.assertIn("본문만", result["body_preview"])
        self.assertNotIn("첨부 내용", result["body_preview"])


class SampleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = ef.analyse_paths([str(SAMPLES)])
        cls.by_name = {Path(item["path"]).name: item for item in cls.report["messages"]}

    def test_both_samples_parsed(self):
        self.assertEqual(self.report["summary"]["messages"], 2)
        self.assertEqual(self.report["errors"], [])

    def test_phishing_sample_signals(self):
        message = self.by_name["phishing_sample.eml"]
        rules = {finding["rule"] for finding in message["findings"]}
        for expected in (
            "reply_to_mismatch", "return_path_mismatch", "spf_fail", "dkim_fail",
            "dmarc_fail", "display_name_email", "url_ip_literal", "url_userinfo",
            "attachment_double_extension",
        ):
            self.assertIn(expected, rules)
        self.assertEqual(message["severity"], "high")
        self.assertEqual(message["auth_results"]["dmarc"], "fail")
        self.assertEqual([hop["ip"] for hop in message["received_hops"]],
                         ["192.0.2.10", "203.0.113.77"])
        filenames = [item["filename"] for item in message["attachments"]]
        self.assertEqual(filenames, ["보안정책_위반_내역.pdf.exe", "정책안내.pdf"])

    def test_phishing_attachment_hash_is_real(self):
        message = self.by_name["phishing_sample.eml"]
        exe = message["attachments"][0]
        expected = hashlib.sha256(
            b"MZ\x90\x00" + b"\x00" * 64 + b"SyntheticSample-NotExecutable"
        ).hexdigest()
        self.assertEqual(exe["sha256"], expected)

    def test_normal_sample_is_clean(self):
        message = self.by_name["normal_sample.eml"]
        self.assertEqual(message["findings"], [])
        self.assertEqual(message["severity"], "none")
        self.assertEqual(message["subject"], "12월 2주차 전사 공지")
        self.assertEqual(len(message["attachments"]), 1)
        self.assertEqual(message["attachments"][0]["filename"],
                         "meeting-notes-2026-12-08.txt")
        self.assertNotIn("주간회의 메모", message["body_preview"])

    def test_summary_counts(self):
        summary = self.report["summary"]
        self.assertEqual(summary["suspicious_messages"], 1)
        self.assertEqual(summary["by_severity"]["high"], 5)
        self.assertEqual(summary["by_severity"]["medium"], 4)
        self.assertEqual(summary["attachments"], 3)
        self.assertEqual(summary["risky_attachments"], 1)

    def test_markdown_report(self):
        text = ef.to_markdown(self.report)
        self.assertIn("# 메일 포렌식 분석 결과", text)
        self.assertIn("경로(Received, 발신 → 수신)", text)
        self.assertIn("attachment_double_extension", text)
        self.assertIn("읽는 법", text)


class CliTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.clean = self.root / "clean.eml"
        self.clean.write_bytes(make_eml())
        self.medium = self.root / "medium.eml"
        self.medium.write_bytes(make_eml(reply_to="helpdesk@example-help.net"))
        self.phish = self.root / "phish.eml"
        self.phish.write_bytes(
            make_eml(
                from_value="Microsoft 365 보안팀 <notice@example.com>",
                reply_to="helpdesk@example-help.net",
                return_path="<bounce@example-mailer.org>",
                auth="mx.example.com; spf=fail smtp.mailfrom=example-mailer.org; "
                     "dmarc=fail header.from=example.com",
                body="http://192.0.2.77/login\n",
            )
        )

    def tearDown(self):
        self._tmp.cleanup()

    def _run(self, argv):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = ef.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_json_output_to_file(self):
        target = self.root / "report.json"
        code, _, err = self._run([str(self.clean), "--format", "json", "-o", str(target)])
        self.assertEqual(code, 0)
        data = json.loads(target.read_text(encoding="utf-8"))
        self.assertEqual(data["schema"], ef.SCHEMA)
        self.assertEqual(data["summary"]["messages"], 1)
        self.assertIn("리포트 저장", err)

    def test_markdown_output(self):
        code, out, _ = self._run([str(self.phish), "--format", "markdown"])
        self.assertEqual(code, 0)
        self.assertIn("### 확인 항목", out)

    def test_fail_on_medium(self):
        code, _, _ = self._run([str(self.medium), "--fail-on", "medium"])
        self.assertEqual(code, 1)

    def test_fail_on_high_ignores_medium(self):
        code, _, _ = self._run([str(self.medium), "--fail-on", "high"])
        self.assertEqual(code, 0)

    def test_fail_on_high_hits_high(self):
        code, _, _ = self._run([str(self.phish), "--fail-on", "high"])
        self.assertEqual(code, 1)

    def test_fail_on_suspicious_alias(self):
        code, _, _ = self._run([str(self.medium), "--fail-on-suspicious"])
        self.assertEqual(code, 1)

    def test_clean_message_exits_zero(self):
        code, _, _ = self._run([str(self.clean), "--fail-on-suspicious"])
        self.assertEqual(code, 0)

    def test_defang_output(self):
        code, out, _ = self._run([str(self.phish), "--json", "--defang"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        values = " ".join(url["value"] for url in data["messages"][0]["urls"])
        self.assertIn("hxxp", values)
        self.assertIn("[.]", values)
        self.assertNotIn("http://192.0.2.77", values)

    def test_directory_input(self):
        code, out, _ = self._run([str(self.root), "--format", "json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["summary"]["messages"], 3)

    def test_empty_directory_fails(self):
        empty = self.root / "empty"
        empty.mkdir()
        code, _, err = self._run([str(empty)])
        self.assertEqual(code, 2)
        self.assertIn("오류", err)
        self.assertIn(".eml", err)

    def test_missing_path_fails(self):
        code, _, err = self._run([str(self.root / "nope.eml")])
        self.assertEqual(code, 2)
        self.assertIn("오류", err)


if __name__ == "__main__":
    unittest.main()

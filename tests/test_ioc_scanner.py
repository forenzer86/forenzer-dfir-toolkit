import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path

from forenzer_dfir import ioc_scanner as ioc

SHA256 = "9f2c1a77e5b4d0c3a1f8e6d2b9c4a7f0e3d5c8b1a2f4e6d8c0b2a4f6e8d0c2b4"
SHA1 = "2aae6c35c94fcfb415dbe95f408b9ce91ee846ed"
MD5 = "5d41402abc4b2a76b9719d911017c592"

SAMPLE = f"""
2026-12-01T09:12:03Z proxy src=10.20.4.31 dst=8.8.8.8:443 host=files.example.com
url=https://files.example.com/shared/q4-report.xlsx?token=abc
mail from=policy-notice@example.org to=finance.lead@example.com
hash sha256={SHA256} sha1={SHA1} md5={MD5}
update check http://cdn-update.example.net/pkg/agent.bin
noise config.json setup.exe main.py server.dll internal.example
ip 192.168.0.14 and 172.16.5.9 and 203.0.113.45 and 999.1.2.3 and 1.2.3.4.5
"""


class ExtractionTests(unittest.TestCase):
    def scan(self, text=SAMPLE, defanged=False, **kwargs):
        collector = ioc.IocCollector(**kwargs)
        ioc.scan_text(text, collector, "sample.log")
        return collector.results(defanged=defanged)

    def test_public_ip_extracted_without_glued_ports(self):
        result = self.scan()
        values = [row["value"] for row in result["ipv4"]]
        self.assertIn("8.8.8.8", values)
        self.assertNotIn("8.8.8.8:443", values)

    def test_private_and_invalid_ips_handled(self):
        values = [row["value"] for row in self.scan()["ipv4"]]
        self.assertIn("10.20.4.31", values)
        self.assertIn("192.168.0.14", values)
        self.assertNotIn("999.1.2.3", values)
        self.assertNotIn("1.2.3.4.5", values)

    def test_exclude_private_drops_non_public(self):
        values = [row["value"] for row in self.scan(exclude_private=True)["ipv4"]]
        self.assertIn("8.8.8.8", values)
        self.assertNotIn("10.20.4.31", values)
        self.assertNotIn("203.0.113.45", values)

    def test_mask_private_keeps_network_part(self):
        values = [row["value"] for row in self.scan(mask_private=True)["ipv4"]]
        self.assertIn("10.x.x.x", values)
        self.assertIn("192.168.x.x", values)
        self.assertIn("172.16.x.x", values)
        self.assertIn("8.8.8.8", values)

    def test_url_and_its_host(self):
        result = self.scan()
        urls = [row["value"] for row in result["url"]]
        self.assertIn("https://files.example.com/shared/q4-report.xlsx?token=abc", urls)
        domains = [row["value"] for row in result["domain"]]
        self.assertIn("files.example.com", domains)
        self.assertIn("cdn-update.example.net", domains)

    def test_email_not_counted_as_domain(self):
        result = self.scan()
        emails = [row["value"] for row in result["email"]]
        self.assertIn("finance.lead@example.com", emails)
        domains = [row["value"] for row in result["domain"]]
        self.assertNotIn("finance.lead@example.com", domains)
        self.assertIn("example.com", domains)

    def test_file_names_are_not_domains(self):
        domains = [row["value"] for row in self.scan()["domain"]]
        for noise in ("config.json", "setup.exe", "main.py", "server.dll"):
            self.assertNotIn(noise, domains)

    def test_hashes_not_confused_between_lengths(self):
        result = self.scan()
        self.assertEqual([row["value"] for row in result["sha256"]], [SHA256])
        self.assertEqual([row["value"] for row in result["sha1"]], [SHA1])
        self.assertEqual([row["value"] for row in result["md5"]], [MD5])

    def test_counts_and_files(self):
        result = self.scan(text="8.8.8.8 8.8.8.8 1.1.1.1")
        rows = {row["value"]: row for row in result["ipv4"]}
        self.assertEqual(rows["8.8.8.8"]["count"], 2)
        self.assertEqual(rows["8.8.8.8"]["files"], ["sample.log"])

    def test_defang(self):
        result = self.scan(defanged=True)
        urls = [row["value"] for row in result["url"]]
        self.assertTrue(urls[0].startswith("hxxps://files[.]example[.]com"))
        domains = [row["value"] for row in result["domain"]]
        self.assertIn("files[.]example[.]com", domains)
        ips = [row["value"] for row in result["ipv4"]]
        self.assertIn("8[.]8[.]8[.]8", ips)
        self.assertEqual(ioc.defang("a@b.example", "email"), "a[at]b[.]example")

    def test_type_subset(self):
        collector = ioc.IocCollector()
        ioc.scan_text(SAMPLE, collector)
        report = collector.results()
        self.assertTrue(report["sha256"])
        self.assertTrue(report["url"])


class ScanPathsTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        (self.root / "logs").mkdir()
        (self.root / "logs" / "a.log").write_text("src=8.8.4.4 host=evil.example.com\n", encoding="utf-8")
        (self.root / "logs" / "b.log").write_text("src=8.8.4.4\n", encoding="utf-8")
        (self.root / "image.png").write_bytes(b"\x89PNG\x00\x00binary")

    def tearDown(self):
        self._tmp.cleanup()

    def test_directory_scan_skips_binary_and_aggregates(self):
        report = ioc.scan_paths([str(self.root)])
        self.assertEqual(report["summary"]["scanned_files"], 2)
        self.assertEqual(report["summary"]["skipped_files"], 1)
        rows = {row["value"]: row for row in report["indicators"]["ipv4"]}
        self.assertEqual(rows["8.8.4.4"]["count"], 2)
        self.assertEqual(len(rows["8.8.4.4"]["files"]), 2)

    def test_exclude_pattern(self):
        report = ioc.scan_paths([str(self.root)], exclude=["b.log"])
        self.assertEqual(report["summary"]["scanned_files"], 1)

    def test_unknown_type_raises(self):
        with self.assertRaises(ValueError):
            ioc.scan_paths([str(self.root)], types=["ipv4", "filepath"])

    def test_markdown_report(self):
        report = ioc.scan_paths([str(self.root)])
        text = ioc.to_markdown(report)
        self.assertIn("# IOC 스캔 결과", text)
        self.assertIn("evil.example.com", text)
        self.assertIn("| 유형 | 개수 |", text)


class CliTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.log = self.root / "auth.log"
        self.log.write_text(
            "src=8.8.8.8 user=a@example.com host=evil.example.org\n", encoding="utf-8"
        )

    def tearDown(self):
        self._tmp.cleanup()

    def _run(self, argv):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = ioc.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_json_output_and_file(self):
        target = self.root / "report.json"
        code, _, err = self._run([str(self.log), "--format", "json", "-o", str(target)])
        self.assertEqual(code, 0)
        data = json.loads(target.read_text(encoding="utf-8"))
        self.assertEqual(data["summary"]["scanned_files"], 1)
        self.assertEqual(data["indicators"]["ipv4"][0]["value"], "8.8.8.8")
        self.assertIn("리포트 저장", err)

    def test_mutually_exclusive_private_options(self):
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
            ioc.main([str(self.log), "--exclude-private", "--mask-private"])

    def test_fail_on_ioc(self):
        code, _, _ = self._run([str(self.log), "--fail-on-ioc", "--format", "json"])
        self.assertEqual(code, 1)

    def test_console_output(self):
        code, out, _ = self._run([str(self.log)])
        self.assertEqual(code, 0)
        self.assertIn("[ioc]", out)


if __name__ == "__main__":
    unittest.main()

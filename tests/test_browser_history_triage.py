import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path

from forenzer_dfir import browser_history_triage as bh

UTC = dt.timezone.utc
KST = dt.timezone(dt.timedelta(hours=9))
WEBKIT_EPOCH = dt.datetime(1601, 1, 1, tzinfo=UTC)


def webkit_us(text: str) -> int:
    """'2026-12-21T14:42:10Z' 또는 '+09:00' 표기를 WebKit µs로."""
    moment = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    return int((moment - WEBKIT_EPOCH).total_seconds() * 1_000_000)


def make_sqlite(
    path: Path,
    *,
    urls=(),
    visits=(),
    downloads=(),
    chains=(),
    include_urls=True,
    include_visits=True,
    include_downloads=True,
    include_chains=True,
) -> Path:
    """테스트용 최소 Chrome History 스키마 SQLite를 만든다.

    urls: (id, url, title, last_visit_time)
    visits: (id, url_id, visit_time)
    downloads: (id, start_time, target_path, total_bytes, received_bytes, tab_url)
    chains: (id, url)
    """
    conn = sqlite3.connect(path)
    try:
        if include_urls:
            conn.execute(
                "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT,"
                " visit_count INTEGER, last_visit_time INTEGER)"
            )
        if include_visits:
            conn.execute(
                "CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER,"
                " visit_time INTEGER, transition INTEGER)"
            )
        if include_downloads:
            conn.execute(
                "CREATE TABLE downloads (id INTEGER PRIMARY KEY, target_path TEXT,"
                " current_path TEXT, start_time INTEGER, received_bytes INTEGER,"
                " total_bytes INTEGER, state INTEGER, danger_type INTEGER,"
                " mime_type TEXT, tab_url TEXT, site_url TEXT, referrer TEXT)"
            )
        if include_chains:
            conn.execute(
                "CREATE TABLE downloads_url_chains (id INTEGER, chain_index INTEGER,"
                " url TEXT, PRIMARY KEY (id, chain_index))"
            )
        for url_id, url, title, last_visit in urls:
            conn.execute(
                "INSERT INTO urls VALUES (?, ?, ?, ?, ?)",
                (url_id, url, title, 1, last_visit),
            )
        for visit_id, url_id, visit_time in visits:
            conn.execute(
                "INSERT INTO visits VALUES (?, ?, ?, ?)", (visit_id, url_id, visit_time, 0)
            )
        for download_id, start_time, target_path, total, received, tab_url in downloads:
            conn.execute(
                "INSERT INTO downloads VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    download_id, target_path, target_path + ".crdownload", start_time,
                    received, total, 1, 0, "", tab_url, "", "",
                ),
            )
        for download_id, url in chains:
            conn.execute(
                "INSERT INTO downloads_url_chains VALUES (?, ?, ?)", (download_id, 0, url)
            )
        conn.commit()
    finally:
        conn.close()
    return path


class BrowserTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.config = bh.BrowserTriageConfig(site_tz="Asia/Seoul")

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, text, name="history.csv"):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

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

    def events_from_csv(self, text, config=None, **kwargs):
        path = self.write(text)
        return bh.load_events(path, config=config or self.config, **kwargs)

    def analyze_csv(self, text, config=None, **kwargs):
        config = config or self.config
        loaded = self.events_from_csv(text, config=config, **kwargs)
        return bh.analyze(loaded.events, config, loaded)


# --------------------------------------------------------------------------
# 시각 변환
# --------------------------------------------------------------------------


class TimeTests(unittest.TestCase):
    def setUp(self):
        self.config = bh.BrowserTriageConfig(site_tz="Asia/Seoul")

    def test_webkit_epoch_conversion_utc_and_kst(self):
        moment = bh.webkit_to_datetime(webkit_us("2026-12-21T14:42:10Z"))
        self.assertEqual(bh.iso_utc(moment), "2026-12-21T14:42:10Z")
        self.assertEqual(
            moment.astimezone(KST).isoformat(timespec="seconds"),
            "2026-12-21T23:42:10+09:00",
        )

    def test_webkit_zero_negative_and_huge_are_invalid(self):
        for value in (0, -1, -webkit_us("2026-01-01T00:00:00Z"), 10**20, None, True, "abc"):
            with self.assertRaises(ValueError, msg=repr(value)):
                bh.webkit_to_datetime(value)

    def test_webkit_value_before_1990_is_invalid(self):
        # 1601-01-01 기준 1µs → 1601년, 브라우저 기록으로 볼 수 없다
        with self.assertRaises(ValueError):
            bh.webkit_to_datetime(1)
        # 1970-01-01 (Unix epoch)도 WebKit µs로는 1970년이라 허용 범위 밖
        with self.assertRaises(ValueError):
            bh.webkit_to_datetime(webkit_us("1970-01-01T00:00:00Z"))

    def test_parse_timestamp_auto_numeric_detection(self):
        expected = "2026-12-21T14:42:10Z"
        as_webkit = bh.parse_timestamp(str(webkit_us(expected)), self.config)
        self.assertEqual(bh.iso_utc(as_webkit), expected)
        unix_sec = dt.datetime.fromisoformat(expected.replace("Z", "+00:00")).timestamp()
        for value in (str(int(unix_sec)), str(int(unix_sec * 1000)), str(int(unix_sec * 1_000_000))):
            moment = bh.parse_timestamp(value, self.config)
            self.assertEqual(bh.iso_utc(moment), expected)

    def test_parse_timestamp_iso_naive_uses_site_tz(self):
        moment = bh.parse_timestamp("2026-12-21 23:42:10", self.config)
        self.assertEqual(bh.iso_utc(moment), "2026-12-21T14:42:10Z")
        moment = bh.parse_timestamp("2026-12-21T14:42:10Z", self.config)
        self.assertEqual(bh.iso_utc(moment), "2026-12-21T14:42:10Z")

    def test_parse_timestamp_explicit_formats(self):
        value = webkit_us("2026-12-21T14:42:10Z")
        self.assertEqual(
            bh.iso_utc(bh.parse_timestamp(value, self.config, fmt="webkit")),
            "2026-12-21T14:42:10Z",
        )
        unix_sec = int(dt.datetime.fromisoformat("2026-12-21T14:42:10+00:00").timestamp())
        self.assertEqual(
            bh.iso_utc(bh.parse_timestamp(unix_sec, self.config, fmt="unix")),
            "2026-12-21T14:42:10Z",
        )
        with self.assertRaises(ValueError):
            bh.parse_timestamp("2026-12-21 14:42:10", self.config, fmt="webkit")
        with self.assertRaises(ValueError):
            bh.parse_timestamp("2026-12-21 14:42:10", self.config, fmt="unix")
        with self.assertRaises(ValueError):
            bh.parse_timestamp("1797844930", self.config, fmt="iso")

    def test_parse_timestamp_rejects_zero_negative_and_out_of_range(self):
        for value in ("0", "-10", "12", "", None, "1600-01-01T00:00:00Z", "2200-01-01T00:00:00Z"):
            with self.assertRaises(ValueError, msg=repr(value)):
                bh.parse_timestamp(value, self.config)

    def test_night_hours_boundary(self):
        config = bh.BrowserTriageConfig(site_tz="Asia/Seoul", night_hours="22:00-06:00")
        night = lambda text: bh.is_night(dt.datetime.fromisoformat(text), config)
        self.assertFalse(night("2026-12-21T21:59:59+09:00"))
        self.assertTrue(night("2026-12-21T22:00:00+09:00"))
        self.assertTrue(night("2026-12-22T05:59:59+09:00"))
        self.assertFalse(night("2026-12-22T06:00:00+09:00"))
        # 13:00Z = 22:00 KST
        self.assertTrue(night("2026-12-21T13:00:00+00:00"))
        self.assertFalse(night("2026-12-21T12:59:59+00:00"))

    def test_night_hours_validation(self):
        for text in ("22:00-22:00", "25:00-06:00", "bad", "22:00"):
            with self.assertRaises(ValueError, msg=text):
                bh.BrowserTriageConfig(night_hours=text)
        with self.assertRaises(ValueError):
            bh.BrowserTriageConfig(site_tz="No/SuchZone")


# --------------------------------------------------------------------------
# 도메인·확장자 분류
# --------------------------------------------------------------------------


class ClassificationTests(unittest.TestCase):
    def test_extract_domain(self):
        self.assertEqual(bh.extract_domain("https://www.Example.com/path?q=1"), "example.com")
        self.assertEqual(bh.extract_domain("https://drive.google.com/drive/u/0"), "drive.google.com")
        self.assertEqual(bh.extract_domain("example.com/page"), "example.com")
        self.assertEqual(bh.extract_domain("chrome://history"), "")
        self.assertEqual(bh.extract_domain("file:///C:/tmp/a.txt"), "")
        self.assertEqual(bh.extract_domain(""), "")

    def test_classify_domain_categories(self):
        self.assertEqual(bh.classify_domain("drive.google.com"), "cloud_storage")
        self.assertEqual(bh.classify_domain("docs.google.com"), "cloud_storage")
        self.assertEqual(bh.classify_domain("wetransfer.com"), "file_sharing")
        self.assertEqual(bh.classify_domain("anydesk.com"), "remote_access")
        self.assertEqual(bh.classify_domain("torproject.org"), "anonymizer")
        self.assertEqual(bh.classify_domain("example.com"), "general")
        self.assertEqual(bh.classify_domain(""), "uncategorized")
        self.assertEqual(bh.classify_domain("notdrive.google.com"), "general")
        self.assertEqual(bh.classify_domain("evilgoogle.com"), "general")

    def test_upload_suspected_hint(self):
        self.assertTrue(bh.is_upload_suspected("https://drive.google.com/drive/u/0/upload", ""))
        self.assertTrue(bh.is_upload_suspected("https://example.com/", "파일 업로드"))
        self.assertFalse(bh.is_upload_suspected("https://drive.google.com/drive/home", "My Drive"))
        self.assertFalse(bh.is_upload_suspected("https://example.com/download/file", "Download"))

    def test_double_extension(self):
        self.assertTrue(bh.has_double_extension("report.pdf.exe"))
        self.assertTrue(bh.has_double_extension("invoice.docx.scr"))
        self.assertTrue(bh.has_double_extension("REPORT.PDF.EXE"))
        self.assertTrue(bh.has_double_extension("report.pdf.exe "))
        self.assertTrue(bh.has_double_extension("archive.zip.msi"))
        self.assertFalse(bh.has_double_extension("setup.exe"))
        self.assertFalse(bh.has_double_extension("rustdesk-1.2.3-x86_64.exe"))
        self.assertFalse(bh.has_double_extension("archive.tar.gz"))
        self.assertFalse(bh.has_double_extension("photo.jpg"))
        self.assertFalse(bh.has_double_extension("report.pdf"))
        self.assertFalse(bh.has_double_extension(""))


# --------------------------------------------------------------------------
# SQLite 로딩
# --------------------------------------------------------------------------


class SqliteLoadTests(BrowserTestBase):
    def test_visits_and_downloads_loaded(self):
        t1 = webkit_us("2026-12-21T14:42:10Z")
        t2 = webkit_us("2026-12-21T14:48:55Z")
        path = make_sqlite(
            self.root / "History",
            urls=[(1, "https://drive.google.com/drive/home", "My Drive", t1)],
            visits=[(11, 1, t1)],
            downloads=[(21, t2, r"C:\Users\analyst\Downloads\a.zip", 2048, 1024, "")],
            chains=[(21, "https://files.example.com/a.zip")],
        )
        loaded = bh.load_events(path, config=self.config)
        self.assertEqual(len(loaded.events), 2)
        self.assertEqual(loaded.formats, {"sqlite": 2})
        self.assertEqual(loaded.unparsed_rows, 0)
        self.assertEqual(loaded.invalid_timestamps, 0)

        visit, download = loaded.events
        self.assertEqual(visit.kind, "visit")
        self.assertEqual(visit.domain, "drive.google.com")
        self.assertEqual(visit.category, "cloud_storage")
        self.assertEqual(visit.time_utc, "2026-12-21T14:42:10Z")
        self.assertEqual(visit.title, "My Drive")
        self.assertEqual(visit.source_ref, f"{path}:visits:11")
        self.assertFalse(visit.upload_suspected)

        self.assertEqual(download.kind, "download")
        self.assertEqual(download.url, "https://files.example.com/a.zip")
        self.assertEqual(download.domain, "files.example.com")
        self.assertEqual(download.target_path, r"C:\Users\analyst\Downloads\a.zip")
        self.assertEqual(download.total_bytes, 2048)
        self.assertEqual(download.received_bytes, 1024)
        self.assertEqual(download.filename(), "a.zip")
        self.assertEqual(download.source_ref, f"{path}:downloads:21")

    def test_readonly_uri_original_unchanged_and_writes_rejected(self):
        t1 = webkit_us("2026-12-21T05:00:00Z")
        path = make_sqlite(
            self.root / "History",
            urls=[(1, "https://example.com/", "Example", t1)],
            visits=[(10, 1, t1)],
            downloads=[],
            chains=[],
        )
        before = hashlib.sha256(path.read_bytes()).hexdigest()
        mtime_before = path.stat().st_mtime_ns
        loaded = bh.load_events(path, config=self.config)
        self.assertEqual(len(loaded.events), 1)
        after = hashlib.sha256(path.read_bytes()).hexdigest()
        self.assertEqual(before, after)
        self.assertEqual(mtime_before, path.stat().st_mtime_ns)
        self.assertFalse((self.root / "History-wal").exists())

        conn = bh._connect_readonly(path)
        try:
            with self.assertRaises(sqlite3.OperationalError):
                conn.execute("INSERT INTO urls (url) VALUES ('https://example.org/')")
            with self.assertRaises(sqlite3.OperationalError):
                conn.execute("CREATE TABLE should_fail (x INTEGER)")
        finally:
            conn.close()
        self.assertEqual(before, hashlib.sha256(path.read_bytes()).hexdigest())

    def test_download_url_falls_back_to_tab_url_without_chains_table(self):
        t1 = webkit_us("2026-12-21T15:00:00Z")
        path = make_sqlite(
            self.root / "History",
            urls=[],
            visits=[],
            downloads=[
                (21, t1, r"C:\Downloads\rclone.exe", 10, 10,
                 "https://downloads.example.com/rclone.exe")
            ],
            include_chains=False,
        )
        loaded = bh.load_events(path, config=self.config)
        self.assertEqual(len(loaded.events), 1)
        self.assertEqual(loaded.events[0].url, "https://downloads.example.com/rclone.exe")
        self.assertEqual(loaded.events[0].domain, "downloads.example.com")

    def test_visit_falls_back_to_urls_last_visit_time(self):
        t1 = webkit_us("2026-12-21T15:00:00Z")
        path = make_sqlite(
            self.root / "History",
            urls=[(1, "https://example.com/last", "Last", t1)],
            include_visits=False,
            downloads=[],
        )
        loaded = bh.load_events(path, config=self.config)
        self.assertEqual(len(loaded.events), 1)
        self.assertEqual(loaded.events[0].url, "https://example.com/last")
        self.assertEqual(loaded.events[0].time_utc, "2026-12-21T15:00:00Z")
        self.assertEqual(loaded.events[0].source_ref, f"{path}:visits:1")

    def test_invalid_webkit_timestamps_are_skipped_and_counted(self):
        valid = webkit_us("2026-12-21T15:00:00Z")
        path = make_sqlite(
            self.root / "History",
            urls=[
                (1, "https://example.com/a", "A", 0),
                (2, "https://example.com/b", "B", 0),
                (3, "https://example.com/c", "C", 0),
                (4, "https://example.com/ok", "OK", valid),
            ],
            visits=[(1, 1, 0), (2, 2, -1), (3, 3, 9223372036854775807), (4, 4, valid)],
            downloads=[(21, 0, r"C:\Downloads\bad.exe", 1, 1, "")],
            chains=[(21, "https://example.com/bad.exe")],
        )
        loaded = bh.load_events(path, config=self.config)
        self.assertEqual(len(loaded.events), 1)
        self.assertEqual(loaded.events[0].url, "https://example.com/ok")
        self.assertEqual(loaded.invalid_timestamps, 4)

    def test_empty_db_is_valid_empty_result(self):
        path = make_sqlite(self.root / "History")
        loaded = bh.load_events(path, config=self.config)
        self.assertEqual(loaded.events, [])
        self.assertEqual(loaded.invalid_timestamps, 0)
        result = bh.analyze(loaded.events, self.config, loaded)
        self.assertEqual(result["summary"]["finding_count"], 0)
        self.assertEqual(result["source"]["first_event_utc"], "")
        self.assertEqual(result["timeline"], [])

    def test_db_without_known_tables_raises(self):
        path = self.root / "other.sqlite"
        conn = sqlite3.connect(path)
        conn.execute("CREATE TABLE t (x INTEGER)")
        conn.commit()
        conn.close()
        with self.assertRaises(ValueError):
            bh.load_events(path, config=self.config)

    def test_corrupt_sqlite_raises_value_error(self):
        path = self.root / "History"
        path.write_bytes(b"SQLite format 3\x00" + b"garbage" * 50)
        with self.assertRaises(ValueError):
            bh.load_events(path, config=self.config)

    def test_missing_file_raises(self):
        with self.assertRaises(FileNotFoundError):
            bh.load_events(self.root / "nope", config=self.config)


# --------------------------------------------------------------------------
# CSV 로딩
# --------------------------------------------------------------------------


class CsvLoadTests(BrowserTestBase):
    def test_unified_csv_with_aliases(self):
        text = "\n".join([
            "time,event,url,title,download_path,size,received_bytes,domain",
            "2026-12-21T23:42:10+09:00,visit,https://drive.google.com/drive/upload,업로드,,,",
            "2026-12-21T23:48:55+09:00,download,https://files.example.com/a.pdf.exe,보고서,"
            r"C:\Downloads\a.pdf.exe,1200,1100,",
            "2026-12-22T10:00:00+09:00,visit,,예제 사이트,,,,",
        ]) + "\n"
        # 마지막 줄은 url·target_path가 모두 없어 미해석으로 센다
        loaded = self.events_from_csv(text)
        self.assertEqual(len(loaded.events), 2)
        self.assertEqual(loaded.unparsed_rows, 1)
        self.assertEqual(loaded.formats, {"csv": 2})
        visit, download = loaded.events
        self.assertEqual(visit.kind, "visit")
        self.assertEqual(visit.domain, "drive.google.com")
        self.assertTrue(visit.upload_suspected)
        self.assertEqual(visit.source_ref, f"{self.root / 'history.csv'}:2")
        self.assertEqual(download.kind, "download")
        self.assertEqual(download.total_bytes, 1200)
        self.assertEqual(download.received_bytes, 1100)
        self.assertEqual(download.title, "")

    def test_download_only_csv_infers_kind_without_type_column(self):
        text = "\n".join([
            "timestamp,url,target_path,total_bytes",
            "2026-12-22T10:00:00+09:00,https://files.example.com/a.zip,C:/Downloads/a.zip,5000",
        ]) + "\n"
        loaded = self.events_from_csv(text)
        self.assertEqual(len(loaded.events), 1)
        self.assertEqual(loaded.events[0].kind, "download")
        self.assertEqual(loaded.events[0].total_bytes, 5000)

    def test_visit_only_csv_defaults_to_visit(self):
        text = "\n".join([
            "timestamp,url,title",
            "2026-12-22T10:00:00+09:00,https://example.com/,Example",
        ]) + "\n"
        loaded = self.events_from_csv(text)
        self.assertEqual(loaded.events[0].kind, "visit")
        self.assertEqual(loaded.events[0].domain, "example.com")

    def test_tab_delimited_tsv_and_custom_delimiter(self):
        tsv = "timestamp\ttype\turl\n2026-12-22T10:00:00+09:00\tvisit\thttps://example.com/\n"
        path = self.write(tsv, name="history.tsv")
        events = bh.load_events(path, config=self.config).events
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].url, "https://example.com/")

        semi = "timestamp;type;url\n2026-12-22T10:00:00+09:00;visit;https://example.com/\n"
        path = self.write(semi, name="semi.csv")
        events = bh.load_events(path, delimiter=";", config=self.config).events
        self.assertEqual(len(events), 1)

    def test_timestamp_format_options_for_csv(self):
        moment = "2026-12-21T14:42:10Z"
        unix_sec = int(dt.datetime.fromisoformat(moment.replace("Z", "+00:00")).timestamp())
        text = "\n".join([
            "timestamp,type,url",
            f"{webkit_us(moment)},visit,https://example.com/wk",
            f"{unix_sec},visit,https://example.com/unix",
        ]) + "\n"
        loaded = self.events_from_csv(text)
        self.assertEqual([e.time_utc for e in loaded.events], [moment, moment])
        config = bh.BrowserTriageConfig(timestamp_format="webkit")
        path = self.write(text)
        loaded = bh.load_events(path, config=config)
        self.assertEqual(len(loaded.events), 1)
        self.assertEqual(loaded.invalid_timestamps, 1)

    def test_invalid_rows_and_timestamps_counted(self):
        text = "\n".join([
            "timestamp,type,url",
            "not-a-time,visit,https://example.com/a",
            "0,visit,https://example.com/b",
            "2026-12-22T10:00:00+09:00,unknown,https://example.com/c",
            ",visit,https://example.com/d",
            "2026-12-22T10:00:00+09:00,visit,https://example.com/ok",
        ]) + "\n"
        loaded = self.events_from_csv(text)
        self.assertEqual(len(loaded.events), 1)
        self.assertEqual(loaded.events[0].url, "https://example.com/ok")
        self.assertEqual(loaded.invalid_timestamps, 2)
        self.assertEqual(loaded.unparsed_rows, 2)

    def test_csv_missing_required_headers_raises(self):
        path = self.write("url,title\nhttps://example.com/,Example\n")
        with self.assertRaises(ValueError):
            bh.load_events(path, config=self.config)
        path = self.write("timestamp,title\n2026-12-22T10:00:00+09:00,Example\n", name="no_url.csv")
        with self.assertRaises(ValueError):
            bh.load_events(path, config=self.config)

    def test_empty_csv_and_header_only_are_valid(self):
        path = self.write("", name="empty.csv")
        loaded = bh.load_events(path, config=self.config)
        self.assertEqual(loaded.events, [])
        path = self.write("timestamp,type,url\n", name="header.csv")
        loaded = bh.load_events(path, config=self.config)
        self.assertEqual(loaded.events, [])
        self.assertEqual(loaded.unparsed_rows, 0)

    def test_directory_loads_sqlite_and_csv_and_skips_noise(self):
        day = self.root / "sample"
        day.mkdir()
        (day / "history.csv").write_text(
            "timestamp,type,url\n2026-12-22T10:00:00+09:00,visit,https://example.com/csv\n",
            encoding="utf-8",
        )
        t1 = webkit_us("2026-12-22T01:00:00Z")
        make_sqlite(
            day / "History",
            urls=[(1, "https://example.com/db", "DB", t1)],
            visits=[(1, 1, t1)],
        )
        (day / "History-wal").write_bytes(b"noise")
        (day / "notes.txt").write_text("not browser history\n", encoding="utf-8")
        (day / ".hidden.csv").write_text("timestamp,url\n", encoding="utf-8")
        loaded = bh.load_events(day, config=self.config)
        self.assertEqual(len(loaded.files), 2)
        self.assertEqual(len(loaded.events), 2)
        self.assertEqual(loaded.formats, {"csv": 1, "sqlite": 1})
        self.assertEqual(
            {e.url for e in loaded.events},
            {"https://example.com/csv", "https://example.com/db"},
        )

    def test_empty_directory_raises(self):
        with self.assertRaises(FileNotFoundError):
            bh.load_events(self.root, config=self.config)

    def test_invalid_input_format_raises(self):
        path = self.write("timestamp,url\n2026-12-22T10:00:00+09:00,https://example.com/\n")
        with self.assertRaises(ValueError):
            bh.load_events(path, fmt="xml", config=self.config)


# --------------------------------------------------------------------------
# 탐지 규칙
# --------------------------------------------------------------------------


class DetectionTests(BrowserTestBase):
    def test_cloud_activity_and_upload_suspected(self):
        text = "\n".join([
            "timestamp,type,url,title",
            "2026-12-21T10:00:00+09:00,visit,https://drive.google.com/drive/home,My Drive",
            "2026-12-21T11:00:00+09:00,visit,https://drive.google.com/drive/u/0/upload,업로드",
            "2026-12-21T12:00:00+09:00,visit,https://wetransfer.com/,WeTransfer",
            "2026-12-21T13:00:00+09:00,visit,https://example.com/,Example",
        ]) + "\n"
        result = self.analyze_csv(text)
        activity = self.findings_named(result, "cloud_storage_activity")
        self.assertEqual({item["domain"] for item in activity}, {"drive.google.com", "wetransfer.com"})
        drive = self.finding(result, "cloud_storage_activity", domain="drive.google.com")
        self.assertEqual(drive["severity"], "medium")
        self.assertEqual(drive["count"], 2)
        self.assertEqual(drive["category"], "cloud_storage")
        self.assertEqual(drive["upload_suspected_count"], 1)
        wetransfer = self.finding(result, "cloud_storage_activity", domain="wetransfer.com")
        self.assertEqual(wetransfer["category"], "file_sharing")

        upload = self.findings_named(result, "cloud_upload_suspected")
        self.assertEqual(len(upload), 1)
        self.assertEqual(upload[0]["domain"], "drive.google.com")
        self.assertEqual(upload[0]["severity"], "high")
        self.assertEqual(upload[0]["count"], 1)
        self.assertNotIn("example.com", {item["domain"] for item in upload})

    def test_cloud_upload_not_triggered_by_normal_page(self):
        text = "\n".join([
            "timestamp,type,url,title",
            "2026-12-21T10:00:00+09:00,visit,https://drive.google.com/drive/home,My Drive",
            "2026-12-21T11:00:00+09:00,download,https://drive.google.com/uc?id=EX1,a.docx",
        ]) + "\n"
        result = self.analyze_csv(text)
        self.assertEqual(self.rules(result).count("cloud_upload_suspected"), 0)
        self.assertEqual(len(self.findings_named(result, "cloud_storage_activity")), 1)

    def test_suspicious_tool_downloads(self):
        text = "\n".join([
            "timestamp,type,url,target_path,total_bytes",
            "2026-12-21T10:00:00+09:00,download,https://anydesk.com/download/AnyDeskSetup.exe,"
            r"C:\Downloads\AnyDeskSetup.exe,1000",
            "2026-12-21T10:01:00+09:00,download,https://download.example.com/rclone-v1.67.zip,"
            r"C:\Downloads\rclone-v1.67.zip,1000",
            "2026-12-21T10:02:00+09:00,download,https://download.example.com/7z2408-x64.exe,"
            r"C:\Downloads\7z2408-x64.exe,1000",
            "2026-12-21T10:03:00+09:00,download,https://torproject.org/download/tor.exe,"
            r"C:\Downloads\tor.exe,1000",
            "2026-12-21T10:04:00+09:00,download,https://files.example.com/annual.pdf,"
            r"C:\Downloads\annual.pdf,1000",
        ]) + "\n"
        result = self.analyze_csv(text)
        tools = {
            item["tool"]: item for item in self.findings_named(result, "suspicious_tool_download")
        }
        self.assertEqual(set(tools), {"anydesk", "rclone", "7zip", "tor"})
        self.assertEqual(tools["anydesk"]["severity"], "high")
        self.assertEqual(tools["anydesk"]["domain"], "anydesk.com")
        self.assertEqual(tools["tor"]["domain"], "torproject.org")
        self.assertEqual(tools["tor"]["category"], "anonymizer")
        self.assertEqual(len(self.findings_named(result, "suspicious_tool_download")), 4)

    def test_match_tool_does_not_flag_ordinary_names(self):
        event = bh.BrowserEvent(
            time=dt.datetime(2026, 12, 21, tzinfo=UTC), kind="download",
            url="https://example.com/monitor_notes.docx", domain="example.com",
            target_path=r"C:\Downloads\monitor_notes.docx", category="general",
        )
        self.assertEqual(bh.match_tool(event), "")
        event = bh.BrowserEvent(
            time=dt.datetime(2026, 12, 21, tzinfo=UTC), kind="download",
            url="https://example.com/rclone.exe", domain="example.com",
            target_path=r"C:\Downloads\myrclone.exe", category="general",
        )
        self.assertEqual(bh.match_tool(event), "rclone")

    def test_risky_extension_and_double_extension(self):
        text = "\n".join([
            "timestamp,type,url,target_path,total_bytes",
            "2026-12-21T10:00:00+09:00,download,https://files.example.com/report.pdf.exe,"
            r"C:\Downloads\report.pdf.exe,1000",
            "2026-12-21T10:01:00+09:00,download,https://files.example.com/tool.EXE,"
            r"C:\Downloads\tool.EXE,1000",
            "2026-12-21T10:02:00+09:00,download,https://files.example.com/photo.jpg,"
            r"C:\Downloads\photo.jpg,1000",
            "2026-12-21T10:03:00+09:00,download,https://files.example.com/v1.2.3-setup.exe,"
            r"C:\Downloads\v1.2.3-setup.exe,1000",
        ]) + "\n"
        result = self.analyze_csv(text)
        risky = self.findings_named(result, "risky_extension_download")
        self.assertEqual(len(risky), 3)
        self.assertEqual({item["extension"] for item in risky}, {"exe"})
        double = self.findings_named(result, "double_extension_download")
        self.assertEqual(len(double), 1)
        self.assertEqual(double[0]["severity"], "high")
        self.assertEqual(double[0]["filename"], "report.pdf.exe")
        self.assertEqual(double[0]["count"], 1)

    def test_large_download_threshold_boundary(self):
        config = bh.BrowserTriageConfig(site_tz="Asia/Seoul", large_download_bytes=1000)
        text = "\n".join([
            "timestamp,type,url,target_path,total_bytes,received_bytes",
            "2026-12-21T10:00:00+09:00,download,https://files.example.com/exact.bin,"
            r"C:\Downloads\exact.bin,1000,1000",
            "2026-12-21T10:01:00+09:00,download,https://files.example.com/small.bin,"
            r"C:\Downloads\small.bin,999,999",
            "2026-12-21T10:02:00+09:00,download,https://files.example.com/partial.bin,"
            r"C:\Downloads\partial.bin,0,1500",
            "2026-12-21T10:03:00+09:00,download,https://files.example.com/unknown.bin,"
            r"C:\Downloads\unknown.bin,0,0",
        ]) + "\n"
        result = self.analyze_csv(text, config=config)
        large = self.findings_named(result, "large_download")
        self.assertEqual({item["filename"] for item in large}, {"exact.bin", "partial.bin"})
        self.assertEqual(large[0]["severity"], "medium")
        self.assertEqual(large[0]["bytes"], 1500)

        # 임계 0은 대용량 탐지를 끈다
        off = bh.BrowserTriageConfig(site_tz="Asia/Seoul", large_download_bytes=0)
        result = self.analyze_csv(text, config=off)
        self.assertEqual(self.findings_named(result, "large_download"), [])

    def test_off_hours_boundary_and_severity(self):
        config = bh.BrowserTriageConfig(site_tz="Asia/Seoul", night_hours="22:00-06:00")
        text = "\n".join([
            "timestamp,type,url,title",
            "2026-12-21T21:59:00+09:00,visit,https://example.com/a,day",
            "2026-12-21T22:00:00+09:00,visit,https://example.com/b,night-start",
            "2026-12-22T05:59:00+09:00,visit,https://example.com/c,night-end",
            "2026-12-22T06:00:00+09:00,visit,https://example.com/d,day-start",
            "2026-12-22T13:00:00Z,visit,https://example.com/e,night-utc",
        ]) + "\n"
        result = self.analyze_csv(text, config=config)
        off = self.finding(result, "off_hours_activity")
        self.assertEqual(off["count"], 3)  # 22:00, 05:59, 13:00Z(=22:00 KST)
        self.assertEqual(off["severity"], "low")
        self.assertEqual(off["visit_count"], 3)
        self.assertEqual(off["download_count"], 0)

        text_night_dl = text + (
            "2026-12-22T23:30:00+09:00,download,https://files.example.com/a.pdf,"
            r"C:\Downloads\a.pdf,100" + "\n"
        )
        result = self.analyze_csv(text_night_dl, config=config)
        off = self.finding(result, "off_hours_activity")
        self.assertEqual(off["count"], 4)
        self.assertEqual(off["severity"], "medium")
        self.assertEqual(off["download_count"], 1)

    def test_off_hours_custom_window_and_site_tz(self):
        text = "\n".join([
            "timestamp,type,url",
            "2026-12-21T23:30:00+09:00,visit,https://example.com/late",
            "2026-12-22T07:30:00+09:00,visit,https://example.com/morning",
        ]) + "\n"
        # 23:00-07:00이면 23:30은 심야, 07:30은 아님
        config = bh.BrowserTriageConfig(site_tz="Asia/Seoul", night_hours="23:00-07:00")
        result = self.analyze_csv(text, config=config)
        self.assertEqual(self.finding(result, "off_hours_activity")["count"], 1)

        # UTC 기준 16:00·20:00 KST는 07:00·11:00Z라 낮 시간
        text_utc_day = "\n".join([
            "timestamp,type,url",
            "2026-12-22T16:00:00+09:00,visit,https://example.com/afternoon",
            "2026-12-22T20:00:00+09:00,visit,https://example.com/evening",
        ]) + "\n"
        config = bh.BrowserTriageConfig(site_tz="UTC", night_hours="22:00-06:00")
        result = self.analyze_csv(text_utc_day, config=config)
        self.assertEqual(self.findings_named(result, "off_hours_activity"), [])

    def test_summary_domains_categories_and_timeline(self):
        text = "\n".join([
            "timestamp,type,url,title,target_path,total_bytes",
            "2026-12-21T10:00:00+09:00,visit,https://drive.google.com/,Drive,",
            "2026-12-21T09:00:00+09:00,download,https://drive.google.com/uc?id=1,Drive file,"
            r"C:\Downloads\a.zip,2000",
            "2026-12-21T11:00:00+09:00,visit,https://example.com/,Example,",
            "2026-12-21T12:00:00+09:00,visit,https://wetransfer.com/,WeTransfer,",
        ]) + "\n"
        result = self.analyze_csv(text)
        # 타임라인은 시간 오름차순
        times = [row["time_utc"] for row in result["timeline"]]
        self.assertEqual(times, sorted(times))
        self.assertEqual(len(result["timeline"]), 4)
        self.assertFalse(result["timeline_truncated"])

        top = result["summary"]["top_domains"]
        self.assertEqual(top[0]["domain"], "drive.google.com")
        self.assertEqual(top[0]["visits"], 1)
        self.assertEqual(top[0]["downloads"], 1)
        self.assertEqual(top[0]["total_bytes"], 2000)
        self.assertEqual(top[0]["category"], "cloud_storage")

        categories = result["summary"]["categories"]
        self.assertEqual(categories["cloud_storage"]["events"], 2)
        self.assertEqual(categories["cloud_storage"]["total_bytes"], 2000)
        self.assertEqual(categories["file_sharing"]["events"], 1)
        self.assertEqual(categories["general"]["events"], 1)
        self.assertEqual(result["summary"]["distinct_domains"], 3)
        self.assertEqual(result["summary"]["total_download_bytes"], 2000)

    def test_timeline_limit_and_evidence_limit(self):
        lines = ["timestamp,type,url,title"]
        for index in range(15):
            lines.append(
                f"2026-12-21T10:{index:02d}:00+09:00,visit,https://drive.google.com/p{index},Drive"
            )
        text = "\n".join(lines) + "\n"
        config = bh.BrowserTriageConfig(
            site_tz="Asia/Seoul", evidence_limit=3, timeline_limit=5
        )
        result = self.analyze_csv(text, config=config)
        self.assertEqual(len(result["timeline"]), 5)
        self.assertTrue(result["timeline_truncated"])
        cloud = self.finding(result, "cloud_storage_activity", domain="drive.google.com")
        self.assertEqual(cloud["count"], 15)
        self.assertEqual(len(cloud["evidence"]), 3)

    def test_findings_sorted_by_severity_high_first(self):
        text = "\n".join([
            "timestamp,type,url,title",
            "2026-12-21T10:00:00+09:00,visit,https://wetransfer.com/,WeTransfer",
            "2026-12-21T23:00:00+09:00,visit,https://example.com/,Example",
            "2026-12-21T10:05:00+09:00,download,https://files.example.com/a.pdf.exe,"
            r"C:\Downloads\a.pdf.exe,10",
        ]) + "\n"
        result = self.analyze_csv(text)
        ranks = [bh.SEVERITY_RANK[item["severity"]] for item in result["findings"]]
        self.assertEqual(ranks, sorted(ranks))
        self.assertEqual(result["findings"][0]["severity"], "high")

    def test_analyze_empty_events(self):
        result = bh.analyze([], self.config)
        self.assertEqual(result["schema"], bh.SCHEMA)
        self.assertEqual(result["summary"]["finding_count"], 0)
        self.assertEqual(result["source"]["events"], 0)
        self.assertEqual(result["timeline"], [])
        self.assertIn("# 브라우저 히스토리 트리아지", bh.to_markdown(result))


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


class CliTests(BrowserTestBase):
    def _run(self, args):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = bh.main([str(arg) for arg in args])
        return code, out.getvalue(), err.getvalue()

    def _sample_text(self):
        return "\n".join([
            "timestamp,type,url,title,target_path,total_bytes",
            "2026-12-21T10:00:00+09:00,visit,https://drive.google.com/drive/upload,업로드,,,",
            "2026-12-21T23:10:00+09:00,download,https://files.example.com/a.pdf.exe,"
            r",C:\Downloads\a.pdf.exe,1000",
        ]) + "\n"

    def test_markdown_out_file_and_fail_on_high(self):
        path = self.write(self._sample_text())
        target = self.root / "out" / "browser.md"
        code, out, err = self._run([
            path, "--format", "md", "--out", target, "--fail-on", "high",
        ])
        self.assertEqual(code, 1)
        text = target.read_text(encoding="utf-8")
        self.assertIn("# 브라우저 히스토리 트리아지", text)
        self.assertIn("cloud_upload_suspected", text)
        self.assertIn("double_extension_download", text)
        self.assertIn("결과 저장", err)
        self.assertEqual(out, "")

    def test_json_stdout_schema_and_keys(self):
        path = self.write(self._sample_text())
        code, out, _ = self._run([path, "--format", "json", "--fail-on", "high"])
        self.assertEqual(code, 1)
        result = json.loads(out)
        self.assertEqual(result["schema"], "forenzer.browser_history_triage/1")
        self.assertEqual(result["tool"], "forenzer_dfir.browser_history_triage")
        self.assertIn("findings", result)
        self.assertIn("summary", result)
        self.assertIn("source", result)
        self.assertIn("timeline", result)
        self.assertEqual(result["config"]["night_hours"], "22:00-06:00")
        self.assertEqual(result["source"]["unparsed_rows"], 0)

    def test_json_flag_and_output_alias(self):
        path = self.write(self._sample_text())
        code, out, _ = self._run([path, "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["schema"], bh.SCHEMA)

        target = self.root / "result.json"
        code, _, err = self._run([path, "--json", "-o", target])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(target.read_text(encoding="utf-8"))["schema"], bh.SCHEMA)
        self.assertIn("결과 저장", err)

        target2 = self.root / "result2.json"
        code, _, _ = self._run([path, "--json", "--output", target2])
        self.assertEqual(code, 0)
        self.assertTrue(target2.is_file())

    def test_console_quiet_case_exit_zero(self):
        path = self.write(
            "timestamp,type,url,title\n"
            "2026-12-22T10:00:00+09:00,visit,https://example.com/,Example\n"
        )
        code, out, _ = self._run([path])
        self.assertEqual(code, 0)
        self.assertIn("확인 항목 0건", out)

    def test_cli_threshold_flags(self):
        path = self.write(self._sample_text())
        code, out, _ = self._run([
            path, "--json", "--large-download-mb", "0", "--night-hours", "10:00-11:00",
        ])
        self.assertEqual(code, 0)
        result = json.loads(out)
        self.assertEqual(result["config"]["large_download_bytes"], 0)
        self.assertEqual(result["config"]["night_hours"], "10:00-11:00")
        # 10:00 방문이 심야 구간에 들어가고 23:10 다운로드는 빠진다
        off = [f for f in result["findings"] if f["rule"] == "off_hours_activity"][0]
        self.assertEqual(off["count"], 1)

    def test_missing_file_exit_two(self):
        code, _, err = self._run([self.root / "missing.csv"])
        self.assertEqual(code, 2)
        self.assertIn("오류:", err)

    def test_corrupt_sqlite_exit_two(self):
        path = self.root / "History.sqlite"
        path.write_bytes(b"SQLite format 3\x00" + b"broken" * 40)
        code, _, err = self._run([path, "--format", "json"])
        self.assertEqual(code, 2)
        self.assertIn("오류:", err)

    def test_invalid_options_exit_two(self):
        path = self.write(self._sample_text())
        for args in (
            [path, "--night-hours", "25:00-26:00"],
            [path, "--site-tz", "No/SuchZone"],
            [path, "--large-download-mb", "-1"],
            [path, "--timestamp-format", "unix", "--input-format", "csv",
             "--format", "json"],  # ISO 문자열을 Unix로 강제하면 전부 무효 시각 → 오류는 아니지만 확인용
        ):
            code, out, err = self._run(args)
            if "--timestamp-format" in args:
                self.assertEqual(code, 0)
                self.assertEqual(json.loads(out)["source"]["invalid_timestamps"], 2)
                continue
            self.assertEqual(code, 2, msg=args)
            self.assertIn("오류:", err)

    def test_sample_run_with_db_exit_zero(self):
        sample_dir = Path(__file__).resolve().parent.parent / "examples" / "sample_browser"
        db = self.root / "History"
        subprocess.run(
            [sys.executable, str(sample_dir / "make_sample_db.py"), str(db)],
            check=True, capture_output=True, text=True,
        )
        code, out, _ = self._run([sample_dir, db, "--format", "json"])
        self.assertEqual(code, 0)
        result = json.loads(out)
        self.assertEqual(result["source"]["events"], 22)
        self.assertTrue(result["findings"])


# --------------------------------------------------------------------------
# 예제 자료
# --------------------------------------------------------------------------


class SampleTests(BrowserTestBase):
    def setUp(self):
        super().setUp()
        self.sample_dir = Path(__file__).resolve().parent.parent / "examples" / "sample_browser"
        self.db = self.root / "History"
        subprocess.run(
            [sys.executable, str(self.sample_dir / "make_sample_db.py"), str(self.db)],
            check=True, capture_output=True, text=True,
        )

    def _sample_result(self):
        config = bh.BrowserTriageConfig(site_tz="Asia/Seoul")
        loaded = bh.load_events([self.sample_dir, self.db], config=config)
        return bh.analyze(loaded.events, config, loaded)

    def test_sample_files_load_and_detect_expected_rules(self):
        result = self._sample_result()
        self.assertEqual(len(result["source"]["files"]), 2)
        self.assertEqual(result["source"]["events"], 22)
        self.assertEqual(result["source"]["visit_events"], 12)
        self.assertEqual(result["source"]["download_events"], 10)
        self.assertEqual(result["source"]["formats"], {"csv": 11, "sqlite": 11})
        self.assertEqual(result["source"]["invalid_timestamps"], 0)
        self.assertEqual(result["source"]["unparsed_rows"], 0)
        self.assertEqual(
            set(self.rules(result)),
            {
                "cloud_storage_activity",
                "cloud_upload_suspected",
                "suspicious_tool_download",
                "risky_extension_download",
                "double_extension_download",
                "large_download",
                "off_hours_activity",
            },
        )
        self.assertEqual(
            {item["domain"] for item in self.findings_named(result, "cloud_storage_activity")},
            {"drive.google.com", "dropbox.com", "mega.nz", "wetransfer.com"},
        )
        self.assertEqual(
            {item["domain"] for item in self.findings_named(result, "cloud_upload_suspected")},
            {"drive.google.com", "dropbox.com"},
        )
        tools = {
            item["tool"] for item in self.findings_named(result, "suspicious_tool_download")
        }
        self.assertEqual(tools, {"anydesk", "7zip", "rustdesk", "rclone", "teamviewer"})
        double = self.findings_named(result, "double_extension_download")
        self.assertEqual({item["filename"] for item in double}, {"q4_payroll_2026.pdf.exe"})
        large = self.findings_named(result, "large_download")
        self.assertEqual({item["filename"] for item in large}, {"archive_2026-12.zip"})
        off = self.finding(result, "off_hours_activity")
        self.assertEqual(off["count"], 10)
        self.assertEqual(off["severity"], "medium")

    def test_sample_data_is_synthetic(self):
        allowed_networks = [
            ipaddress.ip_network("192.0.2.0/24"),
            ipaddress.ip_network("198.51.100.0/24"),
            ipaddress.ip_network("203.0.113.0/24"),
            ipaddress.ip_network("192.168.0.0/16"),
            ipaddress.ip_network("10.0.0.0/8"),
        ]
        allowed_public_services = {
            "drive.google.com", "wetransfer.com", "anydesk.com", "mega.nz",
            "dropbox.com", "teamviewer.com",
        }
        ip_pattern = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
        email_pattern = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+")

        loaded = bh.load_events([self.sample_dir, self.db], config=self.config)
        for event in loaded.events:
            if not event.domain:
                continue
            self.assertTrue(
                event.domain.endswith("example.com") or event.domain in allowed_public_services,
                f"예제가 아닌 도메인: {event.domain}",
            )
        texts = [self.sample_dir.joinpath("history_sample.csv").read_text(encoding="utf-8")]
        conn = sqlite3.connect(self.db)
        try:
            for table, column in (
                ("urls", "url"), ("urls", "title"), ("downloads", "target_path"),
                ("downloads_url_chains", "url"),
            ):
                for (value,) in conn.execute(f"SELECT {column} FROM {table}"):
                    texts.append(str(value))
        finally:
            conn.close()
        for text in texts:
            for address in ip_pattern.findall(text):
                ip = ipaddress.ip_address(address)
                self.assertTrue(
                    any(ip in network for network in allowed_networks),
                    f"예약·사설 대역이 아닌 IP: {address}",
                )
            self.assertFalse(email_pattern.search(text), f"이메일처럼 보이는 값: {text[:80]}")

    def test_sample_sqlite_generator_is_reproducible(self):
        db2 = self.root / "History2"
        subprocess.run(
            [sys.executable, str(self.sample_dir / "make_sample_db.py"), str(db2)],
            check=True, capture_output=True, text=True,
        )
        first = bh.load_events(self.db, config=self.config)
        second = bh.load_events(db2, config=self.config)
        self.assertEqual(
            [(e.kind, e.url, e.time_utc, e.target_path, e.total_bytes) for e in first.events],
            [(e.kind, e.url, e.time_utc, e.target_path, e.total_bytes) for e in second.events],
        )


if __name__ == "__main__":
    unittest.main()

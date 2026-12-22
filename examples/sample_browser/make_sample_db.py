#!/usr/bin/env python3
"""합성 Chrome/Edge History SQLite 샘플을 만든다.

실제 브라우저 기록이 아니라, 탐지 규칙 확인용으로 손으로 정한 방문·다운로드만
넣은 SQLite 파일이다. 시각은 2026-12-20 ~ 2026-12-22 (Asia/Seoul) 고정값이며,
WebKit epoch(1601-01-01 UTC 기준 마이크로초)으로 저장한다.
"""

from __future__ import annotations

import datetime as dt
import sqlite3
import sys
from pathlib import Path

UTC = dt.timezone.utc
KST = dt.timezone(dt.timedelta(hours=9))
WEBKIT_EPOCH = dt.datetime(1601, 1, 1, tzinfo=UTC)


def webkit(local_text: str) -> int:
    moment = dt.datetime.fromisoformat(local_text).replace(tzinfo=KST).astimezone(UTC)
    return int((moment - WEBKIT_EPOCH).total_seconds() * 1_000_000)


URLS = [
    (1, "https://portal.example.com/home", "Example 포털", webkit("2026-12-20T11:00:00")),
    (2, "https://mega.nz/", "MEGA", webkit("2026-12-20T23:30:00")),
    (3, "https://mega.nz/folder/EXAMPLE01", "MEGA folder", webkit("2026-12-21T01:05:00")),
    (4, "https://example.com/docs", "Example docs", webkit("2026-12-21T15:00:00")),
    (5, "https://dropbox.com/home", "Dropbox", webkit("2026-12-21T23:15:00")),
    (6, "https://dropbox.com/upload", "Dropbox - Upload files", webkit("2026-12-22T04:20:00")),
]

# (visit_id, url_id, local_time, transition)
VISITS = [
    (101, 1, "2026-12-20T11:00:00", 805306368),
    (102, 2, "2026-12-20T23:30:00", 805306368),
    (103, 3, "2026-12-21T01:05:00", 805306368),
    (104, 4, "2026-12-21T15:00:00", 805306368),
    (105, 5, "2026-12-21T23:15:00", 805306368),
    (106, 6, "2026-12-22T04:20:00", 805306368),
]

# (download_id, local_time, url, target_path, total_bytes, received_bytes, state, danger_type)
DOWNLOADS = [
    (
        201, "2026-12-21T23:40:00",
        "https://download.example.com/rustdesk/rustdesk-1.2.3-x86_64.exe",
        r"C:\Users\analyst\Downloads\rustdesk-1.2.3-x86_64.exe",
        41943040, 41943040, 1, 0,
    ),
    (
        202, "2026-12-22T01:20:00",
        "https://downloads.example.com/rclone/rclone-v1.67-windows-amd64.zip",
        r"C:\Users\analyst\Downloads\rclone-v1.67-windows-amd64.zip",
        26214400, 26214400, 1, 0,
    ),
    (
        203, "2026-12-22T09:30:00",
        "https://mega.nz/file/EXAMPLE02",
        r"C:\Users\analyst\Downloads\projects.docx",
        3145728, 3145728, 1, 0,
    ),
    (
        204, "2026-12-22T16:10:00",
        "https://teamviewer.com/download/TeamViewer_Setup.exe",
        r"C:\Users\analyst\Downloads\TeamViewer_Setup.exe",
        44040192, 44040192, 1, 0,
    ),
    (
        205, "2026-12-22T16:15:00",
        "https://files.example.com/invoices/invoice_2026-12.pdf",
        r"C:\Users\analyst\Downloads\invoice_2026-12.pdf",
        250000, 250000, 1, 0,
    ),
]


def build(target: Path) -> Path:
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        target.unlink()
    conn = sqlite3.connect(target)
    try:
        conn.executescript(
            """
            CREATE TABLE urls (
                id INTEGER PRIMARY KEY,
                url TEXT,
                title TEXT,
                visit_count INTEGER,
                typed_count INTEGER,
                last_visit_time INTEGER,
                hidden INTEGER
            );
            CREATE TABLE visits (
                id INTEGER PRIMARY KEY,
                url INTEGER,
                visit_time INTEGER,
                from_visit INTEGER,
                transition INTEGER
            );
            CREATE TABLE downloads (
                id INTEGER PRIMARY KEY,
                target_path TEXT,
                current_path TEXT,
                start_time INTEGER,
                received_bytes INTEGER,
                total_bytes INTEGER,
                state INTEGER,
                danger_type INTEGER,
                mime_type TEXT,
                tab_url TEXT,
                site_url TEXT,
                referrer TEXT
            );
            CREATE TABLE downloads_url_chains (
                id INTEGER,
                chain_index INTEGER,
                url TEXT,
                PRIMARY KEY (id, chain_index)
            );
            """
        )
        conn.executemany(
            "INSERT INTO urls VALUES (?, ?, ?, ?, ?, ?, ?)",
            [
                (url_id, url, title, 1, 0, last_visit, 0)
                for url_id, url, title, last_visit in URLS
            ],
        )
        conn.executemany(
            "INSERT INTO visits VALUES (?, ?, ?, ?, ?)",
            [
                (visit_id, url_id, webkit(local_time), 0, transition)
                for visit_id, url_id, local_time, transition in VISITS
            ],
        )
        for download_id, local_time, url, target_path, total, received, state, danger in DOWNLOADS:
            conn.execute(
                "INSERT INTO downloads VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    download_id, target_path, target_path + ".crdownload", webkit(local_time),
                    received, total, state, danger, "", "", "", "",
                ),
            )
            conn.execute(
                "INSERT INTO downloads_url_chains VALUES (?, ?, ?)", (download_id, 0, url)
            )
        conn.commit()
    finally:
        conn.close()
    return target


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    target = Path(argv[0]) if argv else Path("out/sample_browser/History")
    print(f"합성 History SQLite 생성: {build(target)}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

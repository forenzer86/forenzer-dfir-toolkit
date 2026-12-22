"""브라우저 히스토리 트리아지 — Chrome/Edge History·CSV에서 먼저 볼 흔적을 추린다.

Chrome/Edge ``History`` SQLite 사본(``urls``·``visits``·``downloads`` 테이블) 또는
같은 내용을 옮긴 CSV에서 방문·다운로드 이벤트를 읽어, 클라우드 스토리지·파일 공유
사이트 접속과 업로드 의심, 원격 제어·압축·유출 의심 도구 다운로드, 대용량 다운로드와
이중 확장자, 심야·업무 외 시간대 활동을 골라 Markdown/JSON으로 남긴다.

사용 예::

    # Chrome History 사본 한 파일을 Markdown 리포트로
    python3 -m forenzer_dfir.browser_history_triage History \\
        --format markdown --out browser-triage.md

    # 샘플 폴더(CSV + SQLite)를 함께 훑고, 심야 기준을 바꿔 High가 있으면 실패
    python3 -m forenzer_dfir.browser_history_triage examples/sample_browser \\
        --night-hours 22:00-06:00 --large-download-mb 100 --fail-on high --format json

SQLite는 ``?mode=ro`` URI로만 열어 원본을 바꾸지 않는다. Chrome/Edge의 시각 열은
WebKit epoch(1601-01-01 UTC 기준 마이크로초)이며, CSV 시각은 ISO 8601·Unix epoch·
WebKit 마이크로초를 자동으로 가려낸다(``--timestamp-format``으로 고정 가능). 표준
라이브러리만 쓰며 Python 3.9 이상에서 동작한다.

여기서 나오는 것은 확정된 유출·침해가 아니라 사람이 먼저 볼 후보다. 클라우드 사이트
접속은 정상 업무일 수 있고, 대용량 다운로드는 백업이나 설치 미디어일 수 있다.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import io
import json
import math
import re
import sqlite3
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit
from zoneinfo import ZoneInfo

from .common import ensure_parent, human_bytes, iso_utc, parse_datetime

UTC = dt.timezone.utc
SCHEMA = "forenzer.browser_history_triage/1"
SEVERITIES = ("high", "medium", "low")
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES)}
DEFAULT_SITE_TZ = "Asia/Seoul"
DEFAULT_NIGHT_HOURS = "22:00-06:00"
DEFAULT_LARGE_DOWNLOAD_MB = 100.0
DEFAULT_TIMELINE_LIMIT = 200

WEBKIT_EPOCH = dt.datetime(1601, 1, 1, tzinfo=UTC)
MIN_VALID = dt.datetime(1990, 1, 1, tzinfo=UTC)
MAX_VALID = dt.datetime(2100, 1, 1, tzinfo=UTC)

SQLITE_MAGIC = b"SQLite format 3\x00"
SQLITE_SUFFIXES = {".sqlite", ".sqlite3", ".db"}
CSV_SUFFIXES = {".csv", ".tsv"}
JOURNAL_SUFFIXES = {"-wal", "-shm", "-journal"}

# --------------------------------------------------------------------------
# 도메인 분류
# --------------------------------------------------------------------------

CLOUD_STORAGE_DOMAINS = (
    "drive.google.com", "docs.google.com", "drive.usercontent.google.com",
    "dropbox.com", "dropboxusercontent.com",
    "onedrive.live.com", "1drv.ms", "sharepoint.com",
    "mega.nz", "mega.io",
    "box.com", "pcloud.com", "icloud.com",
    "mybox.naver.com",
)
FILE_SHARING_DOMAINS = (
    "wetransfer.com", "we.tl", "sendspace.com", "sendgb.com", "smash.com",
    "swisstransfer.com", "filemail.com", "pixeldrain.com", "workupload.com",
    "ufile.io", "gofile.io", "file.io", "transfer.sh", "anonfiles.com",
    "mediafire.com", "zippyshare.com", "catbox.moe", "tmpfiles.org",
    "sendanywhere.com", "terabox.com",
)
REMOTE_ACCESS_DOMAINS = (
    "anydesk.com", "teamviewer.com", "rustdesk.com", "ultraviewer.net",
    "dwservice.net", "screenconnect.com", "connectwise.com",
    "supremocontrol.com", "meshcentral.com", "ngrok.com", "logmein.com",
    "radmin.com", "ammyy.com",
)
ANONYMIZER_DOMAINS = (
    "torproject.org", "tor2web.org", "onion.link", "protonvpn.com",
    "mullvad.net", "psiphon.ca", "nordvpn.com", "expressvpn.com",
)

DOMAIN_SUFFIX_CATEGORY: dict[str, str] = {}
for _suffix in CLOUD_STORAGE_DOMAINS:
    DOMAIN_SUFFIX_CATEGORY[_suffix] = "cloud_storage"
for _suffix in FILE_SHARING_DOMAINS:
    DOMAIN_SUFFIX_CATEGORY[_suffix] = "file_sharing"
for _suffix in REMOTE_ACCESS_DOMAINS:
    DOMAIN_SUFFIX_CATEGORY[_suffix] = "remote_access"
for _suffix in ANONYMIZER_DOMAINS:
    DOMAIN_SUFFIX_CATEGORY[_suffix] = "anonymizer"
_CATEGORY_SUFFIXES_SORTED = sorted(DOMAIN_SUFFIX_CATEGORY.items(), key=lambda pair: -len(pair[0]))

CLOUD_CATEGORIES = ("cloud_storage", "file_sharing")
CATEGORY_ORDER = ("cloud_storage", "file_sharing", "remote_access", "anonymizer", "general", "uncategorized")

# 업로드 화면으로 볼 만한 URL 경로·제목 조각
UPLOAD_HINTS = (
    "upload", "업로드", "sendfile", "send-file", "putfile", "file-put",
    "file_put", "share/create", "files/new",
)

# 원격 제어·익명화·압축·유출 의심 도구 표지 (파일명·URL·도메인에 적용)
TOOL_SIGNATURES = (
    ("anydesk", re.compile(r"(?:^|[^a-z0-9])anydesk(?:[^a-z0-9]|$)", re.IGNORECASE)),
    ("teamviewer", re.compile(r"(?:^|[^a-z0-9])teamviewer(?:[^a-z0-9]|$)", re.IGNORECASE)),
    ("rustdesk", re.compile(r"(?:^|[^a-z0-9])rustdesk(?:[^a-z0-9]|$)", re.IGNORECASE)),
    ("ultraviewer", re.compile(r"(?:^|[^a-z0-9])ultraviewer(?:[^a-z0-9]|$)", re.IGNORECASE)),
    ("dwservice", re.compile(r"(?:^|[^a-z0-9])dwservice(?:[^a-z0-9]|$)", re.IGNORECASE)),
    ("screenconnect", re.compile(r"(?:^|[^a-z0-9])screenconnect(?:[^a-z0-9]|$)", re.IGNORECASE)),
    ("meshagent", re.compile(r"(?:^|[^a-z0-9])mesh(?:central|agent)(?:[^a-z0-9]|$)", re.IGNORECASE)),
    ("rclone", re.compile(r"(?:^|[^a-z0-9])rclone(?:[^a-z0-9]|$)", re.IGNORECASE)),
    ("7zip", re.compile(r"(?:^|[^a-z0-9])(?:7-?zip|7z\d*)(?:[^a-z0-9]|$)", re.IGNORECASE)),
    ("tor", re.compile(r"(?:^|[^a-z0-9])tor(?:browser)?(?:[^a-z0-9]|$)", re.IGNORECASE)),
    ("ngrok", re.compile(r"(?:^|[^a-z0-9])ngrok(?:[^a-z0-9]|$)", re.IGNORECASE)),
)

# 실행·압축 파일 확장자 (다운로드 경고용)
RISKY_EXTENSIONS = {
    "exe", "msi", "msp", "zip", "7z", "rar", "tar", "gz", "cab", "iso", "img",
    "scr", "bat", "cmd", "com", "pif", "ps1", "vbs", "vbe", "js", "jse", "jar",
    "hta", "cpl", "dll", "lnk", "reg", "apk", "wsf", "wsh",
}
# 이중 확장자의 마지막 조각으로 쓰이는 실행 확장자
EXECUTABLE_FINAL_EXTENSIONS = {
    "exe", "scr", "bat", "cmd", "com", "pif", "js", "jse", "vbs", "vbe",
    "ps1", "msi", "msp", "lnk", "jar", "hta", "cpl", "reg", "dll", "xll",
    "wsf", "wsh", "application", "appref-ms",
}
# 이중 확장자에서 실행 확장자 앞에 오는 흔한 문서·압축·미디어 확장자
# (버전 번호 .1.2.exe 같은 파일명을 이중 확장자로 오인하지 않도록 제한한다)
DOUBLE_EXTENSION_PRECURSORS = {
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv",
    "hwp", "hwpx", "jpg", "jpeg", "png", "gif", "bmp", "tif", "tiff", "webp",
    "svg", "psd", "mp3", "wav", "mp4", "avi", "mkv", "mov", "wmv",
    "zip", "rar", "7z", "tar", "gz", "tgz", "iso", "img", "bin", "dmg",
    "html", "htm", "xml", "json", "log",
}

# --------------------------------------------------------------------------
# 설정
# --------------------------------------------------------------------------


def parse_night_hours(text: str) -> tuple[int, int]:
    """``22:00-06:00`` 같은 심야 구간을 분 단위 (시작, 끝)으로 바꾼다.

    끝 시각은 포함하지 않는다. 시작이 끝보다 늦으면 자정을 넘는 구간으로 본다.
    """
    match = re.fullmatch(
        r"\s*(\d{1,2})(?::(\d{2}))?\s*[-~]\s*(\d{1,2})(?::(\d{2}))?\s*", str(text)
    )
    if not match:
        raise ValueError(f"심야 시간 형식은 '22:00-06:00' 입니다: {text!r}")
    start_h, start_m = int(match.group(1)), int(match.group(2) or 0)
    end_h, end_m = int(match.group(3)), int(match.group(4) or 0)
    if not (0 <= start_h <= 23 and 0 <= start_m <= 59 and 0 <= end_h <= 23 and 0 <= end_m <= 59):
        raise ValueError(f"심야 시간 범위가 잘못되었습니다: {text!r}")
    start = start_h * 60 + start_m
    end = end_h * 60 + end_m
    if start == end:
        raise ValueError(f"심야 시간의 시작과 끝이 같습니다: {text!r}")
    return start, end


@dataclass
class BrowserTriageConfig:
    site_tz: str = DEFAULT_SITE_TZ
    night_hours: str = DEFAULT_NIGHT_HOURS
    large_download_bytes: int = int(DEFAULT_LARGE_DOWNLOAD_MB * 1024 * 1024)
    timestamp_format: str = "auto"  # CSV 전용: auto | webkit | unix | iso
    evidence_limit: int = 10
    timeline_limit: int = DEFAULT_TIMELINE_LIMIT

    def __post_init__(self):
        try:
            self.tzinfo = ZoneInfo(self.site_tz)
        except Exception as exc:  # ZoneInfoNotFoundError 포함
            raise ValueError(f"시간대를 해석할 수 없습니다: {self.site_tz!r}") from exc
        self.night_start, self.night_end = parse_night_hours(self.night_hours)
        if self.timestamp_format not in ("auto", "webkit", "unix", "iso"):
            raise ValueError(
                f"타임스탬프 형식은 auto, webkit, unix, iso 중 하나입니다: {self.timestamp_format!r}"
            )


def is_night(moment: dt.datetime, config: BrowserTriageConfig) -> bool:
    local = moment.astimezone(config.tzinfo)
    minutes = local.hour * 60 + local.minute
    if config.night_start < config.night_end:
        return config.night_start <= minutes < config.night_end
    return minutes >= config.night_start or minutes < config.night_end


# --------------------------------------------------------------------------
# 이벤트 모델
# --------------------------------------------------------------------------


@dataclass
class BrowserEvent:
    time: dt.datetime
    kind: str  # visit | download
    url: str = ""
    title: str = ""
    domain: str = ""
    category: str = "uncategorized"
    target_path: str = ""
    total_bytes: int = 0
    received_bytes: int = 0
    mime_type: str = ""
    state: str = ""
    danger_type: str = ""
    source_file: str = ""
    source_ref: str = ""
    order: int = 0
    raw_time: str = ""
    upload_suspected: bool = False

    @property
    def time_utc(self) -> str:
        return iso_utc(self.time)

    def time_local_text(self, tzinfo) -> str:
        return self.time.astimezone(tzinfo).isoformat(timespec="seconds")

    @property
    def effective_bytes(self) -> int:
        return self.total_bytes if self.total_bytes > 0 else self.received_bytes

    def filename(self) -> str:
        if self.target_path:
            name = re.split(r"[\\/]", self.target_path.rstrip("\\/"))[-1]
            if name:
                return name
        if self.url:
            try:
                path = urlsplit(self.url).path
            except ValueError:
                path = ""
            name = unquote(re.split(r"[\\/]", path.rstrip("/"))[-1]) if path else ""
            if name:
                return name
        return ""


@dataclass
class LoadResult:
    events: list = field(default_factory=list)
    files: list = field(default_factory=list)
    formats: Counter = field(default_factory=Counter)
    unparsed_rows: int = 0
    invalid_timestamps: int = 0


# --------------------------------------------------------------------------
# 시각 변환
# --------------------------------------------------------------------------


def _check_range(moment: dt.datetime) -> dt.datetime:
    if not (MIN_VALID <= moment <= MAX_VALID):
        raise ValueError(f"시각이 허용 범위(1990~2100)를 벗어났습니다: {iso_utc(moment)}")
    return moment


def webkit_to_datetime(value) -> dt.datetime:
    """Chrome/Edge WebKit 타임스탬프(1601-01-01 UTC 기준 마이크로초)를 UTC로."""
    if isinstance(value, bool) or value is None:
        raise ValueError("WebKit 타임스탬프가 아닙니다.")
    if isinstance(value, (int, float)):
        if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
            raise ValueError("WebKit 타임스탬프가 유한한 수가 아닙니다.")
        micros = int(value)
    else:
        text = str(value).strip()
        if not re.fullmatch(r"-?\d+(?:\.\d+)?", text):
            raise ValueError(f"WebKit 타임스탬프 형식이 아닙니다: {value!r}")
        micros = int(float(text)) if "." in text else int(text)
    if micros <= 0:
        raise ValueError(f"WebKit 타임스탬프가 0 이하입니다: {value!r}")
    try:
        moment = WEBKIT_EPOCH + dt.timedelta(microseconds=micros)
    except (OverflowError, ValueError) as exc:
        raise ValueError(f"WebKit 타임스탬프 범위를 넘었습니다: {value!r}") from exc
    return _check_range(moment)


def _unix_number_to_datetime(value: float) -> dt.datetime:
    if math.isnan(value) or math.isinf(value) or value <= 0:
        raise ValueError(f"Unix 시각이 올바르지 않습니다: {value!r}")
    if value >= 1e14:
        seconds = value / 1_000_000.0
    elif value >= 1e11:
        seconds = value / 1_000.0
    elif value >= 1e8:
        seconds = value
    else:
        raise ValueError(f"Unix 시각으로 보기 어려운 값입니다: {value!r}")
    try:
        moment = dt.datetime.fromtimestamp(seconds, UTC)
    except (OverflowError, OSError, ValueError) as exc:
        raise ValueError(f"Unix 시각을 변환할 수 없습니다: {value!r}") from exc
    return _check_range(moment)


def parse_timestamp(value, config: BrowserTriageConfig, fmt: str = "auto") -> dt.datetime:
    """CSV 시각 값을 timezone-aware UTC datetime으로 바꾼다.

    ``fmt``: ``webkit``(µs), ``unix``(초·밀리초·마이크로초 자동), ``iso``,
    ``auto``(숫자 크기로 WebKit/Unix를 가르고, 문자열은 ISO 8601로 읽는다).
    """
    if value is None:
        raise ValueError("빈 시각 값")
    text = str(value).strip()
    if not text:
        raise ValueError("빈 시각 값")
    numeric = bool(re.fullmatch(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?", text))

    if fmt == "webkit":
        return webkit_to_datetime(value if not isinstance(value, str) else text)
    if fmt == "unix":
        if not numeric:
            raise ValueError(f"Unix 시각이 숫자가 아닙니다: {value!r}")
        return _unix_number_to_datetime(float(text))
    if fmt == "iso":
        if numeric:
            raise ValueError(f"ISO 시각이 숫자입니다: {value!r}")
        return _check_range(parse_datetime(text, default_tz=config.tzinfo))

    # auto
    if numeric:
        number = float(text)
        if number <= 0:
            raise ValueError(f"시각이 0 이하입니다: {value!r}")
        if number >= 1e16:
            return webkit_to_datetime(number)
        return _unix_number_to_datetime(number)
    return _check_range(parse_datetime(text, default_tz=config.tzinfo))


# --------------------------------------------------------------------------
# 도메인·URL 분류
# --------------------------------------------------------------------------


def extract_domain(url: str) -> str:
    text = str(url or "").strip()
    if not text:
        return ""
    try:
        if "://" not in text and not text.startswith(("about:", "chrome:", "edge:", "file:")):
            parts = urlsplit("//" + text)
        else:
            parts = urlsplit(text)
        scheme = (parts.scheme or "").lower()
        if scheme and scheme not in ("http", "https", "ftp"):
            return ""
        host = (parts.hostname or "").lower().rstrip(".")
    except ValueError:
        return ""
    if host.startswith("www."):
        host = host[4:]
    return host


def classify_domain(domain: str) -> str:
    if not domain:
        return "uncategorized"
    for suffix, category in _CATEGORY_SUFFIXES_SORTED:
        if domain == suffix or domain.endswith("." + suffix):
            return category
    return "general"


def is_upload_suspected(url: str, title: str) -> bool:
    haystack = f"{url or ''} {title or ''}".lower()
    return any(hint in haystack for hint in UPLOAD_HINTS)


def _event_domain(url: str, explicit_domain: str = "") -> str:
    if explicit_domain:
        domain = str(explicit_domain).strip().lower().rstrip(".")
        if domain.startswith("www."):
            domain = domain[4:]
        return domain
    return extract_domain(url)


def _to_int(value) -> int:
    if value is None or isinstance(value, bool):
        return 0
    if isinstance(value, (int, float)):
        return max(0, int(value))
    text = str(value).strip().replace(",", "")
    if not text:
        return 0
    try:
        return max(0, int(float(text)))
    except ValueError:
        return 0


# --------------------------------------------------------------------------
# SQLite History 읽기 (읽기 전용)
# --------------------------------------------------------------------------

DOWNLOAD_COLUMNS = (
    "id", "target_path", "current_path", "start_time", "total_bytes",
    "received_bytes", "state", "danger_type", "mime_type", "tab_url",
    "site_url", "referrer",
)


def _connect_readonly(path: Path) -> sqlite3.Connection:
    resolved = path.resolve()
    uri = f"file:{quote(str(resolved), safe='/:=+')}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def _table_columns(conn: sqlite3.Connection, table: str) -> set | None:
    rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    if not rows:
        return None
    return {row[1] for row in rows}


def _load_sqlite(
    path: Path, config: BrowserTriageConfig, start_order: int
) -> tuple[list, int, int, Counter]:
    events: list = []
    unparsed = 0
    invalid = 0
    order = start_order
    source_file = str(path)

    conn = None
    try:
        conn = _connect_readonly(path)
        urls_cols = _table_columns(conn, "urls")
        visits_cols = _table_columns(conn, "visits")
        downloads_cols = _table_columns(conn, "downloads")
        if urls_cols is None and visits_cols is None and downloads_cols is None:
            raise ValueError(
                f"Chrome/Edge History 테이블(urls, visits, downloads)을 찾지 못했습니다: {path}"
            )

        # --- 방문 이력 ---
        visit_rows = []
        has_visits = (
            visits_cols is not None
            and urls_cols is not None
            and "visit_time" in visits_cols
            and "url" in visits_cols
            and {"id", "url"}.issubset(urls_cols)
        )
        if has_visits:
            visit_id_expr = "v.id" if "id" in visits_cols else "v.rowid"
            title_expr = "u.title" if "title" in urls_cols else "''"
            visit_rows = conn.execute(
                f"SELECT {visit_id_expr} AS visit_id, v.visit_time AS visit_time,"
                f" u.url AS url, {title_expr} AS title"
                f" FROM visits v LEFT JOIN urls u ON v.url = u.id"
                f" ORDER BY v.visit_time, {visit_id_expr}"
            ).fetchall()
        if not visit_rows and urls_cols is not None and "last_visit_time" in urls_cols and "url" in urls_cols:
            # visits 테이블이 없거나 비어 있으면 urls.last_visit_time으로 대신한다
            title_expr = "title" if "title" in urls_cols else "''"
            id_expr = "id" if "id" in urls_cols else "rowid"
            visit_rows = conn.execute(
                f"SELECT {id_expr} AS visit_id, last_visit_time AS visit_time,"
                f" url AS url, {title_expr} AS title FROM urls"
                f" WHERE last_visit_time IS NOT NULL AND last_visit_time > 0"
                f" ORDER BY last_visit_time, {id_expr}"
            ).fetchall()

        for row in visit_rows:
            raw_time = row["visit_time"]
            try:
                moment = webkit_to_datetime(raw_time)
            except ValueError:
                invalid += 1
                continue
            url = str(row["url"] or "")
            title = str(row["title"] or "")
            domain = extract_domain(url)
            category = classify_domain(domain)
            events.append(
                BrowserEvent(
                    time=moment,
                    kind="visit",
                    url=url,
                    title=title,
                    domain=domain,
                    category=category,
                    source_file=source_file,
                    source_ref=f"{source_file}:visits:{row['visit_id']}",
                    order=order,
                    raw_time=str(raw_time),
                    upload_suspected=(
                        category in CLOUD_CATEGORIES and is_upload_suspected(url, title)
                    ),
                )
            )
            order += 1

        # --- 다운로드 이력 ---
        if downloads_cols is not None:
            chain_map: dict = {}
            chain_cols = _table_columns(conn, "downloads_url_chains")
            if chain_cols is not None and {"id", "url"}.issubset(chain_cols):
                chain_order = "chain_index" if "chain_index" in chain_cols else "rowid"
                for chain in conn.execute(
                    f"SELECT id, url FROM downloads_url_chains ORDER BY id, {chain_order}"
                ):
                    chain_map.setdefault(chain["id"], str(chain["url"] or ""))

            id_expr = "id" if "id" in downloads_cols else "rowid"
            select_cols = []
            for name in DOWNLOAD_COLUMNS:
                if name in downloads_cols:
                    select_cols.append(name)
                elif name == "id":
                    select_cols.append(f"{id_expr} AS id")
                else:
                    select_cols.append(f"NULL AS {name}")
            rows = conn.execute(
                f"SELECT {', '.join(select_cols)} FROM downloads ORDER BY start_time, {id_expr}"
            ).fetchall()
            for row in rows:
                raw_time = row["start_time"]
                try:
                    moment = webkit_to_datetime(raw_time)
                except ValueError:
                    invalid += 1
                    continue
                download_id = row["id"]
                url = chain_map.get(download_id, "")
                if not url:
                    url = str(row["tab_url"] or row["site_url"] or row["referrer"] or "")
                target_path = str(row["target_path"] or row["current_path"] or "")
                domain = extract_domain(url)
                category = classify_domain(domain)
                events.append(
                    BrowserEvent(
                        time=moment,
                        kind="download",
                        url=url,
                        target_path=target_path,
                        domain=domain,
                        category=category,
                        total_bytes=_to_int(row["total_bytes"]),
                        received_bytes=_to_int(row["received_bytes"]),
                        mime_type=str(row["mime_type"] or ""),
                        state=str(row["state"] if row["state"] is not None else ""),
                        danger_type=str(
                            row["danger_type"] if row["danger_type"] is not None else ""
                        ),
                        source_file=source_file,
                        source_ref=f"{source_file}:downloads:{download_id}",
                        order=order,
                        raw_time=str(raw_time),
                        upload_suspected=(
                            category in CLOUD_CATEGORIES and is_upload_suspected(url, "")
                        ),
                    )
                )
                order += 1
    except sqlite3.DatabaseError as exc:
        raise ValueError(f"SQLite 히스토리 파일을 읽을 수 없습니다: {path}: {exc}") from exc
    finally:
        if conn is not None:
            conn.close()

    return events, unparsed, invalid, Counter({"sqlite": len(events)})


# --------------------------------------------------------------------------
# CSV 읽기
# --------------------------------------------------------------------------

CSV_ALIASES = {
    "time": (
        "timestamp", "time", "visit_time", "start_time", "datetime", "date", "ts",
        "event_time", "eventtime",
    ),
    "url": ("url", "uri", "link", "page_url", "tab_url", "site_url"),
    "title": ("title", "page_title", "name"),
    "kind": ("type", "kind", "event", "event_type", "action", "record_type"),
    "target_path": (
        "target_path", "current_path", "download_path", "path", "file_path",
        "filename", "file", "local_path",
    ),
    "total_bytes": ("total_bytes", "size", "bytes", "filesize", "file_size"),
    "received_bytes": ("received_bytes", "transferred_bytes"),
    "mime_type": ("mime_type", "mime"),
    "domain": ("domain", "host", "hostname"),
    "state": ("state", "download_state"),
    "danger_type": ("danger_type", "danger"),
}

VISIT_KIND_VALUES = {"visit", "visited", "visits", "page", "navigation", "url", "history"}
DOWNLOAD_KIND_VALUES = {"download", "downloaded", "downloads", "dl", "file", "saved"}


def _normal_key(value) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value or "").lower())


CSV_ALIAS_INDEX = {
    canonical: tuple(dict.fromkeys(_normal_key(alias) for alias in aliases))
    for canonical, aliases in CSV_ALIASES.items()
}


def _map_csv_row(header: list, row: list) -> dict:
    normalized = {}
    for name, value in zip(header, row):
        key = _normal_key(name)
        if key and key not in normalized and value is not None:
            normalized[key] = str(value).strip()
    mapped = {}
    for canonical, aliases in CSV_ALIAS_INDEX.items():
        for alias in aliases:
            if alias in normalized and normalized[alias] != "":
                mapped[canonical] = normalized[alias]
                break
    return mapped


def _sniff_csv(text: str, delimiter: str | None = None) -> tuple[bool, str]:
    first_line = next((line for line in text.splitlines() if line.strip()), "")
    if not first_line:
        return True, delimiter or ","
    chosen = delimiter or ("\t" if "\t" in first_line and "," not in first_line else ",")
    try:
        reader = csv.reader(io.StringIO(first_line), delimiter=chosen)
        header = next(reader)
    except (StopIteration, csv.Error):
        return False, chosen
    keys = {_normal_key(name) for name in header}
    has_time = bool(keys & set(CSV_ALIAS_INDEX["time"]))
    has_target = bool(keys & (set(CSV_ALIAS_INDEX["url"]) | set(CSV_ALIAS_INDEX["target_path"])))
    return (has_time and has_target), chosen


def _kind_from_value(value: str | None, mapped: dict) -> str | None:
    text = str(value or "").strip().lower()
    if text in VISIT_KIND_VALUES:
        return "visit"
    if text in DOWNLOAD_KIND_VALUES:
        return "download"
    if text:
        return None
    # type 열이 없으면 경로·크기 열 유무로 추정한다
    if mapped.get("target_path") and not mapped.get("title"):
        return "download"
    if mapped.get("target_path") and mapped.get("total_bytes") and not mapped.get("url"):
        return "download"
    return "visit"


def _load_csv(
    path: Path,
    config: BrowserTriageConfig,
    start_order: int,
    delimiter: str | None = None,
) -> tuple[list, int, int, Counter]:
    events: list = []
    unparsed = 0
    invalid = 0
    order = start_order
    source_file = str(path)
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    ok, chosen_delimiter = _sniff_csv(text, delimiter=delimiter)
    if not text.strip():
        return events, unparsed, invalid, Counter({"csv": 0})
    if not ok:
        raise ValueError(
            f"CSV 헤더에서 시각(timestamp) 열과 url·target_path 열을 찾지 못했습니다: {source_file}"
        )
    reader = csv.reader(io.StringIO(text), delimiter=chosen_delimiter)
    header = next(reader, [])
    header_keys = {_normal_key(name) for name in header}
    if not (header_keys & set(CSV_ALIAS_INDEX["time"])):
        raise ValueError(f"CSV 헤더에서 시각(timestamp) 열을 찾지 못했습니다: {source_file}")

    order = start_order
    for line_no, row in enumerate(reader, 2):
        if not any(cell.strip() for cell in row):
            continue
        mapped = _map_csv_row(header, row)
        kind = _kind_from_value(mapped.get("kind"), mapped)
        if kind is None:
            unparsed += 1
            continue
        if "time" not in mapped:
            unparsed += 1
            continue
        url = mapped.get("url", "")
        target_path = mapped.get("target_path", "")
        if not url and not target_path:
            unparsed += 1
            continue
        try:
            moment = parse_timestamp(mapped["time"], config, fmt=config.timestamp_format)
        except ValueError:
            invalid += 1
            continue
        title = mapped.get("title", "") if kind == "visit" else ""
        domain = _event_domain(url, mapped.get("domain", ""))
        category = classify_domain(domain)
        events.append(
            BrowserEvent(
                time=moment,
                kind=kind,
                url=url,
                title=title,
                domain=domain,
                category=category,
                target_path=target_path,
                total_bytes=_to_int(mapped.get("total_bytes", "")),
                received_bytes=_to_int(mapped.get("received_bytes", "")),
                mime_type=mapped.get("mime_type", ""),
                state=mapped.get("state", ""),
                danger_type=mapped.get("danger_type", ""),
                source_file=source_file,
                source_ref=f"{source_file}:{line_no}",
                order=order,
                raw_time=mapped["time"],
                upload_suspected=(
                    category in CLOUD_CATEGORIES
                    and is_upload_suspected(url, mapped.get("title", ""))
                ),
            )
        )
        order += 1

    return events, unparsed, invalid, Counter({"csv": len(events)})


# --------------------------------------------------------------------------
# 입력 로딩
# --------------------------------------------------------------------------


def _file_kind(path: Path) -> str | None:
    with path.open("rb") as handle:
        head = handle.read(16)
    if head.startswith(SQLITE_MAGIC):
        return "sqlite"
    suffix = path.suffix.lower()
    if suffix in CSV_SUFFIXES:
        return "csv"
    try:
        sample = path.read_text(encoding="utf-8-sig", errors="strict")[:4096]
    except (UnicodeDecodeError, OSError):
        return None
    if _sniff_csv(sample)[0]:
        return "csv"
    return None


def _iter_input_files(paths) -> list[Path]:
    if isinstance(paths, (str, Path)):
        paths = [paths]
    files: list[Path] = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            found = 0
            for child in sorted(path.iterdir()):
                if not child.is_file() or child.name.startswith("."):
                    continue
                if any(child.name.endswith(suffix) for suffix in JOURNAL_SUFFIXES):
                    continue
                if _file_kind(child) is None:
                    continue
                files.append(child)
                found += 1
            continue
        if not path.is_file():
            raise FileNotFoundError(f"브라우저 히스토리 파일이 없습니다: {path}")
        files.append(path)
    if not files:
        raise FileNotFoundError("읽을 브라우저 히스토리 파일이 없습니다.")
    return files


def load_events(
    paths,
    fmt: str = "auto",
    delimiter: str | None = None,
    config: BrowserTriageConfig | None = None,
) -> LoadResult:
    """SQLite History 또는 CSV에서 방문·다운로드 이벤트를 읽는다."""
    config = config or BrowserTriageConfig()
    fmt = (fmt or "auto").lower()
    if fmt not in ("auto", "sqlite", "csv"):
        raise ValueError(f"입력 형식은 auto, sqlite, csv 중 하나입니다: {fmt!r}")

    result = LoadResult()
    order = 0
    for path in _iter_input_files(paths):
        detected = fmt if fmt != "auto" else _file_kind(path)
        if detected is None:
            raise ValueError(f"입력 파일 형식을 판별할 수 없습니다: {path}")
        if detected == "sqlite":
            events, unparsed, invalid, formats = _load_sqlite(path, config, order)
        else:
            if path.suffix.lower() == ".tsv" and delimiter is None:
                delimiter = "\t"
            events, unparsed, invalid, formats = _load_csv(
                path, config, order, delimiter=delimiter
            )
        result.files.append(str(path))
        result.events.extend(events)
        result.unparsed_rows += unparsed
        result.invalid_timestamps += invalid
        for name, count in formats.items():
            if count:
                result.formats[name] += count
        order += len(events)
    result.events.sort(key=lambda item: (item.time, item.order))
    return result


# --------------------------------------------------------------------------
# 공통 헬퍼
# --------------------------------------------------------------------------


def display_domain(event: BrowserEvent) -> str:
    return event.domain or "-"


def _event_brief(event: BrowserEvent, config: BrowserTriageConfig) -> dict:
    payload = {
        "time_utc": event.time_utc,
        "time_local": event.time_local_text(config.tzinfo),
        "kind": event.kind,
        "domain": event.domain,
        "category": event.category,
        "url": event.url,
        "source": event.source_ref,
    }
    if event.title:
        payload["title"] = event.title[:200]
    if event.kind == "download":
        payload["target_path"] = event.target_path
        payload["total_bytes"] = event.total_bytes
        payload["received_bytes"] = event.received_bytes
        if event.effective_bytes:
            payload["size_human"] = human_bytes(event.effective_bytes)
        if event.filename():
            payload["filename"] = event.filename()
    return payload


def _make_finding(
    rule: str,
    severity: str,
    title: str,
    detail: str,
    events,
    config: BrowserTriageConfig,
    *,
    domain: str = "",
    category: str = "",
    count: int | None = None,
    evidence=None,
    extra: dict | None = None,
) -> dict:
    ordered = sorted(events, key=lambda item: (item.time, item.order))
    evidence_source = ordered if evidence is None else list(evidence)
    finding = {
        "rule": rule,
        "severity": severity,
        "title": title,
        "domain": domain,
        "category": category,
        "count": len(ordered) if count is None else count,
        "first_seen_utc": ordered[0].time_utc if ordered else "",
        "last_seen_utc": ordered[-1].time_utc if ordered else "",
        "detail": detail,
        "evidence": [
            _event_brief(event, config) for event in evidence_source[: config.evidence_limit]
        ],
    }
    if extra:
        finding.update(extra)
    return finding


def _group(items, keyfunc) -> dict:
    groups = defaultdict(list)
    for item in items:
        groups[keyfunc(item)].append(item)
    return groups


# --------------------------------------------------------------------------
# 탐지 규칙
# --------------------------------------------------------------------------


def detect_cloud_activity(events, config: BrowserTriageConfig) -> list:
    """클라우드 스토리지·파일 공유 도메인 접속(방문·다운로드)을 도메인별로 묶는다."""
    cloud_events = [event for event in events if event.category in CLOUD_CATEGORIES]
    findings = []
    for domain, items in sorted(_group(cloud_events, lambda e: e.domain).items()):
        visits = sum(1 for e in items if e.kind == "visit")
        downloads = sum(1 for e in items if e.kind == "download")
        uploads = sum(1 for e in items if e.upload_suspected)
        category = items[0].category
        findings.append(
            _make_finding(
                "cloud_storage_activity",
                "medium",
                f"클라우드 스토리지·파일 공유 접속 — {domain}",
                f"분류 {category}, 방문 {visits}건 / 다운로드 {downloads}건"
                f" (업로드 의심 {uploads}건)",
                items,
                config,
                domain=domain,
                category=category,
                extra={
                    "visit_count": visits,
                    "download_count": downloads,
                    "upload_suspected_count": uploads,
                },
            )
        )
    return findings


def detect_cloud_upload(events, config: BrowserTriageConfig) -> list:
    """클라우드 도메인에서 업로드 화면·업로드 URL로 보이는 이력."""
    uploads = [event for event in events if event.upload_suspected]
    findings = []
    for domain, items in sorted(_group(uploads, lambda e: e.domain).items()):
        findings.append(
            _make_finding(
                "cloud_upload_suspected",
                "high",
                f"클라우드 업로드 의심 — {domain}",
                f"업로드 경로·제목 표지가 있는 접속 {len(items)}건",
                items,
                config,
                domain=domain,
                category=items[0].category,
            )
        )
    return findings


def match_tool(event: BrowserEvent) -> str:
    """다운로드 이벤트에서 원격 제어·유출 의심 도구 이름을 찾는다."""
    if event.kind != "download":
        return ""
    haystack = " ".join(
        part for part in (event.domain, event.filename(), event.url) if part
    )
    for name, pattern in TOOL_SIGNATURES:
        if pattern.search(haystack):
            return name
    if event.category == "remote_access":
        return "remote_access"
    if event.category == "anonymizer":
        return "anonymizer"
    return ""


def detect_suspicious_tool_downloads(events, config: BrowserTriageConfig) -> list:
    """원격 제어·익명화·압축·유출 의심 도구 다운로드."""
    matches = [(event, match_tool(event)) for event in events if event.kind == "download"]
    matches = [(event, tool) for event, tool in matches if tool]
    findings = []
    for tool, pairs in sorted(_group(matches, lambda pair: pair[1]).items()):
        items = [event for event, _tool in pairs]
        findings.append(
            _make_finding(
                "suspicious_tool_download",
                "high",
                f"원격 제어·유출 의심 도구 다운로드 — {tool}",
                f"'{tool}' 표지가 있는 다운로드 {len(items)}건",
                items,
                config,
                domain=items[0].domain,
                category=items[0].category,
                extra={"tool": tool},
            )
        )
    return findings


def _extension_of(filename: str) -> str:
    if not filename or "." not in filename.strip("."):
        return ""
    return filename.rsplit(".", 1)[-1].lower().strip(" .")


def has_double_extension(filename: str) -> bool:
    """``report.pdf.exe``처럼 문서·압축 확장자 뒤에 실행 확장자가 붙은 파일명."""
    if not filename:
        return False
    parts = filename.lower().strip().rstrip(" .").split(".")
    if len(parts) < 3:
        return False
    final, previous = parts[-1], parts[-2]
    return final in EXECUTABLE_FINAL_EXTENSIONS and previous in DOUBLE_EXTENSION_PRECURSORS


def detect_risky_extension_downloads(events, config: BrowserTriageConfig) -> list:
    """실행·압축 파일(.exe/.zip/.7z/.rar/.msi 등) 다운로드."""
    findings = []
    for event in events:
        if event.kind != "download":
            continue
        ext = _extension_of(event.filename())
        if ext not in RISKY_EXTENSIONS:
            continue
        findings.append(
            _make_finding(
                "risky_extension_download",
                "medium",
                f"실행·압축 파일 다운로드 — .{ext}",
                f"{event.filename() or '-'} (.{ext}) 다운로드"
                + (
                    f", {human_bytes(event.effective_bytes)}"
                    if event.effective_bytes
                    else ""
                ),
                [event],
                config,
                domain=event.domain,
                category=event.category,
                extra={"extension": ext, "filename": event.filename()},
            )
        )
    return findings


def detect_double_extension_downloads(events, config: BrowserTriageConfig) -> list:
    """이중 확장자(예: report.pdf.exe) 다운로드."""
    findings = []
    for event in events:
        if event.kind != "download":
            continue
        filename = event.filename()
        if not has_double_extension(filename):
            continue
        findings.append(
            _make_finding(
                "double_extension_download",
                "high",
                f"이중 확장자 다운로드 — {filename}",
                f"실행 확장자({filename.rsplit('.', 1)[-1]}) 앞에 다른 확장자가 붙은 파일명",
                [event],
                config,
                domain=event.domain,
                category=event.category,
                extra={"filename": filename},
            )
        )
    return findings


def detect_large_downloads(events, config: BrowserTriageConfig) -> list:
    """임계 용량 이상 다운로드."""
    if config.large_download_bytes <= 0:
        return []
    findings = []
    for event in events:
        if event.kind != "download":
            continue
        size = event.effective_bytes
        if size < config.large_download_bytes:
            continue
        findings.append(
            _make_finding(
                "large_download",
                "medium",
                f"대용량 다운로드 — {human_bytes(size)}",
                f"{event.filename() or '-'} ({human_bytes(size)}, 임계"
                f" {human_bytes(config.large_download_bytes)} 이상)",
                [event],
                config,
                domain=event.domain,
                category=event.category,
                extra={
                    "filename": event.filename(),
                    "bytes": size,
                    "bytes_human": human_bytes(size),
                },
            )
        )
    # 큰 것부터
    findings.sort(key=lambda item: (-item.get("bytes", 0), item["title"]))
    return findings


def detect_off_hours(events, config: BrowserTriageConfig) -> list:
    """심야·업무 외 시간대(기본 22:00~06:00, 사이트 시간대) 활동 요약."""
    night = [event for event in events if is_night(event.time, config)]
    if not night:
        return []
    visits = sum(1 for e in night if e.kind == "visit")
    downloads = sum(1 for e in night if e.kind == "download")
    domains = sorted({e.domain for e in night if e.domain})
    severity = "medium" if downloads else "low"
    findings = [
        _make_finding(
            "off_hours_activity",
            severity,
            f"심야 시간대 활동 ({config.night_hours}, {config.site_tz})",
            f"심야 이벤트 {len(night)}건 (방문 {visits} / 다운로드 {downloads}),"
            f" 도메인 {len(domains)}개",
            night,
            config,
            extra={
                "visit_count": visits,
                "download_count": downloads,
                "distinct_domains": len(domains),
                "domains": domains[:10],
            },
        )
    ]
    return findings


DETECTORS = (
    detect_cloud_activity,
    detect_cloud_upload,
    detect_suspicious_tool_downloads,
    detect_risky_extension_downloads,
    detect_double_extension_downloads,
    detect_large_downloads,
    detect_off_hours,
)


# --------------------------------------------------------------------------
# 분석
# --------------------------------------------------------------------------


def _timeline_entry(event: BrowserEvent, config: BrowserTriageConfig) -> dict:
    entry = {
        "time_utc": event.time_utc,
        "time_local": event.time_local_text(config.tzinfo),
        "kind": event.kind,
        "domain": event.domain,
        "category": event.category,
        "url": event.url,
    }
    if event.title:
        entry["title"] = event.title
    if event.kind == "download":
        entry["target_path"] = event.target_path
        entry["total_bytes"] = event.total_bytes
        entry["received_bytes"] = event.received_bytes
        if event.filename():
            entry["filename"] = event.filename()
        if event.effective_bytes:
            entry["size_human"] = human_bytes(event.effective_bytes)
    return entry


def analyze(
    events,
    config: BrowserTriageConfig | None = None,
    load_result: LoadResult | None = None,
) -> dict:
    config = config or BrowserTriageConfig()
    ordered = sorted(events, key=lambda item: (item.time, item.order))

    findings = []
    for detector in DETECTORS:
        findings.extend(detector(ordered, config))

    findings.sort(
        key=lambda item: (
            SEVERITY_RANK.get(item["severity"], 99),
            -item["count"],
            item["rule"],
            item["domain"],
            item["title"],
        )
    )

    times = [event.time for event in ordered]
    visits = [event for event in ordered if event.kind == "visit"]
    downloads = [event for event in ordered if event.kind == "download"]
    by_severity = Counter(item["severity"] for item in findings)
    by_rule = Counter(item["rule"] for item in findings)

    domain_stats = defaultdict(lambda: {"visits": 0, "downloads": 0, "bytes": 0})
    category_stats = defaultdict(lambda: {"visits": 0, "downloads": 0, "bytes": 0})
    for event in ordered:
        for bucket in (category_stats[event.category],):
            if event.kind == "visit":
                bucket["visits"] += 1
            else:
                bucket["downloads"] += 1
                bucket["bytes"] += event.effective_bytes
        if event.domain:
            stat = domain_stats[event.domain]
            if event.kind == "visit":
                stat["visits"] += 1
            else:
                stat["downloads"] += 1
                stat["bytes"] += event.effective_bytes

    top_domains = []
    for domain, stat in sorted(
        domain_stats.items(),
        key=lambda pair: (-(pair[1]["visits"] + pair[1]["downloads"]), -pair[1]["bytes"], pair[0]),
    )[:15]:
        total = stat["visits"] + stat["downloads"]
        top_domains.append(
            {
                "domain": domain,
                "category": classify_domain(domain),
                "visits": stat["visits"],
                "downloads": stat["downloads"],
                "events": total,
                "total_bytes": stat["bytes"],
                "total_bytes_human": human_bytes(stat["bytes"]) if stat["bytes"] else "",
            }
        )

    categories = {}
    for name in CATEGORY_ORDER:
        if name not in category_stats:
            continue
        stat = category_stats[name]
        categories[name] = {
            "visits": stat["visits"],
            "downloads": stat["downloads"],
            "events": stat["visits"] + stat["downloads"],
            "total_bytes": stat["bytes"],
            "total_bytes_human": human_bytes(stat["bytes"]) if stat["bytes"] else "",
        }
    for name, stat in sorted(category_stats.items()):
        if name in categories:
            continue
        categories[name] = {
            "visits": stat["visits"],
            "downloads": stat["downloads"],
            "events": stat["visits"] + stat["downloads"],
            "total_bytes": stat["bytes"],
            "total_bytes_human": human_bytes(stat["bytes"]) if stat["bytes"] else "",
        }

    total_download_bytes = sum(event.effective_bytes for event in downloads)
    off_hours_events = sum(1 for event in ordered if is_night(event.time, config))
    limit = config.timeline_limit
    shown = ordered if limit <= 0 else ordered[:limit]

    source = {
        "files": list(load_result.files) if load_result else [],
        "events": len(ordered),
        "visit_events": len(visits),
        "download_events": len(downloads),
        "unparsed_rows": load_result.unparsed_rows if load_result else 0,
        "invalid_timestamps": load_result.invalid_timestamps if load_result else 0,
        "formats": dict(load_result.formats) if load_result else {},
        "first_event_utc": iso_utc(min(times)) if times else "",
        "last_event_utc": iso_utc(max(times)) if times else "",
    }

    return {
        "schema": SCHEMA,
        "tool": "forenzer_dfir.browser_history_triage",
        "generated_at": iso_utc(dt.datetime.now(UTC)),
        "source": source,
        "config": {
            "site_tz": config.site_tz,
            "night_hours": config.night_hours,
            "large_download_bytes": config.large_download_bytes,
            "large_download_mb": round(config.large_download_bytes / (1024 * 1024), 3),
            "timestamp_format": config.timestamp_format,
            "evidence_limit": config.evidence_limit,
            "timeline_limit": config.timeline_limit,
        },
        "summary": {
            "finding_count": len(findings),
            "by_severity": {name: by_severity.get(name, 0) for name in SEVERITIES},
            "by_rule": dict(by_rule.most_common()),
            "distinct_domains": len(domain_stats),
            "off_hours_events": off_hours_events,
            "total_download_bytes": total_download_bytes,
            "total_download_bytes_human": human_bytes(total_download_bytes)
            if total_download_bytes
            else "",
            "top_domains": top_domains,
            "categories": categories,
        },
        "findings": findings,
        "timeline": [_timeline_entry(event, config) for event in shown],
        "timeline_truncated": len(shown) < len(ordered),
    }


# --------------------------------------------------------------------------
# 출력
# --------------------------------------------------------------------------


def _md_cell(text, limit: int = 120) -> str:
    value = re.sub(r"\s+", " ", str(text or "")).replace("|", "\\|")
    if limit and len(value) > limit:
        value = value[: limit - 1] + "…"
    return value


def _evidence_line(row: dict) -> str:
    parts = [
        f"{row['time_utc']} (`{row['time_local']}`) `{row['kind']}`",
        f"domain={row['domain'] or '-'}",
    ]
    if row.get("url"):
        parts.append(f"url={row['url']}")
    if row.get("title"):
        parts.append(f"title={row['title']!r}")
    if row.get("target_path"):
        parts.append(f"target={row['target_path']}")
    if row.get("size_human"):
        parts.append(f"bytes={row['size_human']}")
    parts.append(f"source={row['source'] or '-'}")
    return " ".join(parts)


def to_markdown(result: dict) -> str:
    source = result["source"]
    summary = result["summary"]
    config = result["config"]
    formats = source.get("formats") or {}
    format_text = ", ".join(f"{name} {count}건" for name, count in formats.items())
    lines = [
        "# 브라우저 히스토리 트리아지",
        "",
        f"- 생성: {result['generated_at']}",
        f"- 파일 {len(source['files'])}개 / 이벤트 {source['events']}건"
        f" (방문 {source['visit_events']} / 다운로드 {source['download_events']}),"
        f" 미해석 행 {source['unparsed_rows']}건 / 잘못된 시각 {source['invalid_timestamps']}건",
        f"- 기간(UTC): {source['first_event_utc'] or '-'} ~ {source['last_event_utc'] or '-'}",
        f"- 확인 필요 항목: high {summary['by_severity']['high']}건 /"
        f" medium {summary['by_severity']['medium']}건 /"
        f" low {summary['by_severity']['low']}건",
        f"- 심야 기준: {config['night_hours']} ({config['site_tz']})"
        f" / 대용량 임계: {human_bytes(config['large_download_bytes'])}"
        if config["large_download_bytes"] > 0
        else f"- 심야 기준: {config['night_hours']} ({config['site_tz']}) / 대용량 탐지 꺼짐",
    ]
    if format_text:
        lines.append(f"- 입력 형식: {format_text}")
    if summary.get("total_download_bytes_human"):
        lines.append(f"- 다운로드 합계: {summary['total_download_bytes_human']}")

    if summary["top_domains"]:
        lines += [
            "",
            "## 도메인 상위",
            "",
            "| 도메인 | 분류 | 방문 | 다운로드 | 다운로드 용량 |",
            "| --- | --- | --- | --- | --- |",
        ]
        for row in summary["top_domains"]:
            lines.append(
                f"| {_md_cell(row['domain'], 60)} | {row['category']} | {row['visits']} |"
                f" {row['downloads']} | {row['total_bytes_human'] or '-'} |"
            )

    lines += [
        "",
        "## 카테고리별 집계",
        "",
        "| 카테고리 | 방문 | 다운로드 | 이벤트 | 다운로드 용량 |",
        "| --- | --- | --- | --- | --- |",
    ]
    for name, stat in summary["categories"].items():
        lines.append(
            f"| {name} | {stat['visits']} | {stat['downloads']} | {stat['events']} |"
            f" {stat['total_bytes_human'] or '-'} |"
        )

    lines += ["", "## 규칙별 집계", ""]
    if summary["by_rule"]:
        lines += ["| 규칙 | 건수 |", "| --- | --- |"]
        for rule, count in summary["by_rule"].items():
            lines.append(f"| {rule} | {count} |")
    else:
        lines.append("_탐지된 항목 없음_")

    labels = {"high": "High", "medium": "Medium", "low": "Low"}
    for severity in SEVERITIES:
        group = [item for item in result["findings"] if item["severity"] == severity]
        if not group:
            continue
        lines += ["", f"## {labels[severity]} ({len(group)})", ""]
        for item in group:
            lines.append(f"### {item['title']}")
            lines.append("")
            lines.append(f"- 규칙: `{item['rule']}`")
            if item.get("category"):
                lines.append(f"- 분류: `{item['category']}`")
            lines.append(
                f"- 도메인: `{item['domain'] or '-'}` / 건수: {item['count']}"
            )
            lines.append(f"- 구간(UTC): {item['first_seen_utc']} ~ {item['last_seen_utc']}")
            lines.append(f"- 설명: {item['detail']}")
            for key, label in (
                ("tool", "도구"), ("filename", "파일명"), ("extension", "확장자"),
                ("bytes_human", "용량"),
            ):
                if item.get(key):
                    lines.append(f"- {label}: {item[key]}")
            if item.get("domains"):
                lines.append(f"- 관련 도메인: {', '.join(item['domains'])}")
            if item["evidence"]:
                lines.append(f"- 근거(최대 {len(item['evidence'])}건):")
                for row in item["evidence"]:
                    lines.append(f"  - {_evidence_line(row)}")
            lines.append("")

    lines += ["", "## 타임라인", ""]
    if result["timeline"]:
        lines += [
            "| UTC | 현지 시각 | 종류 | 도메인 | 분류 | 내용 |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for row in result["timeline"]:
            content = row.get("title") or row.get("filename") or row.get("url") or "-"
            if row.get("size_human"):
                content = f"{content} ({row['size_human']})"
            lines.append(
                f"| {row['time_utc']} | {row['time_local']} | {row['kind']} |"
                f" {_md_cell(row['domain'] or '-', 50)} | {row['category']} |"
                f" {_md_cell(content, 80)} |"
            )
        if result.get("timeline_truncated"):
            lines.append("")
            lines.append(
                f"_타임라인은 최대 {config['timeline_limit']}건까지 표시합니다"
                f" (전체 {source['events']}건)._"
            )
    else:
        lines.append("_이벤트 없음_")

    lines += [
        "",
        "## 읽는 법",
        "",
        "여기 표시된 것은 확정된 유출이나 침해가 아니라 사람이 먼저 볼 후보다. 클라우드",
        "스토리지·파일 공유 사이트 접속은 정상 업무나 자료 공유일 수 있고, 업로드 경로는",
        "사이트 화면 구성에 따라 우연히 잡히기도 한다. 대용량 다운로드는 백업 클라이언트나",
        "설치 미디어일 수 있으며, 원격 제어 도구는 IT 지원용으로 설치한 것일 수 있다.",
        "다운로드 경로(target_path)와 당시 계정·단말 사용 맥락, 네트워크 로그를 함께 보고",
        "판단하라. History 파일은 브라우저를 닫은 뒤 복사본을 쓰고, 원본은 열지 않는 편이",
        "좋다.",
        "",
    ]
    return "\n".join(lines)


def format_console(result: dict) -> str:
    source = result["source"]
    summary = result["summary"]
    lines = [
        f"[browser] 파일 {len(source['files'])}개 / 이벤트 {source['events']}건"
        f" (방문 {source['visit_events']}, 다운로드 {source['download_events']})"
        f" / 미해석 {source['unparsed_rows']}행, 잘못된 시각 {source['invalid_timestamps']}건",
        f"          확인 항목 {summary['finding_count']}건"
        f" (high {summary['by_severity']['high']}, medium {summary['by_severity']['medium']},"
        f" low {summary['by_severity']['low']})",
    ]
    for item in result["findings"][:20]:
        lines.append(
            f"  [{item['severity']}] {item['rule']} | {item['domain'] or '-'} |"
            f" {item['count']}건 | {item['first_seen_utc']}"
        )
    if len(result["findings"]) > 20:
        lines.append(f"  … 외 {len(result['findings']) - 20}건")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m forenzer_dfir.browser_history_triage",
        description="Chrome/Edge History·CSV에서 클라우드 접속·의심 다운로드·심야 활동 후보를 추린다",
    )
    parser.add_argument(
        "paths", nargs="+", help="History SQLite 사본, CSV 파일 또는 그 디렉터리 (여러 개 가능)"
    )
    parser.add_argument(
        "--input-format", choices=["auto", "sqlite", "csv"], default="auto",
        help="입력 형식 (기본: 파일 머리·확장자로 자동 판단)",
    )
    parser.add_argument("--delimiter", help="CSV 구분자 (기본: 쉼표, .tsv는 탭 자동)")
    parser.add_argument(
        "--timestamp-format", choices=["auto", "webkit", "unix", "iso"], default="auto",
        help="CSV 시각 열 해석 방식 (기본: auto — 숫자 크기로 WebKit/Unix 구분, 문자열은 ISO)",
    )
    parser.add_argument(
        "--format", choices=["console", "markdown", "md", "json"], default="console",
        help="출력 형식 (기본: console, md는 markdown과 같음)",
    )
    parser.add_argument("-o", "--output", "--out", dest="output", help="결과 파일 경로")
    parser.add_argument("--json", action="store_true", help="--format json 과 같음")
    parser.add_argument(
        "--site-tz", default=DEFAULT_SITE_TZ,
        help=f"심야 판정·로컬 시각 표시 시간대 (기본: {DEFAULT_SITE_TZ})",
    )
    parser.add_argument(
        "--night-hours", default=DEFAULT_NIGHT_HOURS,
        help=f"심야 구간 (기본: {DEFAULT_NIGHT_HOURS})",
    )
    parser.add_argument(
        "--large-download-mb", type=float, default=DEFAULT_LARGE_DOWNLOAD_MB,
        help=f"대용량 다운로드 임계(MB, 기본: {DEFAULT_LARGE_DOWNLOAD_MB:g}, 0이면 끔)",
    )
    parser.add_argument(
        "--evidence-limit", type=int, default=10, help="항목별 근거 최대 건수 (기본: 10)"
    )
    parser.add_argument(
        "--timeline-limit", type=int, default=DEFAULT_TIMELINE_LIMIT,
        help=f"타임라인 최대 표시 건수 (기본: {DEFAULT_TIMELINE_LIMIT}, 0이면 전체)",
    )
    parser.add_argument(
        "--fail-on", choices=["none", "medium", "high"], default="none",
        help="이 심각도 이상이면 종료 코드 1 (기본: none)",
    )
    return parser


def _build_config(args) -> BrowserTriageConfig:
    if args.large_download_mb < 0 or math.isnan(args.large_download_mb):
        raise ValueError("대용량 다운로드 임계는 0 이상이어야 합니다.")
    config = BrowserTriageConfig(
        site_tz=args.site_tz,
        night_hours=args.night_hours,
        large_download_bytes=int(args.large_download_mb * 1024 * 1024),
        timestamp_format=args.timestamp_format,
        evidence_limit=max(1, args.evidence_limit),
        timeline_limit=max(0, args.timeline_limit),
    )
    return config


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        config = _build_config(args)
        load_result = load_events(
            args.paths,
            fmt=args.input_format,
            delimiter=args.delimiter,
            config=config,
        )
        result = analyze(load_result.events, config, load_result)

        fmt = "json" if args.json else args.format
        if fmt == "md":
            fmt = "markdown"
        if fmt == "markdown":
            text = to_markdown(result)
        elif fmt == "json":
            text = json.dumps(result, ensure_ascii=False, indent=2)
        else:
            text = format_console(result)

        if args.output:
            ensure_parent(args.output).write_text(text + "\n", encoding="utf-8")
            print(format_console(result), file=sys.stderr)
            print(f"결과 저장: {args.output}", file=sys.stderr)
        else:
            print(text)

        if args.fail_on != "none":
            limit = SEVERITIES.index(args.fail_on)
            if any(SEVERITIES.index(item["severity"]) <= limit for item in result["findings"]):
                return 1
        return 0
    except (OSError, ValueError) as exc:
        print(f"오류: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

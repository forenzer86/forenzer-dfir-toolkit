"""웹·SSH 인증 로그 트리아지 — 브루트포스와 이상 로그인 후보를 먼저 추린다.

Linux ``auth.log``/``secure``(OpenSSH syslog 형식)와 웹·앱 인증 로그(JSONL/CSV)에서
같은 IP·계정의 반복 실패, 여러 계정을 훑는 패스워드 스프레이, 실패 직후의 성공 로그인,
심야 시간대 성공, 처음 보이는 IP 또는 허용 대역 밖 IP의 성공, 존재하지 않는 계정
이름(Invalid user)의 반복 시도를 찾아 Markdown/JSON으로 남긴다.

사용 예::

    # SSH auth.log 한 파일
    python3 -m forenzer_dfir.auth_log_triage /var/log/auth.log \\
        --format markdown --output auth-triage.md --mask-private

    # SSH·웹 인증 로그를 함께, 사내 대역을 알려 주고
    python3 -m forenzer_dfir.auth_log_triage examples/sample_auth \\
        --allow-cidr examples/sample_auth/allow-cidrs.txt \\
        --mask-private --format json --fail-on high

표준 라이브러리만 쓴다. SSH 로그는 ``Failed password/publickey ... for <user>
from <ip>``, ``Invalid user <name> from <ip>``, ``Accepted password/publickey ...
for <user> from <ip>`` 줄을 읽고, 그 밖의 세션·PAM 잡음 줄은 미해석으로 센다.
웹 로그는 ``timestamp``, ``user``, ``src_ip``, ``status``(또는 ``event``/``result``)
열의 흔한 별칭을 흡수한다. 시각은 UTC와 사이트 시간대(기본 Asia/Seoul)로 함께
남기고, 심야 판정은 사이트 시간대 기준으로 한다.

여기서 나오는 것은 확정된 침해가 아니라 사람이 먼저 볼 후보다. 같은 IP의 반복
실패는 오래된 비밀번호를 가진 자동화 계정에서도 나오고, 야간 로그인은 교대 근무나
해외 출장일 수 있다.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import io
import ipaddress
import json
import re
import sys
from bisect import bisect_left
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from zoneinfo import ZoneInfo

from .common import ensure_parent, iso_utc, parse_datetime
from .ioc_scanner import is_non_public_ipv4, mask_ipv4

SCHEMA = "forenzer.auth_log_triage/1"
SEVERITIES = ("high", "medium", "low")
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES)}
DEFAULT_SITE_TZ = "Asia/Seoul"
DEFAULT_NIGHT_HOURS = "00:00-06:00"
SUPPORTED_DIR_SUFFIXES = {".log", ".jsonl", ".ndjson", ".json", ".csv", ".tsv"}

# --------------------------------------------------------------------------
# 설정
# --------------------------------------------------------------------------


def parse_night_hours(text: str) -> tuple[int, int]:
    """``00:00-06:00`` 같은 심야 구간을 분 단위 (시작, 끝)으로 바꾼다.

    끝 시각은 포함하지 않는다. 시작이 끝보다 늦으면 자정을 넘는 구간
    (예: ``22:00-06:00``)으로 본다.
    """
    match = re.fullmatch(
        r"\s*(\d{1,2})(?::(\d{2}))?\s*[-~]\s*(\d{1,2})(?::(\d{2}))?\s*", str(text)
    )
    if not match:
        raise ValueError(f"심야 시간 형식은 '00:00-06:00' 입니다: {text!r}")
    start_h, start_m = int(match.group(1)), int(match.group(2) or 0)
    end_h, end_m = int(match.group(3)), int(match.group(4) or 0)
    if not (0 <= start_h <= 23 and 0 <= start_m <= 59 and 0 <= end_h <= 23 and 0 <= end_m <= 59):
        raise ValueError(f"심야 시간 범위가 잘못되었습니다: {text!r}")
    start = start_h * 60 + start_m
    end = end_h * 60 + end_m
    if start == end:
        raise ValueError(f"심야 시간의 시작과 끝이 같습니다: {text!r}")
    return start, end


def is_night(moment: dt.datetime, config: "AuthTriageConfig") -> bool:
    local = moment.astimezone(config.tzinfo)
    minutes = local.hour * 60 + local.minute
    if config.night_start < config.night_end:
        return config.night_start <= minutes < config.night_end
    return minutes >= config.night_start or minutes < config.night_end


@dataclass
class AuthTriageConfig:
    site_tz: str = DEFAULT_SITE_TZ
    night_hours: str = DEFAULT_NIGHT_HOURS
    brute_window_minutes: int = 10
    brute_threshold: int = 5
    spray_window_minutes: int = 15
    spray_accounts: int = 5
    success_window_minutes: int = 15
    success_fail_threshold: int = 3
    invalid_user_threshold: int = 3
    allow_networks: list = field(default_factory=list)
    mask_private: bool = False
    evidence_limit: int = 10
    syslog_year: int | None = None

    def __post_init__(self):
        try:
            self.tzinfo = ZoneInfo(self.site_tz)
        except Exception as exc:  # ZoneInfoNotFoundError 포함
            raise ValueError(f"시간대를 해석할 수 없습니다: {self.site_tz!r}") from exc
        self.night_start, self.night_end = parse_night_hours(self.night_hours)
        if self.syslog_year is None:
            self.syslog_year = dt.datetime.now(self.tzinfo).year


@dataclass
class AuthEvent:
    time: dt.datetime
    action: str  # success | failure | invalid_user
    user: str
    src_ip: str
    service: str  # ssh | web
    source_file: str = ""
    line_no: int = 0
    host: str = ""
    user_agent: str = ""
    invalid_user: bool = False
    order: int = 0
    raw_time_text: str = ""

    @property
    def time_utc(self) -> str:
        return iso_utc(self.time)

    def time_local_text(self, tzinfo) -> str:
        return self.time.astimezone(tzinfo).isoformat(timespec="seconds")

    @property
    def source_ref(self) -> str:
        if not self.source_file:
            return ""
        return f"{self.source_file}:{self.line_no}" if self.line_no else self.source_file


@dataclass
class LoadResult:
    events: list = field(default_factory=list)
    files: list = field(default_factory=list)
    formats: Counter = field(default_factory=Counter)
    unparsed_lines: int = 0


# --------------------------------------------------------------------------
# SSH syslog 파싱
# --------------------------------------------------------------------------

MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

SYSLOG_PREFIX_RE = re.compile(
    r"^(?P<ts>(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"
    r"|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
    r"\s+(?P<host>\S+)\s+(?P<proc>[^\s:]+?)(?:\[\d+\])?:\s*(?P<msg>.*)$"
)
SSH_FAILED_RE = re.compile(
    r"Failed \S+ for (?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>[0-9A-Fa-f:.]+)",
    re.IGNORECASE,
)
SSH_ACCEPTED_RE = re.compile(
    r"Accepted \S+ for (?P<user>\S+) from (?P<ip>[0-9A-Fa-f:.]+)",
    re.IGNORECASE,
)
SSH_INVALID_RE = re.compile(
    r"Invalid user (?P<user>\S*) from (?P<ip>[0-9A-Fa-f:.]+)",
    re.IGNORECASE,
)


def _parse_syslog_time(text: str, config: AuthTriageConfig) -> dt.datetime | None:
    value = text.strip()
    if re.match(r"^[A-Z][a-z]{2}\s", value):
        parts = value.split()
        if len(parts) < 3 or parts[0] not in MONTHS:
            return None
        try:
            month = MONTHS[parts[0]]
            day = int(parts[1])
            hour, minute, second = (int(piece) for piece in parts[2].split(":"))
            return dt.datetime(
                int(config.syslog_year), month, day, hour, minute, second, tzinfo=config.tzinfo
            )
        except (ValueError, TypeError):
            return None
    try:
        return parse_datetime(value, default_tz=config.tzinfo)
    except ValueError:
        return None


def _clean_ip(value: str) -> str:
    return value.strip().strip(",;()[]")


def parse_syslog_line(
    line: str,
    *,
    source_file: str = "",
    line_no: int = 0,
    order: int = 0,
    config: AuthTriageConfig | None = None,
) -> AuthEvent | None:
    """auth.log/secure 한 줄을 인증 이벤트로 바꾼다. 인증 결정이 아니면 None."""
    config = config or AuthTriageConfig()
    prefix = SYSLOG_PREFIX_RE.match(line.rstrip("\r\n"))
    if not prefix:
        return None
    moment = _parse_syslog_time(prefix.group("ts"), config)
    if moment is None:
        return None
    message = prefix.group("msg")

    # "Failed password for invalid user X from ..." 가 "Invalid user X from ..." 보다
    # 먼저다. 순서를 바꾸면 실패 줄이 단독 Invalid user 줄로 잘못 잡힌다.
    failed = SSH_FAILED_RE.search(message)
    if failed:
        ip = _clean_ip(failed.group("ip"))
        is_invalid = bool(failed.group("invalid"))
        return AuthEvent(
            time=moment,
            action="failure",
            user=failed.group("user") or "",
            src_ip=ip,
            service="ssh",
            source_file=source_file,
            line_no=line_no,
            host=prefix.group("host"),
            invalid_user=is_invalid,
            order=order,
        )

    invalid = SSH_INVALID_RE.search(message)
    if invalid:
        ip = _clean_ip(invalid.group("ip"))
        return AuthEvent(
            time=moment,
            action="invalid_user",
            user=invalid.group("user") or "",
            src_ip=ip,
            service="ssh",
            source_file=source_file,
            line_no=line_no,
            host=prefix.group("host"),
            invalid_user=True,
            order=order,
        )

    accepted = SSH_ACCEPTED_RE.search(message)
    if accepted:
        return AuthEvent(
            time=moment,
            action="success",
            user=accepted.group("user") or "",
            src_ip=_clean_ip(accepted.group("ip")),
            service="ssh",
            source_file=source_file,
            line_no=line_no,
            host=prefix.group("host"),
            order=order,
        )
    return None


def _parse_syslog_text(
    text: str, source_file: str, start_order: int, config: AuthTriageConfig
) -> tuple[list, int]:
    events = []
    unparsed = 0
    order = start_order
    for line_no, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        event = parse_syslog_line(
            line, source_file=source_file, line_no=line_no, order=order, config=config
        )
        if event is None:
            unparsed += 1
            continue
        events.append(event)
        order += 1
    return events, unparsed


# --------------------------------------------------------------------------
# 웹/앱 로그(JSONL·CSV) 파싱
# --------------------------------------------------------------------------

FIELD_ALIASES = {
    "time": (
        "timestamp", "time", "ts", "datetime", "event_time", "eventtime", "created_at",
        "createdat", "@timestamp", "logged_at", "log_time", "date",
    ),
    "user": (
        "user", "username", "account", "login", "principal", "email", "user_id",
        "userid", "actor", "uid",
    ),
    "ip": (
        "src_ip", "source_ip", "ip", "client_ip", "ip_address", "remote_addr",
        "remote_ip", "srcip", "actor_ip", "sourceip", "clientip", "ipaddress",
    ),
    "status": (
        "status", "result", "outcome", "state", "success", "event", "event_type",
        "action", "type",
    ),
    "user_agent": ("user_agent", "ua", "agent", "http_user_agent"),
}

SUCCESS_VALUES = {
    "success", "succeeded", "successful", "ok", "accepted", "allow", "allowed",
    "pass", "passed", "true", "1", "200", "201", "204", "login_success",
    "auth_success", "signin_success", "login_ok",
}
FAILURE_VALUES = {
    "failure", "failed", "fail", "deny", "denied", "invalid", "error",
    "unauthorized", "forbidden", "false", "0", "400", "401", "403",
    "login_failed", "auth_failed", "signin_failed", "login_failure",
    "bad_credentials", "access_denied",
}
INVALID_USER_TOKENS = (
    "invalid_user", "invaliduser", "unknown_user", "unknownuser", "no_such_user",
    "nosuchuser", "user_not_found", "usernotfound", "nonexistent_user",
    "user_unknown", "unknown_account", "invalid_account",
)


def _normal_key(value) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value).lower())


FIELD_ALIAS_INDEX = {
    canonical: tuple(dict.fromkeys(_normal_key(alias) for alias in aliases))
    for canonical, aliases in FIELD_ALIASES.items()
}


def _map_fields(raw: dict) -> dict:
    normalized = {}
    for key, value in raw.items():
        if key is None:
            continue
        name = _normal_key(key)
        if name and name not in normalized:
            normalized[name] = value
    mapped = {}
    for canonical, aliases in FIELD_ALIAS_INDEX.items():
        for alias in aliases:
            if alias in normalized:
                value = normalized[alias]
                if value is None:
                    continue
                text = str(value).strip()
                if text:
                    mapped[canonical] = text
                    break
    return mapped


def classify_status(value) -> tuple[str | None, bool]:
    """상태/이벤트 값을 (action, invalid_user)로 바꾼다. 모르면 (None, False)."""
    if isinstance(value, bool):
        return ("success" if value else "failure"), False
    text = str(value or "").strip().lower()
    if not text:
        return None, False
    compact = re.sub(r"[\s\-]+", "_", text)
    if any(token in compact for token in INVALID_USER_TOKENS) or "invalid user" in text:
        return "failure", True
    if compact in SUCCESS_VALUES or any(
        token in compact for token in ("success", "succeed", "accepted", "allowed", "authenticated")
    ):
        return "success", False
    if compact in FAILURE_VALUES or any(
        token in compact
        for token in ("fail", "denied", "deny", "unauthor", "reject", "invalid", "error", "locked")
    ):
        return "failure", False
    return None, False


def _parse_web_time(value: str, config: AuthTriageConfig) -> dt.datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    if re.fullmatch(r"\d{10}(?:\.\d+)?", text):
        return dt.datetime.fromtimestamp(float(text), dt.timezone.utc)
    if re.fullmatch(r"\d{13}", text):
        return dt.datetime.fromtimestamp(int(text) / 1000.0, dt.timezone.utc)
    candidates = [text]
    if "/" in text:
        candidates.append(text.replace("/", "-"))
    for candidate in candidates:
        try:
            return parse_datetime(candidate, default_tz=config.tzinfo)
        except ValueError:
            continue
    for pattern in ("%b %d, %Y %H:%M:%S", "%d/%m/%Y %H:%M:%S"):
        try:
            return dt.datetime.strptime(text, pattern).replace(tzinfo=config.tzinfo)
        except ValueError:
            continue
    return None


def _web_event_from_mapping(
    mapped: dict,
    *,
    source_file: str,
    line_no: int,
    order: int,
    config: AuthTriageConfig,
) -> AuthEvent | None:
    action, invalid_user = classify_status(mapped.get("status", ""))
    if action is None:
        return None
    moment = _parse_web_time(mapped.get("time", ""), config)
    if moment is None:
        return None
    return AuthEvent(
        time=moment,
        action=action,
        user=mapped.get("user", ""),
        src_ip=_clean_ip(mapped.get("ip", "")),
        service="web",
        source_file=source_file,
        line_no=line_no,
        user_agent=mapped.get("user_agent", ""),
        invalid_user=invalid_user,
        order=order,
    )


def _parse_jsonl_text(
    text: str, source_file: str, start_order: int, config: AuthTriageConfig
) -> tuple[list, int]:
    events = []
    unparsed = 0
    order = start_order
    stripped = text.lstrip()
    if stripped.startswith("["):
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"JSON 배열을 해석할 수 없습니다: {source_file}: {exc}") from exc
        if not isinstance(data, list):
            raise ValueError(f"JSON 로그는 객체 배열이어야 합니다: {source_file}")
        for index, item in enumerate(data, 1):
            if not isinstance(item, dict):
                unparsed += 1
                continue
            event = _web_event_from_mapping(
                _map_fields(item), source_file=source_file, line_no=index,
                order=order, config=config,
            )
            if event is None:
                unparsed += 1
                continue
            events.append(event)
            order += 1
        return events, unparsed

    for line_no, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            unparsed += 1
            continue
        if not isinstance(item, dict):
            unparsed += 1
            continue
        event = _web_event_from_mapping(
            _map_fields(item), source_file=source_file, line_no=line_no,
            order=order, config=config,
        )
        if event is None:
            unparsed += 1
            continue
        events.append(event)
        order += 1
    return events, unparsed


def _parse_csv_text(
    text: str,
    source_file: str,
    start_order: int,
    config: AuthTriageConfig,
    delimiter: str = ",",
) -> tuple[list, int]:
    reader = csv.DictReader(io.StringIO(text), delimiter=delimiter)
    if not reader.fieldnames:
        return [], 0
    header_norm = {_normal_key(name) for name in reader.fieldnames if name}
    time_aliases = set(FIELD_ALIAS_INDEX["time"])
    status_aliases = set(FIELD_ALIAS_INDEX["status"])
    if not header_norm & time_aliases:
        raise ValueError(f"CSV 헤더에서 시각(timestamp) 열을 찾지 못했습니다: {source_file}")
    if not header_norm & status_aliases:
        raise ValueError(f"CSV 헤더에서 상태(status/event) 열을 찾지 못했습니다: {source_file}")

    events = []
    unparsed = 0
    order = start_order
    for line_no, row in enumerate(reader, 2):
        cleaned = {
            key: value for key, value in row.items()
            if key is not None and isinstance(value, str)
        }
        if not any(value.strip() for value in cleaned.values()):
            continue
        event = _web_event_from_mapping(
            _map_fields(cleaned), source_file=source_file, line_no=line_no,
            order=order, config=config,
        )
        if event is None:
            unparsed += 1
            continue
        events.append(event)
        order += 1
    return events, unparsed


# --------------------------------------------------------------------------
# 입력 로딩
# --------------------------------------------------------------------------


def _looks_like_csv_header(line: str) -> bool:
    lowered = line.lower()
    delimiter = "\t" if "\t" in lowered else ","
    if delimiter not in lowered:
        return False
    tokens = {_normal_key(piece) for piece in lowered.split(delimiter)}
    return bool(tokens & set(FIELD_ALIAS_INDEX["time"])) and bool(
        tokens & set(FIELD_ALIAS_INDEX["status"])
    )


def detect_format(path: Path, first_line: str) -> str:
    suffix = path.suffix.lower()
    if suffix in (".jsonl", ".ndjson"):
        return "jsonl"
    if suffix in (".csv", ".tsv"):
        return "csv"
    if suffix == ".json":
        return "jsonl"
    if suffix == ".log":
        return "syslog"
    stripped = (first_line or "").lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        return "jsonl"
    if _looks_like_csv_header(stripped):
        return "csv"
    return "syslog"


def _iter_input_files(paths) -> list[Path]:
    if isinstance(paths, (str, Path)):
        paths = [paths]
    files: list[Path] = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            for child in sorted(path.iterdir()):
                if (
                    child.is_file()
                    and not child.name.startswith(".")
                    and child.suffix.lower() in SUPPORTED_DIR_SUFFIXES
                ):
                    files.append(child)
        elif path.is_file():
            files.append(path)
        else:
            raise FileNotFoundError(f"인증 로그 파일이 없습니다: {path}")
    if not files:
        raise FileNotFoundError("읽을 인증 로그 파일이 없습니다.")
    return files


def load_events(
    paths,
    fmt: str = "auto",
    delimiter: str = ",",
    config: AuthTriageConfig | None = None,
) -> LoadResult:
    """파일(또는 디렉터리)에서 인증 이벤트를 읽는다. 깨진 줄은 건너뛰고 센다."""
    config = config or AuthTriageConfig()
    fmt = (fmt or "auto").lower()
    if fmt not in ("auto", "syslog", "jsonl", "json", "csv"):
        raise ValueError(f"입력 형식은 auto, syslog, jsonl, csv 중 하나입니다: {fmt!r}")

    result = LoadResult()
    order = 0
    for path in _iter_input_files(paths):
        source_file = str(path)
        result.files.append(source_file)
        text = path.read_text(encoding="utf-8-sig", errors="replace")
        first_line = next((line for line in text.splitlines() if line.strip()), "")
        chosen = detect_format(path, first_line) if fmt == "auto" else fmt
        if chosen in ("jsonl", "json"):
            chosen = "jsonl"
            events, unparsed = _parse_jsonl_text(text, source_file, order, config)
        elif chosen == "csv":
            events, unparsed = _parse_csv_text(
                text, source_file, order, config, delimiter=delimiter
            )
        else:
            chosen = "syslog"
            events, unparsed = _parse_syslog_text(text, source_file, order, config)
        result.events.extend(events)
        result.unparsed_lines += unparsed
        if events:
            result.formats[chosen] += len(events)
        order += len(events)
    return result


# --------------------------------------------------------------------------
# 공통 헬퍼
# --------------------------------------------------------------------------


def display_ip(ip: str, config: AuthTriageConfig) -> str:
    """사설·예약 대역 IPv4는 --mask-private 옵션에 따라 호스트 부분을 가린다."""
    if not ip:
        return ""
    if config.mask_private and ":" not in ip and is_non_public_ipv4(ip):
        return mask_ipv4(ip)
    return ip


def _ip_allowed(ip: str, config: AuthTriageConfig) -> bool:
    if not config.allow_networks:
        return False
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address in network for network in config.allow_networks)


def _group(items, keyfunc) -> dict:
    groups = defaultdict(list)
    for item in items:
        groups[keyfunc(item)].append(item)
    return groups


def cluster_events(events, window_seconds: float, min_count: int, distinct_key=None) -> list:
    """시간 순으로 정렬한 이벤트에서 창 안에 임계 이상 몰린 묶음을 고른다.

    ``distinct_key``를 주면 이벤트 건수 대신 서로 다른 키 값의 개수로 임계를 본다.
    한 번 고른 묶음은 지나쳐 같은 이벤트가 여러 번 잡히지 않게 한다.
    """
    ordered = sorted(events, key=lambda item: (item.time, item.order))
    clusters = []
    index = 0
    while index < len(ordered):
        end = index
        keys = set()
        while (
            end < len(ordered)
            and (ordered[end].time - ordered[index].time).total_seconds() <= window_seconds
        ):
            keys.add(distinct_key(ordered[end]) if distinct_key else ordered[end].order)
            end += 1
        if len(keys) >= min_count:
            clusters.append(ordered[index:end])
            index = end
        else:
            index += 1
    return clusters


def _event_brief(event: AuthEvent, config: AuthTriageConfig) -> dict:
    payload = {
        "time_utc": event.time_utc,
        "time_local": event.time_local_text(config.tzinfo),
        "action": event.action,
        "user": event.user,
        "ip": display_ip(event.src_ip, config),
        "source": event.source_ref,
    }
    if event.user_agent:
        payload["user_agent"] = event.user_agent[:120]
    if event.host:
        payload["host"] = event.host
    return payload


def _make_finding(
    rule: str,
    severity: str,
    title: str,
    detail: str,
    events,
    config: AuthTriageConfig,
    *,
    ip: str = "",
    user: str = "",
    scope: str = "",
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
        "scope": scope,
        "ip": display_ip(ip, config) if ip else "",
        "user": user,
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


# --------------------------------------------------------------------------
# 탐지 규칙
# --------------------------------------------------------------------------


def detect_brute_force(events, config: AuthTriageConfig) -> list:
    """같은 IP에서 짧은 시간에 기준 건수 이상 로그인이 실패한 구간."""
    failures = [e for e in events if e.action == "failure" and e.src_ip]
    findings = []
    window = config.brute_window_minutes * 60
    for ip, items in _group(failures, lambda event: event.src_ip).items():
        for cluster in cluster_events(items, window, config.brute_threshold):
            users = sorted({e.user for e in cluster if e.user})
            findings.append(
                _make_finding(
                    "brute_force_ip",
                    "high",
                    f"{config.brute_window_minutes}분 안에 반복된 로그인 실패"
                    f" ({display_ip(ip, config)})",
                    f"{config.brute_window_minutes}분 내 실패 {len(cluster)}건"
                    f" (임계 {config.brute_threshold}건), 서로 다른 계정 {len(users)}개",
                    cluster,
                    config,
                    ip=ip,
                    extra={"distinct_users": len(users), "users": users[:10]},
                )
            )
    return findings


def detect_password_spray(events, config: AuthTriageConfig) -> list:
    """단일 IP가 짧은 시간에 여러 계정 이름으로 실패한 경우(패스워드 스프레이)."""
    failures = [e for e in events if e.action == "failure" and e.src_ip and e.user]
    findings = []
    window = config.spray_window_minutes * 60
    for ip, items in _group(failures, lambda event: event.src_ip).items():
        clusters = cluster_events(
            items, window, config.spray_accounts, distinct_key=lambda event: event.user.lower()
        )
        for cluster in clusters:
            users = sorted({e.user for e in cluster})
            findings.append(
                _make_finding(
                    "password_spray",
                    "high",
                    f"여러 계정에 걸친 패스워드 스프레이 의심"
                    f" ({display_ip(ip, config)})",
                    f"{config.spray_window_minutes}분 내 서로 다른 계정 {len(users)}개에"
                    f" 실패 {len(cluster)}건 (임계 계정 {config.spray_accounts}개)",
                    cluster,
                    config,
                    ip=ip,
                    extra={"distinct_users": len(users), "users": users[:10]},
                )
            )
    return findings


def _indexed(events) -> tuple[list, list]:
    ordered = sorted(events, key=lambda item: (item.time, item.order))
    return ordered, [(item.time, item.order) for item in ordered]


def _within_window_before(ordered, keys, success, window: dt.timedelta) -> list:
    """정렬된 이벤트 중 success 직전 window 안에 든 것을 돌려준다."""
    if not ordered:
        return []
    right = bisect_left(keys, (success.time, success.order))
    left = bisect_left(keys, (success.time - window, -1))
    return ordered[left:right]


def detect_brute_force_success(events, config: AuthTriageConfig) -> list:
    """성공 로그인 직전 창에 같은 IP 또는 같은 계정의 실패가 쌓여 있던 경우."""
    ordered = sorted(events, key=lambda item: (item.time, item.order))
    failures = [e for e in ordered if e.action == "failure"]
    failures_by_ip = {
        key: _indexed(items)
        for key, items in _group([e for e in failures if e.src_ip], lambda e: e.src_ip).items()
    }
    failures_by_user = {
        key: _indexed(items)
        for key, items in _group(
            [e for e in failures if e.user], lambda e: e.user.lower()
        ).items()
    }
    window = dt.timedelta(minutes=config.success_window_minutes)
    threshold = config.success_fail_threshold
    findings = []
    for success in (e for e in ordered if e.action == "success"):
        ip_failures = []
        if success.src_ip and success.src_ip in failures_by_ip:
            ordered_ip, keys_ip = failures_by_ip[success.src_ip]
            ip_failures = _within_window_before(ordered_ip, keys_ip, success, window)
        user_failures = []
        if success.user and success.user.lower() in failures_by_user:
            ordered_user, keys_user = failures_by_user[success.user.lower()]
            user_failures = _within_window_before(ordered_user, keys_user, success, window)
        ip_hit = len(ip_failures) >= threshold
        user_hit = len(user_failures) >= threshold
        if not (ip_hit or user_hit):
            continue
        if ip_hit and user_hit:
            scope = "ip+account"
        elif ip_hit:
            scope = "ip"
        else:
            scope = "account"

        union = {}
        for event in ip_failures + user_failures:
            union[(event.time, event.order)] = event
        union_failures = [union[key] for key in sorted(union)]
        evidence_pool = union_failures
        if config.evidence_limit > 1:
            evidence = evidence_pool[: config.evidence_limit - 1] + [success]
        else:
            evidence = [success]
        findings.append(
            _make_finding(
                "brute_force_success",
                "high",
                "실패 반복 직후 로그인 성공 (브루트포스·크리덴셜 스터핑 의심)",
                f"성공 직전 {config.success_window_minutes}분 내 같은 IP 실패"
                f" {len(ip_failures)}건 / 같은 계정 실패 {len(user_failures)}건"
                f" (임계 {threshold}건, 범위 {scope}) 후 성공",
                union_failures + [success],
                config,
                ip=success.src_ip,
                user=success.user,
                scope=scope,
                count=len(union_failures),
                evidence=evidence,
                extra={
                    "ip_failures": len(ip_failures),
                    "account_failures": len(user_failures),
                },
            )
        )
    return findings


def detect_invalid_user_repeat(events, config: AuthTriageConfig) -> list:
    """존재하지 않는 계정 이름(Invalid user)을 반복해 시도한 IP와 계정 이름."""
    invalid = [e for e in events if e.invalid_user or e.action == "invalid_user"]
    threshold = config.invalid_user_threshold
    findings = []
    for ip, items in _group([e for e in invalid if e.src_ip], lambda e: e.src_ip).items():
        if len(items) < threshold:
            continue
        users = sorted({e.user for e in items if e.user})
        findings.append(
            _make_finding(
                "invalid_user_repeat",
                "medium",
                f"없는 계정 이름으로 반복 시도 ({display_ip(ip, config)})",
                f"Invalid user 시도 {len(items)}건 (임계 {threshold}건),"
                f" 계정 이름 {len(users)}개",
                items,
                config,
                ip=ip,
                scope="ip",
                extra={"distinct_users": len(users), "users": users[:10]},
            )
        )
    for user_key, items in _group(
        [e for e in invalid if e.user], lambda e: e.user.lower()
    ).items():
        if len(items) < threshold:
            continue
        ips = sorted({e.src_ip for e in items if e.src_ip})
        if len(ips) < 2:
            # 한 IP 안의 반복은 IP 범위 항목이 이미 보여 준다
            continue
        findings.append(
            _make_finding(
                "invalid_user_repeat",
                "medium",
                f"없는 계정 이름 반복 시도 — {items[0].user}",
                f"'{items[0].user}' 계정 이름으로 Invalid user 시도 {len(items)}건,"
                f" 출발지 IP {len(ips)}개",
                items,
                config,
                user=items[0].user,
                scope="account",
                extra={
                    "distinct_ips": len(ips),
                    "ips": [display_ip(ip, config) for ip in ips[:10]],
                },
            )
        )
    return findings


def detect_off_hours_success(events, config: AuthTriageConfig) -> list:
    """심야 시간대(기본 00:00~06:00, 사이트 시간대)의 로그인 성공."""
    successes = [e for e in events if e.action == "success"]
    findings = []
    for (_user_key, ip), items in _group(
        successes, lambda e: ((e.user or "").lower(), e.src_ip)
    ).items():
        night = [e for e in items if is_night(e.time, config)]
        if not night:
            continue
        findings.append(
            _make_finding(
                "success_off_hours",
                "medium",
                "심야 시간대 로그인 성공",
                f"{config.night_hours} ({config.site_tz}) 기준 심야 성공 {len(night)}건",
                night,
                config,
                ip=ip,
                user=items[0].user,
            )
        )
    return findings


def detect_new_ip_success(events, config: AuthTriageConfig) -> list:
    """로그 기간 안에서 그 IP의 첫 등장이 성공 로그인이던 경우."""
    ordered = sorted(events, key=lambda item: (item.time, item.order))
    findings = []
    for ip, items in _group([e for e in ordered if e.src_ip], lambda e: e.src_ip).items():
        if _ip_allowed(ip, config):
            continue
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        if items[0].action != "success":
            continue
        successes = [e for e in items if e.action == "success"]
        users = sorted({e.user for e in successes if e.user})
        findings.append(
            _make_finding(
                "success_new_ip",
                "medium",
                f"처음 보이는 IP에서 로그인 성공 ({display_ip(ip, config)})",
                f"로그 기간 내 이 IP의 첫 등장이 성공 로그인 ({len(successes)}건,"
                f" 계정 {len(users)}개)",
                successes,
                config,
                ip=ip,
                extra={"distinct_users": len(users), "users": users[:10]},
            )
        )
    return findings


def detect_untrusted_ip_success(events, config: AuthTriageConfig) -> list:
    """--allow-cidr 허용 대역 밖에서의 로그인 성공. 허용 대역이 없으면 건너뛴다."""
    if not config.allow_networks:
        return []
    successes = [e for e in events if e.action == "success" and e.src_ip]
    findings = []
    for (_user_key, ip), items in _group(
        successes, lambda e: ((e.user or "").lower(), e.src_ip)
    ).items():
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        if _ip_allowed(ip, config):
            continue
        findings.append(
            _make_finding(
                "success_untrusted_ip",
                "high",
                "허용 대역 밖 IP에서 로그인 성공",
                f"IP {display_ip(ip, config)} 가 허용 대역에 없음 (성공 {len(items)}건)",
                items,
                config,
                ip=ip,
                user=items[0].user,
            )
        )
    return findings


DETECTORS = (
    detect_brute_force,
    detect_password_spray,
    detect_brute_force_success,
    detect_invalid_user_repeat,
    detect_off_hours_success,
    detect_new_ip_success,
    detect_untrusted_ip_success,
)


# --------------------------------------------------------------------------
# 분석
# --------------------------------------------------------------------------


def analyze(events, config: AuthTriageConfig | None = None, load_result: LoadResult | None = None) -> dict:
    config = config or AuthTriageConfig()
    findings = []
    for detector in DETECTORS:
        findings.extend(detector(events, config))

    findings.sort(
        key=lambda item: (
            SEVERITY_RANK.get(item["severity"], 99),
            -item["count"],
            item["rule"],
            item["ip"],
            item["user"],
        )
    )

    times = [event.time for event in events]
    actions = Counter(event.action for event in events)
    by_severity = Counter(item["severity"] for item in findings)
    by_rule = Counter(item["rule"] for item in findings)

    ip_stats = defaultdict(
        lambda: {"failures": 0, "successes": 0, "invalid_users": 0, "users": set()}
    )
    for event in events:
        if not event.src_ip:
            continue
        stat = ip_stats[event.src_ip]
        if event.action == "success":
            stat["successes"] += 1
        elif event.action == "failure":
            stat["failures"] += 1
        if event.invalid_user or event.action == "invalid_user":
            stat["invalid_users"] += 1
        if event.user:
            stat["users"].add(event.user.lower())

    # 마스킹 옵션이 켜지면 가려진 값이 같은 IP는 표에서 한 줄로 합친다
    masked_stats = {}
    masked_users = defaultdict(set)
    for ip, stat in ip_stats.items():
        label = display_ip(ip, config)
        bucket = masked_stats.setdefault(
            label, {"failures": 0, "successes": 0, "invalid_users": 0}
        )
        bucket["failures"] += stat["failures"]
        bucket["successes"] += stat["successes"]
        bucket["invalid_users"] += stat["invalid_users"]
        masked_users[label] |= stat["users"]

    top_ips = []
    ordered_ips = sorted(
        masked_stats.items(),
        key=lambda pair: (
            -(pair[1]["failures"] + pair[1]["invalid_users"]),
            -pair[1]["successes"],
            pair[0],
        ),
    )[:10]
    for label, stat in ordered_ips:
        top_ips.append(
            {
                "ip": label,
                "failures": stat["failures"],
                "successes": stat["successes"],
                "invalid_users": stat["invalid_users"],
                "distinct_users": len(masked_users[label]),
            }
        )

    source = {
        "files": list(load_result.files) if load_result else [],
        "events": len(events),
        "success_events": actions.get("success", 0),
        "failure_events": actions.get("failure", 0),
        "invalid_user_events": actions.get("invalid_user", 0),
        "unparsed_lines": load_result.unparsed_lines if load_result else 0,
        "formats": dict(load_result.formats) if load_result else {},
        "first_event_utc": iso_utc(min(times)) if times else "",
        "last_event_utc": iso_utc(max(times)) if times else "",
    }

    return {
        "schema": SCHEMA,
        "tool": "forenzer_dfir.auth_log_triage",
        "generated_at": iso_utc(dt.datetime.now(dt.timezone.utc)),
        "source": source,
        "config": {
            "site_tz": config.site_tz,
            "night_hours": config.night_hours,
            "brute_force": {
                "window_minutes": config.brute_window_minutes,
                "threshold": config.brute_threshold,
            },
            "password_spray": {
                "window_minutes": config.spray_window_minutes,
                "threshold_accounts": config.spray_accounts,
            },
            "brute_force_success": {
                "window_minutes": config.success_window_minutes,
                "threshold_failures": config.success_fail_threshold,
            },
            "invalid_user_threshold": config.invalid_user_threshold,
            "allow_networks": [str(network) for network in config.allow_networks],
            "mask_private": config.mask_private,
            "syslog_year": config.syslog_year,
        },
        "summary": {
            "finding_count": len(findings),
            "by_severity": {name: by_severity.get(name, 0) for name in SEVERITIES},
            "by_rule": dict(by_rule.most_common()),
            "distinct_source_ips": len(ip_stats),
            "top_source_ips": top_ips,
        },
        "findings": findings,
    }


# --------------------------------------------------------------------------
# 출력
# --------------------------------------------------------------------------


def to_markdown(result: dict) -> str:
    source = result["source"]
    summary = result["summary"]
    formats = source.get("formats") or {}
    format_text = ", ".join(f"{name} {count}건" for name, count in formats.items())
    lines = [
        "# 인증 로그 트리아지",
        "",
        f"- 생성: {result['generated_at']}",
        f"- 파일 {len(source['files'])}개 / 이벤트 {source['events']}건"
        f" (성공 {source['success_events']} / 실패 {source['failure_events']}"
        f" / Invalid user {source['invalid_user_events']}),"
        f" 미해석 줄 {source['unparsed_lines']}건",
        f"- 기간(UTC): {source['first_event_utc'] or '-'} ~ {source['last_event_utc'] or '-'}",
        f"- 확인 필요 항목: high {summary['by_severity']['high']}건 /"
        f" medium {summary['by_severity']['medium']}건 /"
        f" low {summary['by_severity']['low']}건",
    ]
    if format_text:
        lines.append(f"- 이벤트 형식: {format_text}")
    if summary["top_source_ips"]:
        lines += ["", "## 출발지 IP 상위", "", "| IP | 실패 | 성공 | Invalid user | 계정 수 |",
                  "| --- | --- | --- | --- | --- |"]
        for row in summary["top_source_ips"]:
            lines.append(
                f"| {row['ip'] or '-'} | {row['failures']} | {row['successes']} |"
                f" {row['invalid_users']} | {row['distinct_users']} |"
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
            if item.get("scope"):
                lines.append(f"- 범위: `{item['scope']}`")
            lines.append(
                f"- IP: `{item['ip'] or '-'}` / 사용자: `{item['user'] or '-'}`"
                f" / 건수: {item['count']}"
            )
            lines.append(
                f"- 구간(UTC): {item['first_seen_utc']} ~ {item['last_seen_utc']}"
            )
            lines.append(f"- 설명: {item['detail']}")
            if item.get("users"):
                lines.append(f"- 관련 계정: {', '.join(item['users'])}")
            if item.get("ips"):
                lines.append(f"- 관련 IP: {', '.join(item['ips'])}")
            if item["evidence"]:
                lines.append(f"- 근거(최대 {len(item['evidence'])}건):")
                for row in item["evidence"]:
                    extra = f" ua={row['user_agent']!r}" if row.get("user_agent") else ""
                    lines.append(
                        f"  - {row['time_utc']} (`{row['time_local']}`) `{row['action']}`"
                        f" user={row['user'] or '-'} ip={row['ip'] or '-'}"
                        f" source={row['source'] or '-'}{extra}"
                    )
            lines.append("")

    lines += [
        "## 읽는 법",
        "",
        "여기 표시된 것은 확정된 침해가 아니라 사람이 먼저 볼 후보다. 같은 IP의 반복",
        "실패는 오래된 비밀번호를 가진 자동화 계정이나 관리 스크립트의 오설정에서도",
        "나온다. 성공 직전 실패가 많았다고 해서 반드시 뚫린 것은 아니며, 야간 로그인은",
        "교대 근무나 해외 출장일 수 있다. 처음 보이는 IP는 수집 기간이 짧으면 정상",
        "사용자도 모두 처음에는 새 IP로 잡힌다. 같은 계정의 다른 이벤트와 IP 소유",
        "정보를 함께 보고 판단하라.",
        "",
    ]
    return "\n".join(lines)


def format_console(result: dict) -> str:
    source = result["source"]
    summary = result["summary"]
    lines = [
        f"[auth] 파일 {len(source['files'])}개 / 이벤트 {source['events']}건"
        f" (성공 {source['success_events']}, 실패 {source['failure_events']},"
        f" invalid {source['invalid_user_events']}) / 미해석 {source['unparsed_lines']}줄",
        f"       확인 항목 {summary['finding_count']}건"
        f" (high {summary['by_severity']['high']}, medium {summary['by_severity']['medium']},"
        f" low {summary['by_severity']['low']})",
    ]
    for item in result["findings"][:20]:
        lines.append(
            f"  [{item['severity']}] {item['rule']} | {item['ip'] or '-'} |"
            f" {item['user'] or '-'} | {item['count']}건 | {item['first_seen_utc']}"
        )
    if len(result["findings"]) > 20:
        lines.append(f"  … 외 {len(result['findings']) - 20}건")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def load_allow_networks(path: str) -> list:
    networks = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        networks.append(ipaddress.ip_network(text, strict=False))
    return networks


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m forenzer_dfir.auth_log_triage",
        description="SSH auth.log·웹 인증 로그에서 브루트포스와 이상 로그인 후보를 추린다",
    )
    parser.add_argument(
        "paths", nargs="+", help="인증 로그 파일 또는 디렉터리 (여러 개 가능)"
    )
    parser.add_argument(
        "--input-format", choices=["auto", "syslog", "jsonl", "csv"], default="auto",
        help="입력 형식 (기본: 확장자·첫 줄로 자동 판단)",
    )
    parser.add_argument("--delimiter", default=",", help="CSV 구분자 (기본: ,)")
    parser.add_argument(
        "--format", choices=["console", "markdown", "md", "json"], default="console",
        help="출력 형식 (기본: console, md는 markdown과 같음)",
    )
    parser.add_argument("-o", "--output", help="결과 파일 경로")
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
        "--brute-window", type=int, default=10,
        help="브루트포스 판정 창(분, 기본: 10)",
    )
    parser.add_argument(
        "--brute-threshold", type=int, default=5,
        help="브루트포스 실패 임계 건수 (기본: 5)",
    )
    parser.add_argument(
        "--spray-window", type=int, default=15,
        help="패스워드 스프레이 판정 창(분, 기본: 15)",
    )
    parser.add_argument(
        "--spray-accounts", type=int, default=5,
        help="패스워드 스프레이로 볼 서로 다른 계정 수 (기본: 5)",
    )
    parser.add_argument(
        "--success-window", type=int, default=15,
        help="성공 직전 실패를 볼 창(분, 기본: 15)",
    )
    parser.add_argument(
        "--success-fail-threshold", type=int, default=3,
        help="성공 직전 실패 임계 건수 (기본: 3)",
    )
    parser.add_argument(
        "--invalid-user-threshold", type=int, default=3,
        help="Invalid user 반복 임계 건수 (기본: 3)",
    )
    parser.add_argument(
        "--allow-cidr", help="허용 IP 대역 파일 (한 줄에 하나, 예: 192.0.2.0/24)"
    )
    parser.add_argument(
        "--mask-private", action="store_true",
        help="사설·예약 IP의 호스트 부분을 x로 마스킹 (예: 192.168.10.20 → 192.168.x.x)",
    )
    parser.add_argument(
        "--evidence-limit", type=int, default=10, help="항목별 근거 최대 건수 (기본: 10)"
    )
    parser.add_argument(
        "--syslog-year", type=int,
        help="고전 syslog 시각(연도 없음)에 붙일 연도 (기본: 현재 연도)",
    )
    parser.add_argument(
        "--fail-on", choices=["none", "medium", "high"], default="none",
        help="이 심각도 이상이면 종료 코드 1 (기본: none)",
    )
    return parser


def _build_config(args) -> AuthTriageConfig:
    config = AuthTriageConfig(
        site_tz=args.site_tz,
        night_hours=args.night_hours,
        mask_private=args.mask_private,
        syslog_year=args.syslog_year,
    )
    config.brute_window_minutes = max(1, args.brute_window)
    config.brute_threshold = max(2, args.brute_threshold)
    config.spray_window_minutes = max(1, args.spray_window)
    config.spray_accounts = max(2, args.spray_accounts)
    config.success_window_minutes = max(1, args.success_window)
    config.success_fail_threshold = max(2, args.success_fail_threshold)
    config.invalid_user_threshold = max(2, args.invalid_user_threshold)
    config.evidence_limit = max(1, args.evidence_limit)
    if args.allow_cidr:
        config.allow_networks = load_allow_networks(args.allow_cidr)
    return config


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        config = _build_config(args)
        load_result = load_events(
            args.paths, fmt=args.input_format, delimiter=args.delimiter, config=config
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

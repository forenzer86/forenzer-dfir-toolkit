"""M365 Unified Audit Log 감사 트리아지.

내보낸 감사 로그(CSV/JSON)에서 "사람이 먼저 봐야 할 것"만 추려 내는 도구다.
대량 파일 다운로드, 업무 시간 밖·허용되지 않은 IP에서의 로그인, 메일
자동전달 규칙 생성/변경, 사서함 권한 부여, 앱 동의, 관리 역할 변경,
대량 삭제를 규칙으로 훑고 근거 레코드를 함께 남긴다.

사용 예::

    python3 -m forenzer_dfir.m365_audit_triage \\
        examples/sample_m365/audit_log_sample.csv \\
        --format markdown --output triage.md

    python3 -m forenzer_dfir.m365_audit_triage audit.json \\
        --allow-cidr office-cidrs.txt --work-hours 9:00-18:00 --fail-on high

기본 시간대는 Asia/Seoul이며, 업무 시간 판정에만 쓴다. 로그의 시각은
UTC로 남긴다. 규칙은 "이상하다"를 확정하지 않고 "확인할 가치가 있다"를
표시하는 수준으로 설계했다.
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .common import ensure_parent, iso_utc, parse_datetime

try:  # Python 3.9+
    from zoneinfo import ZoneInfo
except ImportError:  # pragma: no cover
    ZoneInfo = None  # type: ignore

SCHEMA = "forenzer.m365_triage/1"
DEFAULT_BUSINESS_TZ = "Asia/Seoul"
SEVERITIES = ("high", "medium", "low")

# UAL 필드 이름은 내보내기 방식마다 조금씩 다르다. 소문자·공백·기호 제거 후 비교한다.
FIELD_ALIASES = {
    "time": ["creationdate", "creationtime", "timecreated", "timestamp",
             "createddatetime", "eventcreationtime", "date"],
    "user": ["userid", "userprincipalname", "user", "actorupn", "actor",
             "mailboxownerupn", "affecteduser"],
    "operation": ["operation", "activity", "operationname", "eventname"],
    "ip": ["clientip", "clientipaddress", "ipaddress", "actoripaddress",
           "remoteip", "sourceip"],
    "workload": ["workload", "service"],
    "object_id": ["objectid", "object", "targetobjectid", "itemname"],
    "parameters": ["parameters", "parameterlist", "details", "extendedproperties",
                   "modifiedproperties"],
}

DOWNLOAD_OPERATIONS = {
    "filedownloaded", "filesyncdownloadedfull", "filesyncdownloadedpartial",
    "filepreviewed", "fileaccessed", "attachmentdownloaded",
}
SIGNIN_OPERATIONS = {"userloggedin", "mailboxlogin", "userloggedinfailed"}
FAILED_SIGNIN_OPERATIONS = {"userloginfailed", "userloggedinfailed"}
INBOX_RULE_OPERATIONS = {
    "new-inboxrule", "set-inboxrule", "updateinboxrules", "enable-inboxrule",
    "remove-inboxrule",
}
FORWARD_KEYWORDS = ("forward", "redirect", "forwardasattachment", "forwardto", "redirectto")
MAILBOX_PERMISSION_OPERATIONS = {
    "add-mailboxpermission", "add-recipientpermission", "add-mailboxfolderpermission",
    "set-mailbox", "update-mailbox",
}
MAILBOX_RISK_KEYWORDS = ("fullaccess", "sendas", "sendonbehalf", "delegate")
APP_CONSENT_OPERATIONS = {
    "consent to application", "consenttoapplication", "add service principal",
    "add oauth2permissiongrant", "add serviceprincipalcredentials",
}
ROLE_OPERATIONS = {
    "new-managementroleassignment", "add-rolegroupmember", "set-rolegroup",
    "remove-rolegroupmember", "add-mailboxfolderpermission",
}
DELETE_OPERATIONS = {"harddelete", "softdelete", "movetodeleteditems"}


# --------------------------------------------------------------------------
# 레코드 정규화
# --------------------------------------------------------------------------


def _normal_key(key: str) -> str:
    return re.sub(r"[\s_\-.]", "", key or "").lower()


def _build_alias_index() -> dict[str, str]:
    index = {}
    for canonical, names in FIELD_ALIASES.items():
        for name in names:
            index[_normal_key(name)] = canonical
    return index


ALIAS_INDEX = _build_alias_index()


@dataclass
class AuditRecord:
    index: int
    time: datetime | None
    user: str
    operation: str
    ip: str
    workload: str
    object_id: str
    parameters: str
    raw: dict

    @property
    def time_utc(self) -> str:
        return iso_utc(self.time) if self.time else ""

    @property
    def operation_key(self) -> str:
        return self.operation.strip().lower()

    def brief(self, *, timezone_name: str | None = None) -> dict:
        payload = {
            "time_utc": self.time_utc,
            "user": self.user,
            "operation": self.operation,
            "ip": self.ip,
            "workload": self.workload,
            "object_id": self.object_id,
        }
        if timezone_name:
            payload["time_local"] = _to_local_text(self.time, timezone_name)
        return payload


def normalize_record(raw: dict, index: int) -> AuditRecord:
    mapped = {}
    for key, value in raw.items():
        canonical = ALIAS_INDEX.get(_normal_key(key))
        if canonical and canonical not in mapped and value not in (None, ""):
            mapped[canonical] = str(value).strip()
    return AuditRecord(
        index=index,
        time=_parse_audit_time(mapped.get("time", "")),
        user=mapped.get("user", ""),
        operation=mapped.get("operation", ""),
        ip=mapped.get("ip", ""),
        workload=mapped.get("workload", ""),
        object_id=mapped.get("object_id", ""),
        parameters=mapped.get("parameters", ""),
        raw=raw,
    )


def _parse_audit_time(value: str) -> datetime | None:
    text = (value or "").strip()
    if not text:
        return None
    candidates = [text]
    if "/" in text:
        candidates.append(text.replace("/", "-"))
    for candidate in candidates:
        try:
            parsed = parse_datetime(candidate, default_tz=timezone.utc)
        except ValueError:
            continue
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed
    # 마지막 시도: 흔한 비 ISO 표기
    for pattern in ("%b %d, %Y %I:%M:%S %p", "%d/%m/%Y %H:%M:%S"):
        try:
            return datetime.strptime(text, pattern).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def load_records(path: str | Path, fmt: str = "auto", delimiter: str = ",") -> list[AuditRecord]:
    source = Path(path)
    if not source.is_file():
        raise FileNotFoundError(f"감사 로그 파일이 없습니다: {source}")
    fmt = (fmt or "auto").lower()
    if fmt == "auto":
        fmt = "json" if source.suffix.lower() == ".json" else "csv"

    if fmt == "json":
        data = json.loads(source.read_text(encoding="utf-8-sig"))
        if isinstance(data, dict):
            for key in ("value", "records", "results", "Results", "items", "auditLogRecords"):
                if isinstance(data.get(key), list):
                    data = data[key]
                    break
            else:
                data = [data]
        if not isinstance(data, list):
            raise ValueError("JSON 감사 로그는 레코드 배열이어야 합니다.")
        raws = [item for item in data if isinstance(item, dict)]
    elif fmt == "csv":
        with open(source, "r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle, delimiter=delimiter)
            raws = []
            for row in reader:
                if not isinstance(row, dict):
                    continue
                cleaned = {
                    key: value for key, value in row.items()
                    if key is not None and isinstance(value, str)
                }
                if any(value.strip() for value in cleaned.values()):
                    raws.append(cleaned)
    else:
        raise ValueError(f"감사 로그 형식은 csv 또는 json만 지원합니다: {fmt}")

    return [normalize_record(raw, index) for index, raw in enumerate(raws, start=1)]


# --------------------------------------------------------------------------
# 설정과 결과 구조
# --------------------------------------------------------------------------


@dataclass
class TriageConfig:
    business_tz: str = DEFAULT_BUSINESS_TZ
    work_start: int = 8
    work_end: int = 19
    workdays: tuple[int, ...] = (0, 1, 2, 3, 4)
    allow_networks: list = field(default_factory=list)
    bulk_window_minutes: int = 10
    bulk_threshold: int = 20
    failed_window_minutes: int = 10
    failed_threshold: int = 5
    delete_window_minutes: int = 10
    delete_threshold: int = 25

    @property
    def tzinfo(self):
        if ZoneInfo is None:
            return timezone.utc
        try:
            return ZoneInfo(self.business_tz)
        except Exception:  # 알 수 없는 시간대 이름
            return timezone.utc


@dataclass
class Finding:
    rule: str
    severity: str
    title: str
    user: str
    ip: str
    count: int
    first_seen: str
    last_seen: str
    detail: str
    evidence: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "title": self.title,
            "user": self.user,
            "ip": self.ip,
            "count": self.count,
            "first_seen_utc": self.first_seen,
            "last_seen_utc": self.last_seen,
            "detail": self.detail,
            "evidence": self.evidence,
        }


def _to_local_text(moment: datetime | None, tz_name: str) -> str:
    if moment is None:
        return ""
    tz = timezone.utc
    if ZoneInfo is not None:
        try:
            tz = ZoneInfo(tz_name)
        except Exception:
            tz = timezone.utc
    return moment.astimezone(tz).strftime("%Y-%m-%d %H:%M:%S %Z")


def _group(records):
    groups = defaultdict(list)
    for record in records:
        groups[(record.user, record.ip)].append(record)
    for items in groups.values():
        items.sort(key=lambda item: (item.time or datetime.min.replace(tzinfo=timezone.utc), item.index))
    return groups


def densest_window(items: list[AuditRecord], window_seconds: float) -> list[AuditRecord]:
    """시간순 레코드에서 ``window_seconds`` 안에 가장 많이 몰린 구간을 찾는다."""
    timed = [item for item in items if item.time is not None]
    best: list[AuditRecord] = []
    left = 0
    for right in range(len(timed)):
        while (timed[right].time - timed[left].time).total_seconds() > window_seconds:
            left += 1
        if right - left + 1 > len(best):
            best = timed[left : right + 1]
    return best


def _finding_from_cluster(rule, severity, title, cluster, detail) -> Finding:
    return Finding(
        rule=rule,
        severity=severity,
        title=title,
        user=cluster[0].user,
        ip=cluster[0].ip,
        count=len(cluster),
        first_seen=cluster[0].time_utc,
        last_seen=cluster[-1].time_utc,
        detail=detail,
        evidence=[record.brief() for record in cluster[:10]],
    )


# --------------------------------------------------------------------------
# 탐지 규칙
# --------------------------------------------------------------------------


def detect_bulk_downloads(records, config: TriageConfig) -> list[Finding]:
    subjects = [r for r in records if r.operation_key in DOWNLOAD_OPERATIONS]
    findings = []
    for (user, ip), items in _group(subjects).items():
        cluster = densest_window(items, config.bulk_window_minutes * 60)
        if len(cluster) < config.bulk_threshold:
            continue
        objects = {item.object_id for item in cluster if item.object_id}
        findings.append(
            _finding_from_cluster(
                "bulk_file_download",
                "high",
                "짧은 시간에 대량 파일 다운로드",
                cluster,
                f"{config.bulk_window_minutes}분 내 다운로드/열람 {len(cluster)}건, "
                f"서로 다른 객체 {len(objects)}개",
            )
        )
    return findings


def detect_off_hours_signins(records, config: TriageConfig) -> list[Finding]:
    tz = config.tzinfo
    findings = []
    for (user, ip), items in _group(
        [r for r in records if r.operation_key in SIGNIN_OPERATIONS and r.time]
    ).items():
        off = []
        for record in items:
            local = record.time.astimezone(tz)
            if local.weekday() not in config.workdays or not (
                config.work_start <= local.hour < config.work_end
            ):
                off.append(record)
        if not off:
            continue
        findings.append(
            _finding_from_cluster(
                "signin_off_hours",
                "medium",
                "업무 시간 밖 로그인",
                off,
                f"{config.business_tz} 기준 업무 시간({config.work_start}:00~{config.work_end}:00) "
                f"밖 로그인 {len(off)}건",
            )
        )
    return findings


def detect_untrusted_ip_signins(records, config: TriageConfig) -> list[Finding]:
    if not config.allow_networks:
        return []
    findings = []
    for (user, ip), items in _group(
        [r for r in records if r.operation_key in SIGNIN_OPERATIONS and r.ip]
    ).items():
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            findings.append(
                _finding_from_cluster(
                    "signin_unparsed_ip",
                    "low",
                    "IP 형식을 해석할 수 없는 로그인",
                    items,
                    f"ClientIP={ip!r} 값을 IP로 해석하지 못했다. 원본 로그를 확인한다.",
                )
            )
            continue
        if any(address in network for network in config.allow_networks):
            continue
        severity = "high" if items[0].operation_key not in FAILED_SIGNIN_OPERATIONS else "medium"
        findings.append(
            _finding_from_cluster(
                "signin_untrusted_ip",
                severity,
                "허용 목록에 없는 IP에서 로그인",
                items,
                f"IP {ip} 가 허용 대역에 없음 (로그인 {len(items)}건)",
            )
        )
    return findings


def detect_failed_signin_bursts(records, config: TriageConfig) -> list[Finding]:
    subjects = [r for r in records if r.operation_key in FAILED_SIGNIN_OPERATIONS]
    findings = []
    for (user, ip), items in _group(subjects).items():
        cluster = densest_window(items, config.failed_window_minutes * 60)
        if len(cluster) < config.failed_threshold:
            continue
        findings.append(
            _finding_from_cluster(
                "signin_failed_burst",
                "medium",
                "짧은 시간에 반복된 로그인 실패",
                cluster,
                f"{config.failed_window_minutes}분 내 실패 {len(cluster)}건",
            )
        )
    return findings


def detect_inbox_rule_changes(records, config: TriageConfig) -> list[Finding]:
    findings = []
    for record in records:
        if record.operation_key not in INBOX_RULE_OPERATIONS:
            continue
        parameters = record.parameters.lower()
        risky = [word for word in FORWARD_KEYWORDS if word in parameters]
        severity = "high" if risky else "medium"
        detail = "메일 자동전달/리디렉션 흔적이 있는 규칙 변경" if risky else "사서함 규칙 변경"
        findings.append(
            Finding(
                rule="inbox_rule_forward" if risky else "inbox_rule_change",
                severity=severity,
                title="메일 자동전달 규칙 변경" if risky else "사서함 규칙 변경",
                user=record.user,
                ip=record.ip,
                count=1,
                first_seen=record.time_utc,
                last_seen=record.time_utc,
                detail=detail + (f" (키워드: {', '.join(risky)})" if risky else ""),
                evidence=[record.brief()],
            )
        )
    return findings


def detect_mailbox_permissions(records, config: TriageConfig) -> list[Finding]:
    findings = []
    for record in records:
        if record.operation_key not in MAILBOX_PERMISSION_OPERATIONS:
            continue
        parameters = record.parameters.lower()
        risky = [word for word in MAILBOX_RISK_KEYWORDS if word in parameters]
        if record.operation_key.startswith("add-") or risky:
            findings.append(
                Finding(
                    rule="mailbox_permission_change",
                    severity="high" if risky or "permission" in record.operation_key else "medium",
                    title="사서함 권한 변경",
                    user=record.user,
                    ip=record.ip,
                    count=1,
                    first_seen=record.time_utc,
                    last_seen=record.time_utc,
                    detail="사서함 위임/권한 부여 흔적" + (
                        f" (키워드: {', '.join(risky)})" if risky else ""
                    ),
                    evidence=[record.brief()],
                )
            )
    return findings


def detect_app_consents(records, config: TriageConfig) -> list[Finding]:
    findings = []
    for record in records:
        if record.operation_key in APP_CONSENT_OPERATIONS:
            findings.append(
                Finding(
                    rule="app_consent",
                    severity="high",
                    title="애플리케이션 동의/서비스 주체 추가",
                    user=record.user,
                    ip=record.ip,
                    count=1,
                    first_seen=record.time_utc,
                    last_seen=record.time_utc,
                    detail="OAuth 동의 또는 서비스 주체 생성. 부여된 권한 범위를 확인한다.",
                    evidence=[record.brief()],
                )
            )
    return findings


def detect_role_changes(records, config: TriageConfig) -> list[Finding]:
    findings = []
    for record in records:
        if record.operation_key in ROLE_OPERATIONS:
            findings.append(
                Finding(
                    rule="admin_role_change",
                    severity="high",
                    title="관리 역할/권한 부여",
                    user=record.user,
                    ip=record.ip,
                    count=1,
                    first_seen=record.time_utc,
                    last_seen=record.time_utc,
                    detail="관리 역할 할당 또는 역할 그룹 변경",
                    evidence=[record.brief()],
                )
            )
    return findings


def detect_mass_deletes(records, config: TriageConfig) -> list[Finding]:
    subjects = [r for r in records if r.operation_key in DELETE_OPERATIONS]
    findings = []
    for (user, ip), items in _group(subjects).items():
        cluster = densest_window(items, config.delete_window_minutes * 60)
        if len(cluster) < config.delete_threshold:
            continue
        findings.append(
            _finding_from_cluster(
                "mass_delete",
                "medium",
                "짧은 시간에 대량 삭제",
                cluster,
                f"{config.delete_window_minutes}분 내 삭제 {len(cluster)}건",
            )
        )
    return findings


RULES = [
    detect_bulk_downloads,
    detect_off_hours_signins,
    detect_untrusted_ip_signins,
    detect_failed_signin_bursts,
    detect_inbox_rule_changes,
    detect_mailbox_permissions,
    detect_app_consents,
    detect_role_changes,
    detect_mass_deletes,
]


# --------------------------------------------------------------------------
# 분석
# --------------------------------------------------------------------------


def analyze(records: list[AuditRecord], config: TriageConfig) -> dict:
    findings: list[Finding] = []
    for rule in RULES:
        findings.extend(rule(records, config))

    severity_rank = {name: index for index, name in enumerate(SEVERITIES)}
    findings.sort(key=lambda item: (severity_rank.get(item.severity, 99), -item.count, item.user))

    times = [record.time for record in records if record.time]
    by_severity = Counter(item.severity for item in findings)
    by_rule = Counter(item.rule for item in findings)
    top_users = Counter(item.user for item in findings if item.user).most_common(10)
    undated = sum(1 for record in records if record.time is None)

    return {
        "schema": SCHEMA,
        "tool": "forenzer_dfir.m365_audit_triage",
        "generated_at": iso_utc(datetime.now(timezone.utc)),
        "source": {
            "records": len(records),
            "records_without_time": undated,
            "first_record_utc": iso_utc(min(times)) if times else "",
            "last_record_utc": iso_utc(max(times)) if times else "",
        },
        "config": {
            "business_tz": config.business_tz,
            "work_hours": f"{config.work_start}:00-{config.work_end}:00",
            "workdays": list(config.workdays),
            "allow_networks": [str(network) for network in config.allow_networks],
            "bulk_download": {
                "window_minutes": config.bulk_window_minutes,
                "threshold": config.bulk_threshold,
            },
            "failed_signin": {
                "window_minutes": config.failed_window_minutes,
                "threshold": config.failed_threshold,
            },
            "mass_delete": {
                "window_minutes": config.delete_window_minutes,
                "threshold": config.delete_threshold,
            },
        },
        "summary": {
            "finding_count": len(findings),
            "by_severity": {name: by_severity.get(name, 0) for name in SEVERITIES},
            "by_rule": dict(by_rule.most_common()),
            "top_users": [{"user": user, "findings": count} for user, count in top_users],
        },
        "findings": [item.to_dict() for item in findings],
    }


# --------------------------------------------------------------------------
# 출력
# --------------------------------------------------------------------------


def to_markdown(result: dict) -> str:
    source = result["source"]
    summary = result["summary"]
    lines = [
        "# M365 감사 로그 트리아지",
        "",
        f"- 생성: {result['generated_at']}",
        f"- 레코드 {source['records']}건"
        f" ({source['first_record_utc']} ~ {source['last_record_utc']}),"
        f" 시각 없음 {source['records_without_time']}건",
        f"- 확인 필요 항목: high {summary['by_severity']['high']}건 /"
        f" medium {summary['by_severity']['medium']}건 /"
        f" low {summary['by_severity']['low']}건",
        "",
        "## 규칙별 집계",
        "",
    ]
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
            lines.append(f"- 사용자: `{item['user'] or '-'}` / IP: `{item['ip'] or '-'}`")
            lines.append(
                f"- 건수: {item['count']} / 구간: {item['first_seen_utc']} ~ {item['last_seen_utc']}"
            )
            lines.append(f"- 설명: {item['detail']}")
            if item["evidence"]:
                lines.append("- 근거(최대 10건):")
                for row in item["evidence"]:
                    lines.append(
                        f"  - {row['time_utc']} `{row['operation']}` "
                        f"user={row['user'] or '-'} ip={row['ip'] or '-'} "
                        f"object={row['object_id'] or '-'}"
                    )
            lines.append("")

    lines += [
        "## 읽는 법",
        "",
        "여기 표시된 것은 확정된 사고가 아니라 사람이 확인해야 할 후보다.",
        "대량 다운로드는 백업·동기화 클라이언트에서도 흔히 발생하고, 업무 시간 밖",
        "로그인은 해외 출장이나 야근일 수 있다. 같은 사용자의 다른 항목(전달 규칙,",
        "권한 변경)과 겹치는지, IP가 실제로 우리 조직의 것인지를 함께 보라.",
        "",
    ]
    return "\n".join(lines)


def format_console(result: dict) -> str:
    summary = result["summary"]
    lines = [
        f"[m365] 레코드 {result['source']['records']}건"
        f" / 확인 항목 {summary['finding_count']}건"
        f" (high {summary['by_severity']['high']}, medium {summary['by_severity']['medium']},"
        f" low {summary['by_severity']['low']})"
    ]
    for item in result["findings"][:20]:
        lines.append(
            f"  [{item['severity']}] {item['rule']} | {item['user'] or '-'} |"
            f" {item['ip'] or '-'} | {item['count']}건 | {item['first_seen_utc']}"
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


def _parse_work_hours(text: str) -> tuple[int, int]:
    match = re.fullmatch(r"\s*(\d{1,2})(?::\d{2})?\s*[-~]\s*(\d{1,2})(?::\d{2})?\s*", text)
    if not match:
        raise ValueError(f"업무 시간 형식은 '9:00-18:00' 입니다: {text!r}")
    start, end = int(match.group(1)), int(match.group(2))
    if not (0 <= start <= 23 and 1 <= end <= 24 and start < end):
        raise ValueError(f"업무 시간 범위가 잘못되었습니다: {text!r}")
    return start, end


def _parse_workdays(text: str) -> tuple[int, ...]:
    days = []
    for item in text.split(","):
        item = item.strip()
        if not item:
            continue
        value = int(item)
        if not 0 <= value <= 6:
            raise ValueError(f"요일은 0(월)~6(일)입니다: {item}")
        days.append(value)
    if not days:
        raise ValueError("업무 요일이 비어 있습니다.")
    return tuple(sorted(set(days)))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m forenzer_dfir.m365_audit_triage",
        description="M365 Unified Audit Log 고위험 이벤트 트리아지",
    )
    parser.add_argument("path", help="감사 로그 파일 (.csv 또는 .json)")
    parser.add_argument(
        "--input-format", choices=["auto", "csv", "json"], default="auto",
        help="입력 형식 (기본: 확장자로 판단)",
    )
    parser.add_argument("--delimiter", default=",", help="CSV 구분자 (기본: ,)")
    parser.add_argument(
        "--format", choices=["console", "json", "markdown"], default="console",
        help="출력 형식 (기본: console)",
    )
    parser.add_argument("-o", "--output", help="결과 파일 경로")
    parser.add_argument("--json", action="store_true", help="--format json 과 같음")
    parser.add_argument(
        "--business-tz", default=DEFAULT_BUSINESS_TZ,
        help=f"업무 시간 판정 시간대 (기본: {DEFAULT_BUSINESS_TZ})",
    )
    parser.add_argument("--work-hours", default="8:00-19:00", help="업무 시간 (기본: 8:00-19:00)")
    parser.add_argument("--workdays", default="0,1,2,3,4", help="업무 요일, 0=월 (기본: 0,1,2,3,4)")
    parser.add_argument(
        "--allow-cidr", help="허용 IP 대역 파일 (한 줄에 하나, 예: 203.0.113.0/24)"
    )
    parser.add_argument(
        "--bulk-threshold", type=int, default=20, help="대량 다운로드 임계 건수 (기본: 20)"
    )
    parser.add_argument(
        "--bulk-window", type=int, default=10, help="대량 다운로드 판정 창(분, 기본: 10)"
    )
    parser.add_argument(
        "--failed-threshold", type=int, default=5, help="로그인 실패 임계 건수 (기본: 5)"
    )
    parser.add_argument(
        "--delete-threshold", type=int, default=25, help="대량 삭제 임계 건수 (기본: 25)"
    )
    parser.add_argument(
        "--fail-on", choices=["none", "medium", "high"], default="none",
        help="이 심각도 이상이면 종료 코드 1 (기본: none)",
    )
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        config = TriageConfig(business_tz=args.business_tz)
        config.work_start, config.work_end = _parse_work_hours(args.work_hours)
        config.workdays = _parse_workdays(args.workdays)
        if args.allow_cidr:
            config.allow_networks = load_allow_networks(args.allow_cidr)
        config.bulk_threshold = max(2, args.bulk_threshold)
        config.bulk_window_minutes = max(1, args.bulk_window)
        config.failed_threshold = max(2, args.failed_threshold)
        config.delete_threshold = max(2, args.delete_threshold)

        records = load_records(args.path, args.input_format, args.delimiter)
        result = analyze(records, config)

        fmt = "json" if args.json else args.format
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
            threshold = SEVERITIES.index(args.fail_on)
            hit = any(SEVERITIES.index(item["severity"]) <= threshold for item in result["findings"])
            if hit:
                return 1
        return 0
    except (OSError, ValueError) as exc:
        print(f"오류: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

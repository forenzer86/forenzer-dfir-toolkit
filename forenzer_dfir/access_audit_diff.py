"""계정·권한 감사 Diff — 두 시점, 또는 인사 원장과 시스템 계정을 견주는 도구.

권한 감사에서 실제로 시간을 잡아먹는 일은 "지금 뭐가 문제인가"보다 "지난번과
무엇이 달라졌나"를 확인하는 쪽이다. 전월 말 스냅샷과 이번 달 스냅샷을 나란히
놓고 신규 계정, 새로 붙은 권한, 조용히 사라진 권한을 세고, 인사 원장과 맞춰
퇴직자 계정이 아직 살아 있는지 본다. 그리고 한 사람이 요청과 승인을 동시에
가진 직무분리(SoD) 위반 후보를 표시한다.

사용 예::

    # 두 시점 비교 (기준 스냅샷 → 현재 스냅샷)
    python3 -m forenzer_dfir.access_audit_diff diff \\
        examples/sample_access/accounts_baseline.csv \\
        examples/sample_access/accounts_current.csv \\
        --roster examples/sample_access/hr_roster.csv \\
        --format markdown --output access-diff.md

    # 인사 원장과 현재 시스템 계정만 비교
    python3 -m forenzer_dfir.access_audit_diff roster \\
        examples/sample_access/accounts_current.csv \\
        --roster examples/sample_access/hr_roster.csv \\
        --sod-policy examples/sample_access/sod_policy.json --format json

스냅샷 CSV는 한 줄에 "계정 하나 + 권한 하나"를 적는 형태를 가정한다. 한 계정이
권한을 여러 개 가지면 여러 줄로 적으면 되고, 계정 단위 정보(성명·사번·부서·상태)는
첫 줄의 값을 쓴다. 열 이름은 내보내기 도구마다 달라서 ``Account``/``계정``,
``Permission``/``권한``, ``EmployeeID``/``사번`` 같은 주요 별칭을 흡수한다.

여기서 나오는 것은 확정된 부정행위가 아니라 확인할 후보다. 퇴직자 계정이 남아
있는 것은 대개 회수 절차의 누락이고, 직무분리 후보는 소규모 조직에서는 업무
형편상 겸직으로 승인돼 있을 수 있다. 결과에는 그 판단에 필요한 근거만 남긴다.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import fnmatch
import io
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from .common import ensure_parent, iso_utc, parse_datetime

SCHEMA = "forenzer.access_audit_diff/1"
SEVERITIES = ("high", "medium", "low")
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES)}

# --------------------------------------------------------------------------
# 열 이름 별칭
# --------------------------------------------------------------------------

COLUMN_ALIASES = {
    "account": [
        "account", "accountid", "accountname", "login", "loginid", "userid",
        "username", "user", "samaccountname", "id", "계정", "계정id", "계정명", "아이디",
    ],
    "name": ["name", "displayname", "fullname", "employeename", "성명", "이름"],
    "employee_id": [
        "employeeid", "employeeno", "empno", "empid", "staffid", "사번", "직원번호",
    ],
    "department": ["department", "dept", "org", "organization", "team", "부서", "조직"],
    "email": ["email", "mail", "emailaddress", "이메일", "메일주소"],
    "status": [
        "status", "accountstatus", "employeestatus", "state", "상태", "계정상태", "재직상태",
    ],
    "system": [
        "system", "service", "application", "app", "target", "platform", "시스템", "대상시스템",
    ],
    "entitlement": [
        "entitlement", "permission", "permissions", "access", "accessright", "right",
        "privilege", "group", "roleassignment", "권한", "접근권한", "권한명",
    ],
    "role": ["role", "jobrole", "position", "직무", "역할", "직책"],
    "granted_at": [
        "grantedat", "granteddate", "assignedat", "assigneddate", "createdat",
        "createddate", "부여일", "부여일자", "부여시각",
    ],
    "termination_date": [
        "terminationdate", "terminatedat", "leavingdate", "enddate", "퇴직일", "퇴사일", "종료일",
    ],
}


def _normal_key(key: str) -> str:
    """열 이름 비교용 정규화: 공백·기호를 지우고 소문자로."""
    return re.sub(r"[\s_\-./]", "", key or "").lower()


def _build_alias_index() -> dict:
    index = {}
    for canonical, names in COLUMN_ALIASES.items():
        for name in names:
            index[_normal_key(name)] = canonical
    return index


ALIAS_INDEX = _build_alias_index()

# --------------------------------------------------------------------------
# 상태 분류
# --------------------------------------------------------------------------

TERMINATED_STATUSES = {
    "terminated", "resigned", "retired", "retirement", "dismissed", "offboarded",
    "퇴직", "퇴사", "계약종료", "해지", "면직",
}
SUSPENDED_STATUSES = {
    "inactive", "disabled", "suspended", "locked", "leave", "onleave", "on_leave",
    "휴직", "비활성", "정지", "잠김", "사용중지", "사용정지",
}
ACTIVE_STATUSES = {
    "active", "enabled", "employed", "inuse", "in_service", "재직", "재직중", "정상",
    "사용", "활성",
}

# 관리자급 권한으로 볼 키워드. 비교는 공백·기호를 지운 소문자 문자열에서 한다.
PRIVILEGE_KEYWORDS = (
    "admin", "administrator", "root", "superuser", "sysadmin", "dba",
    "fullcontrol", "manageall", "allaccess", "grant", "sudo", "owner",
    "privilege", "관리자", "최고관리", "전권",
)

# 직무분리 기본 규칙: 같은 업무 영역에서 요청 계열과 승인 계열을 함께 가지면 후보.
REQUEST_ACTIONS = {
    "request", "requester", "create", "prepare", "submit", "enter", "register",
    "요청", "신청", "등록", "작성", "기안",
}
APPROVE_ACTIONS = {
    "approve", "approver", "authorize", "release", "confirm", "승인", "결재", "확인",
}

RULE_TITLES = {
    "retained_terminated_account": "퇴직자 계정에 권한이 남아 있음",
    "retained_suspended_account": "휴직·비활성 계정에 권한이 남아 있음",
    "unmatched_account": "인사 원장에서 찾지 못한 계정",
    "status_conflict": "계정 상태와 인사 원장이 어긋남",
    "new_account": "기준 시점에 없던 계정",
    "new_privileged_grant": "관리자급 권한이 새로 부여됨",
    "new_privileged_role": "관리자급 역할이 새로 부여됨",
    "new_grant": "새로 부여된 권한",
    "sod_violation": "직무분리 위반 후보",
}


def classify_status(value: str) -> str:
    """상태 문자열을 active / terminated / suspended / unknown으로 나눈다."""
    key = _normal_key(value)
    if not key:
        return "unknown"
    if key in TERMINATED_STATUSES:
        return "terminated"
    if key in SUSPENDED_STATUSES:
        return "suspended"
    if key in ACTIVE_STATUSES:
        return "active"
    return "unknown"


def _split_entitlement(value: str):
    """``ERP.AP.REQUEST`` → (``erp.ap``, ``request``). 구분자가 없으면 (\"\", \"\")."""
    parts = [part for part in re.split(r"[.:/]", (value or "").strip()) if part]
    if len(parts) < 2:
        return "", ""
    return ".".join(parts[:-1]).lower(), parts[-1].lower()


def _compact(text: str) -> str:
    return re.sub(r"[\s_\-./]", "", (text or "").lower())


# --------------------------------------------------------------------------
# 설정과 결과 구조
# --------------------------------------------------------------------------


@dataclass
class SodRule:
    id: str
    title: str
    left: list
    right: list
    source: str = "policy"

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "left": list(self.left),
            "right": list(self.right),
            "source": self.source,
        }


DEFAULT_SOD_RULES = [
    SodRule(
        id="vendor_master_vs_payment",
        title="거래처 정보 관리와 지급 실행의 겸직",
        left=["*vendor*master*", "*vendor*maintain*", "*거래처*등록*"],
        right=["*payment*execute*", "*payment*release*", "*지급*실행*"],
        source="builtin",
    ),
    SodRule(
        id="prod_deploy_vs_source_merge",
        title="운영 배포와 소스 반영의 겸직",
        left=["*prod*deploy*", "*운영*배포*"],
        right=["*source*merge*", "*code*approve*"],
        source="builtin",
    ),
    SodRule(
        id="account_admin_vs_log_delete",
        title="계정 관리와 감사 로그 삭제의 겸직",
        left=["*account*admin*", "*user*admin*", "*계정*관리*"],
        right=["*audit*delete*", "*log*delete*", "*감사*삭제*"],
        source="builtin",
    ),
]


@dataclass
class AuditConfig:
    as_of: dt.date = field(default_factory=lambda: dt.datetime.now().date())
    privileged_patterns: list = field(default_factory=list)
    exclude_patterns: list = field(default_factory=list)
    sod_rules: list = field(default_factory=list)
    generic_sod: bool = True
    change_limit: int = 500
    evidence_limit: int = 10

    def is_excluded(self, account: str) -> bool:
        return any(pattern.search(account or "") for pattern in self.exclude_patterns)

    def is_privileged(self, text: str) -> bool:
        compact = _compact(text)
        if not compact:
            return False
        if any(keyword in compact for keyword in PRIVILEGE_KEYWORDS):
            return True
        return any(pattern.search(text or "") for pattern in self.privileged_patterns)


# --------------------------------------------------------------------------
# 스냅샷
# --------------------------------------------------------------------------


@dataclass
class AccessRow:
    index: int
    account: str
    name: str
    employee_id: str
    department: str
    email: str
    status_raw: str
    status_class: str
    system: str
    entitlement: str
    role: str
    granted_at: str
    privileged: bool
    raw: dict

    @property
    def grant_key(self) -> tuple:
        return (
            self.account.strip().lower(),
            self.system.strip().lower(),
            self.entitlement.strip().lower(),
        )

    def brief(self) -> dict:
        return {
            "account": self.account,
            "system": self.system,
            "entitlement": self.entitlement,
            "privileged": self.privileged,
            "granted_at": self.granted_at,
        }


@dataclass
class AccountInfo:
    key: str
    account: str
    name: str = ""
    employee_id: str = ""
    department: str = ""
    email: str = ""
    status_raw: str = ""
    status_class: str = "unknown"
    roles: set = field(default_factory=set)
    systems: set = field(default_factory=set)
    grants: list = field(default_factory=list)

    @property
    def privileged_grants(self) -> list:
        return [grant for grant in self.grants if grant.privileged]

    @property
    def label(self) -> str:
        if self.name:
            return f"{self.account} ({self.name})"
        return self.account

    def entitlement_names(self, limit: int | None = None) -> list:
        names = []
        for grant in self.grants:
            text = grant.entitlement
            if grant.system:
                text = f"{grant.system}/{text}"
            names.append(text)
        if limit is not None:
            return names[:limit]
        return names


@dataclass
class Snapshot:
    path: str
    rows: list
    grants: dict
    accounts: dict

    def account_count(self) -> int:
        return len(self.accounts)

    def privilege_count(self) -> int:
        return sum(1 for grant in self.grants.values() if grant.privileged)


@dataclass
class RosterEntry:
    index: int
    employee_id: str
    account: str
    email: str
    name: str
    department: str
    status_raw: str
    status_class: str
    termination_date: object
    raw: dict

    def effective_status(self, as_of: dt.date) -> str:
        """퇴직일이 지났으면 상태 문자열과 무관하게 퇴직으로 본다."""
        if self.status_class in ("terminated", "suspended"):
            return self.status_class
        if self.termination_date and self.termination_date <= as_of:
            return "terminated"
        if self.status_class == "active":
            return "active"
        return "unknown"

    def label(self) -> str:
        if self.name:
            return f"{self.employee_id or self.account or '-'} ({self.name})"
        return self.employee_id or self.account or "-"


@dataclass
class Roster:
    path: str
    entries: list
    by_employee_id: dict
    by_account: dict

    def match(self, info: AccountInfo):
        if info.employee_id:
            entry = self.by_employee_id.get(info.employee_id.strip().lower())
            if entry is not None:
                return entry
        for candidate in (info.account, info.email):
            if candidate:
                entry = self.by_account.get(candidate.strip().lower())
                if entry is not None:
                    return entry
        return None


def _read_csv_rows(path: str | Path, delimiter: str = ",") -> tuple:
    """주석(#)과 빈 줄을 걸러 낸 뒤 (헤더 목록, 행 딕셔너리 목록)을 돌려준다."""
    source = Path(path)
    if not source.is_file():
        raise FileNotFoundError(f"파일이 없습니다: {source}")
    text = source.read_text(encoding="utf-8-sig")
    lines = [
        line for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    if not lines:
        raise ValueError(f"CSV에 읽을 내용이 없습니다: {source}")
    reader = csv.DictReader(io.StringIO("\n".join(lines)), delimiter=delimiter)
    header = [name for name in (reader.fieldnames or []) if name is not None]
    rows = []
    for row in reader:
        if not isinstance(row, dict):
            continue
        cleaned = {
            key: (value if isinstance(value, str) else "")
            for key, value in row.items()
            if key is not None
        }
        if any(value.strip() for value in cleaned.values()):
            rows.append(cleaned)
    return header, rows


def _map_row(raw: dict) -> dict:
    mapped = {}
    for key, value in raw.items():
        canonical = ALIAS_INDEX.get(_normal_key(key))
        if canonical and canonical not in mapped and value not in (None, ""):
            mapped[canonical] = str(value).strip()
    return mapped


def _require_column(header: list, wanted: tuple, path, label: str) -> str:
    for name in header:
        canonical = ALIAS_INDEX.get(_normal_key(name))
        if canonical in wanted:
            return canonical
    raise ValueError(
        f"{path}: {label} 열을 찾지 못했습니다. 실제 열: {', '.join(header) or '(없음)'}"
    )


def load_snapshot(path: str | Path, delimiter: str = ",", config: AuditConfig | None = None) -> Snapshot:
    config = config or AuditConfig()
    header, raw_rows = _read_csv_rows(path, delimiter)
    _require_column(header, ("account",), path, "계정(Account)")
    # 헤더만 있고 데이터 행이 없는 파일은 "계정이 하나도 없는 시스템"의 정상적인
    # 스냅샷일 수 있으므로 허용한다. 파일 자체가 비어 있으면 _read_csv_rows가 거절한다.

    rows = []
    for index, raw in enumerate(raw_rows, start=1):
        mapped = _map_row(raw)
        account = mapped.get("account", "")
        if not account:
            raise ValueError(f"{path}: {index}번째 데이터 행에 계정 값이 없습니다.")
        entitlement = mapped.get("entitlement", "") or mapped.get("role", "")
        role = mapped.get("role", "")
        status_raw = mapped.get("status", "")
        rows.append(
            AccessRow(
                index=index,
                account=account,
                name=mapped.get("name", ""),
                employee_id=mapped.get("employee_id", ""),
                department=mapped.get("department", ""),
                email=mapped.get("email", ""),
                status_raw=status_raw,
                status_class=classify_status(status_raw),
                system=mapped.get("system", ""),
                entitlement=entitlement,
                role=role,
                granted_at=mapped.get("granted_at", ""),
                # 관리자급 판정은 권한 이름만 본다. 역할(직무)은 new_privileged_role에서 따로 본다.
                privileged=config.is_privileged(entitlement),
                raw=raw,
            )
        )
    return build_snapshot(rows, path=str(path))


def build_snapshot(rows: list, path: str = "<memory>") -> Snapshot:
    grants = {}
    accounts = {}
    for row in rows:
        key = row.account.strip().lower()
        info = accounts.get(key)
        if info is None:
            info = AccountInfo(key=key, account=row.account.strip())
            accounts[key] = info
        for attribute in ("name", "employee_id", "department", "email"):
            if not getattr(info, attribute) and getattr(row, attribute):
                setattr(info, attribute, getattr(row, attribute).strip())
        if not info.status_raw and row.status_raw:
            info.status_raw = row.status_raw.strip()
            info.status_class = row.status_class
        if row.role:
            info.roles.add(row.role.strip())
        if row.system:
            info.systems.add(row.system.strip())
        if row.entitlement:
            grant_key = row.grant_key
            if grant_key in grants:
                continue
            grants[grant_key] = row
            info.grants.append(row)
    for info in accounts.values():
        info.grants.sort(key=lambda grant: (grant.system.lower(), grant.entitlement.lower()))
    return Snapshot(path=path, rows=list(rows), grants=grants, accounts=accounts)


def load_roster(path: str | Path, delimiter: str = ",", as_of: dt.date | None = None) -> Roster:
    header, raw_rows = _read_csv_rows(path, delimiter)
    _require_column(header, ("employee_id", "account", "email"), path, "사번(EmployeeID)·계정·메일 중 하나")
    as_of = as_of or dt.datetime.now().date()

    entries = []
    by_employee_id = {}
    by_account = {}
    for index, raw in enumerate(raw_rows, start=1):
        mapped = _map_row(raw)
        employee_id = mapped.get("employee_id", "")
        account = mapped.get("account", "")
        email = mapped.get("email", "")
        if not (employee_id or account or email):
            raise ValueError(f"{path}: {index}번째 데이터 행에 사번·계정·메일이 모두 없습니다.")
        status_raw = mapped.get("status", "")
        termination_date = _parse_date(mapped.get("termination_date", ""))
        entry = RosterEntry(
            index=index,
            employee_id=employee_id,
            account=account,
            email=email,
            name=mapped.get("name", ""),
            department=mapped.get("department", ""),
            status_raw=status_raw,
            status_class=classify_status(status_raw),
            termination_date=termination_date,
            raw=raw,
        )
        entries.append(entry)
        if employee_id:
            by_employee_id.setdefault(employee_id.strip().lower(), entry)
        for candidate in (account, email):
            if candidate:
                by_account.setdefault(candidate.strip().lower(), entry)
    return Roster(
        path=str(path),
        entries=entries,
        by_employee_id=by_employee_id,
        by_account=by_account,
    )


def _parse_date(value: str):
    text = (value or "").strip()
    if not text:
        return None
    try:
        return parse_datetime(text).date()
    except ValueError:
        return None


# --------------------------------------------------------------------------
# 탐지
# --------------------------------------------------------------------------


def _finding(rule: str, severity: str, subject: str, detail: str, evidence=None) -> dict:
    return {
        "rule": rule,
        "severity": severity,
        "title": RULE_TITLES.get(rule, rule),
        "subject": subject,
        "detail": detail,
        "evidence": list(evidence or []),
    }


def _evidence_grants(info: AccountInfo, config: AuditConfig) -> list:
    lines = []
    grants = info.grants
    for grant in grants[: config.evidence_limit]:
        text = grant.entitlement or "(권한 값 없음)"
        if grant.system:
            text = f"{grant.system}/{text}"
        suffix = " [관리자급]" if grant.privileged else ""
        if grant.granted_at:
            suffix += f" (부여 {grant.granted_at})"
        lines.append(text + suffix)
    if len(grants) > config.evidence_limit:
        lines.append(f"… 외 {len(grants) - config.evidence_limit}건")
    if not grants:
        lines.append("남아 있는 권한 행이 없습니다.")
    return lines


def detect_retained_accounts(snapshot: Snapshot, roster: Roster | None,
                             config: AuditConfig) -> list:
    """퇴직·휴직 대상인데 시스템에 계정과 권한이 남아 있는 경우."""
    findings = []
    for key in sorted(snapshot.accounts):
        info = snapshot.accounts[key]
        if config.is_excluded(info.account):
            continue
        entry = roster.match(info) if roster is not None else None
        roster_status = entry.effective_status(config.as_of) if entry else None
        snapshot_status = info.status_class

        status = ""
        basis = ""
        if roster_status in ("terminated", "suspended"):
            status, basis = roster_status, "roster"
        elif snapshot_status in ("terminated", "suspended"):
            status, basis = snapshot_status, "snapshot"

        if entry is None and roster is not None and status == "":
            findings.append(
                _finding(
                    "unmatched_account",
                    "medium",
                    info.label,
                    "인사 원장에서 사번·계정·메일 어느 것으로도 찾지 못했습니다. "
                    "서비스·시스템 계정이면 --exclude-account로 빼고, 아니라면 소유자와 "
                    "등록 여부를 확인하세요.",
                    [
                        f"사번 {info.employee_id or '-'} / 부서 {info.department or '-'}",
                        f"권한 {len(info.grants)}건 / 대상 시스템 {', '.join(sorted(info.systems)) or '-'}",
                    ],
                )
            )

        if entry is not None and roster_status == "active" and snapshot_status in ("terminated", "suspended"):
            findings.append(
                _finding(
                    "status_conflict",
                    "low",
                    info.label,
                    "계정 스냅샷의 상태는 비활성·퇴직인데 인사 원장은 재직으로 되어 있습니다. "
                    "둘 중 어느 쪽이 최신인지, 인사 발령과 시스템 반영이 따로 도는지 확인하세요.",
                    [
                        f"스냅샷 상태: {info.status_raw or '-'}",
                        f"인사 원장 상태: {entry.status_raw or '-'} (사번 {entry.employee_id or '-'})",
                    ],
                )
            )

        if status == "":
            continue

        if status == "terminated":
            rule, severity = "retained_terminated_account", "high"
        else:
            rule, severity = "retained_suspended_account", "medium"

        privilege_count = len(info.privileged_grants)
        detail = (
            f"인사 기준 {status == 'terminated' and '퇴직' or '휴직·비활성'} 대상인데 "
            f"계정이 살아 있고 권한 {len(info.grants)}건이 남아 있습니다"
        )
        if privilege_count:
            detail += f" (관리자급 {privilege_count}건 포함)"
        detail += "."

        evidence = [
            f"판정 근거: {'인사 원장' if basis == 'roster' else '스냅샷 상태 값'}"
            + ("" if basis == "roster" else f" ({info.status_raw or '-'})"),
        ]
        if entry is not None:
            evidence.append(
                f"사번 {entry.employee_id or info.employee_id or '-'} / 부서 "
                f"{entry.department or info.department or '-'} / 원장 상태 "
                f"{entry.status_raw or '-'}"
                + (f" / 퇴직일 {entry.termination_date.isoformat()}" if entry.termination_date else "")
            )
        evidence.append(
            f"대상 시스템: {', '.join(sorted(info.systems)) or '-'}"
        )
        evidence.extend(_evidence_grants(info, config))
        findings.append(_finding(rule, severity, info.label, detail, evidence))
    return findings


def detect_sod(accounts: list, config: AuditConfig) -> list:
    """한 계정이 상충하는 두 권한을 동시에 가진 경우(직무분리 후보)."""
    findings = []
    for info in accounts:
        if config.is_excluded(info.account):
            continue
        entitlements = [grant.entitlement for grant in info.grants if grant.entitlement]

        if config.generic_sod:
            domains = defaultdict(lambda: {"request": [], "approve": []})
            for entitlement in entitlements:
                domain, action = _split_entitlement(entitlement)
                if not domain:
                    continue
                if action in REQUEST_ACTIONS:
                    domains[domain]["request"].append(entitlement)
                elif action in APPROVE_ACTIONS:
                    domains[domain]["approve"].append(entitlement)
            for domain in sorted(domains):
                sides = domains[domain]
                if not sides["request"] or not sides["approve"]:
                    continue
                findings.append(
                    _finding(
                        "sod_violation",
                        "high",
                        info.label,
                        f"`{domain}` 영역에서 요청 계열과 승인 계열 권한을 함께 가지고 있습니다. "
                        "겸직 승인이 있는지, 승인 단계가 시스템에서 실제로 분리되는지 확인하세요.",
                        [
                            "요청 계열: " + ", ".join(sorted(sides["request"])),
                            "승인 계열: " + ", ".join(sorted(sides["approve"])),
                        ],
                    )
                )

        for rule in config.sod_rules:
            left_hits = [
                entitlement for entitlement in entitlements
                if any(fnmatch.fnmatch(entitlement.lower(), pattern.lower()) for pattern in rule.left)
            ]
            right_hits = [
                entitlement for entitlement in entitlements
                if any(fnmatch.fnmatch(entitlement.lower(), pattern.lower()) for pattern in rule.right)
            ]
            if not left_hits or not right_hits:
                continue
            title = f" ({rule.title})" if rule.title else ""
            findings.append(
                _finding(
                    "sod_violation",
                    "high",
                    info.label,
                    f"직무분리 정책 `{rule.id}`{title}에 걸리는 권한 조합입니다. "
                    "정책에 정의된 두 업무를 같은 사람이 수행하고 있는지 확인하세요.",
                    [
                        f"정책 {rule.id}: " + ", ".join(sorted(set(left_hits)))
                        + " ↔ " + ", ".join(sorted(set(right_hits))),
                    ],
                )
            )
    return findings


def _change_entry(account: str, info: AccountInfo, limit: int) -> dict:
    return {
        "account": account,
        "name": info.name,
        "employee_id": info.employee_id,
        "department": info.department,
        "grants": len(info.grants),
        "privileged_grants": len(info.privileged_grants),
        "entitlements": info.entitlement_names(limit=limit),
    }


def _grant_entry(row: AccessRow) -> dict:
    return {
        "account": row.account,
        "system": row.system,
        "entitlement": row.entitlement,
        "privileged": row.privileged,
        "granted_at": row.granted_at,
    }


def analyse_diff(before: Snapshot, after: Snapshot, roster: Roster | None = None,
                 config: AuditConfig | None = None) -> dict:
    config = config or AuditConfig()
    findings = []

    new_account_keys = sorted(set(after.accounts) - set(before.accounts))
    removed_account_keys = sorted(set(before.accounts) - set(after.accounts))
    new_grant_keys = sorted(set(after.grants) - set(before.grants))
    revoked_grant_keys = sorted(set(before.grants) - set(after.grants))

    for key in new_account_keys:
        info = after.accounts[key]
        evidence = [
            f"부서 {info.department or '-'} / 사번 {info.employee_id or '-'}",
            f"권한 {len(info.grants)}건"
            + (f" (관리자급 {len(info.privileged_grants)}건)" if info.privileged_grants else ""),
        ]
        evidence.extend(_evidence_grants(info, config))
        findings.append(
            _finding(
                "new_account",
                "medium",
                info.label,
                "기준 스냅샷에는 없던 계정입니다. 요청·승인 이력이 있는 신규 계정인지, "
                "테스트·임시 계정이 남은 것인지 확인하세요.",
                evidence,
            )
        )

    new_grants_by_account = defaultdict(list)
    for key in new_grant_keys:
        row = after.grants[key]
        new_grants_by_account[row.account.strip().lower()].append(row)

    for key in sorted(new_grants_by_account):
        rows = new_grants_by_account[key]
        info = after.accounts.get(key) or build_snapshot(rows).accounts.get(key)
        privileged_rows = [row for row in rows if row.privileged]
        if privileged_rows:
            evidence = [
                f"{row.system + '/' if row.system else ''}{row.entitlement}"
                + (f" (부여 {row.granted_at})" if row.granted_at else "")
                for row in privileged_rows[: config.evidence_limit]
            ]
            if len(privileged_rows) > config.evidence_limit:
                evidence.append(f"… 외 {len(privileged_rows) - config.evidence_limit}건")
            findings.append(
                _finding(
                    "new_privileged_grant",
                    "high",
                    info.label if info else rows[0].account,
                    f"관리자급으로 판단되는 권한 {len(privileged_rows)}건이 새로 부여되었습니다. "
                    "요청자·승인자와 부여 기간, 실제 사용 흔적을 함께 보세요.",
                    evidence,
                )
            )
        plain_rows = [row for row in rows if not row.privileged]
        if plain_rows:
            evidence = [
                f"{row.system + '/' if row.system else ''}{row.entitlement}"
                + (f" (부여 {row.granted_at})" if row.granted_at else "")
                for row in plain_rows[: config.evidence_limit]
            ]
            if len(plain_rows) > config.evidence_limit:
                evidence.append(f"… 외 {len(plain_rows) - config.evidence_limit}건")
            findings.append(
                _finding(
                    "new_grant",
                    "low",
                    info.label if info else plain_rows[0].account,
                    f"기준 대비 권한 {len(plain_rows)}건이 새로 부여되었습니다. "
                    "신청서·직무 변경과 맞는지 확인하세요.",
                    evidence,
                )
            )

    # 역할(직무) 자체가 관리자급으로 바뀐 경우
    for key in sorted(set(after.accounts) & set(before.accounts)):
        info = after.accounts[key]
        if config.is_excluded(info.account):
            continue
        old_roles = {role.lower() for role in before.accounts[key].roles}
        new_roles = [
            role for role in sorted(info.roles)
            if role.lower() not in old_roles and config.is_privileged(role)
        ]
        if new_roles:
            findings.append(
                _finding(
                    "new_privileged_role",
                    "high",
                    info.label,
                    "관리자급으로 보이는 역할이 새로 부여되었습니다.",
                    [f"새 역할: {', '.join(new_roles)}"],
                )
            )

    findings.extend(detect_retained_accounts(after, roster, config))
    findings.extend(detect_sod(list(after.accounts.values()), config))
    findings.sort(key=lambda item: (SEVERITY_RANK[item["severity"]], item["rule"], item["subject"]))

    changes = {
        "new_accounts": [
            _change_entry(after.accounts[key].account, after.accounts[key], config.evidence_limit)
            for key in new_account_keys[: config.change_limit]
        ],
        "removed_accounts": [
            _change_entry(before.accounts[key].account, before.accounts[key], config.evidence_limit)
            for key in removed_account_keys[: config.change_limit]
        ],
        "new_grants": [_grant_entry(after.grants[key]) for key in new_grant_keys[: config.change_limit]],
        "revoked_grants": [
            _grant_entry(before.grants[key]) for key in revoked_grant_keys[: config.change_limit]
        ],
        "truncated": {
            "new_accounts": len(new_account_keys) > config.change_limit,
            "removed_accounts": len(removed_account_keys) > config.change_limit,
            "new_grants": len(new_grant_keys) > config.change_limit,
            "revoked_grants": len(revoked_grant_keys) > config.change_limit,
        },
    }

    return _result(
        mode="diff",
        before=before,
        after=after,
        roster=roster,
        config=config,
        findings=findings,
        changes=changes,
        extra_summary={
            "new_accounts": len(new_account_keys),
            "removed_accounts": len(removed_account_keys),
            "new_grants": len(new_grant_keys),
            "revoked_grants": len(revoked_grant_keys),
        },
    )


def analyse_roster(snapshot: Snapshot, roster: Roster, config: AuditConfig | None = None) -> dict:
    config = config or AuditConfig()
    findings = detect_retained_accounts(snapshot, roster, config)
    findings.extend(detect_sod(list(snapshot.accounts.values()), config))
    findings.sort(key=lambda item: (SEVERITY_RANK[item["severity"]], item["rule"], item["subject"]))

    return _result(
        mode="roster",
        before=None,
        after=snapshot,
        roster=roster,
        config=config,
        findings=findings,
        changes={
            "new_accounts": [],
            "removed_accounts": [],
            "new_grants": [],
            "revoked_grants": [],
            "truncated": {},
        },
        extra_summary={
            "new_accounts": None,
            "removed_accounts": None,
            "new_grants": None,
            "revoked_grants": None,
        },
    )


def _result(mode, before, after, roster, config, findings, changes, extra_summary) -> dict:
    by_severity = Counter(item["severity"] for item in findings)
    by_rule = Counter(item["rule"] for item in findings)
    privileged_accounts = sorted(
        (
            {"account": info.account, "name": info.name,
             "privileged_grants": len(info.privileged_grants)}
            for info in after.accounts.values() if info.privileged_grants
        ),
        key=lambda item: (-item["privileged_grants"], item["account"]),
    )
    summary = {
        "accounts_before": before.account_count() if before else None,
        "accounts_after": after.account_count(),
        "grants_before": len(before.grants) if before else None,
        "grants_after": len(after.grants),
        "privileged_grants_after": after.privilege_count(),
        "finding_count": len(findings),
        "by_severity": {name: by_severity.get(name, 0) for name in SEVERITIES},
        "by_rule": dict(by_rule.most_common()),
        "top_privileged_accounts": privileged_accounts[:10],
    }
    summary.update(extra_summary)
    return {
        "schema": SCHEMA,
        "tool": "forenzer_dfir.access_audit_diff",
        "mode": mode,
        "generated_at": iso_utc(dt.datetime.now(dt.timezone.utc)),
        "as_of": config.as_of.isoformat(),
        "source": {
            "before": _snapshot_source(before),
            "after": _snapshot_source(after),
            "roster": {
                "path": roster.path,
                "entries": len(roster.entries),
            } if roster else None,
        },
        "config": {
            "as_of": config.as_of.isoformat(),
            "generic_sod": config.generic_sod,
            "sod_rules": [rule.to_dict() for rule in config.sod_rules],
            "exclude_patterns": [pattern.pattern for pattern in config.exclude_patterns],
            "change_limit": config.change_limit,
            "evidence_limit": config.evidence_limit,
        },
        "summary": summary,
        "changes": changes,
        "findings": findings,
    }


def _snapshot_source(snapshot: Snapshot | None) -> dict | None:
    if snapshot is None:
        return None
    return {
        "path": snapshot.path,
        "rows": len(snapshot.rows),
        "accounts": snapshot.account_count(),
        "grants": len(snapshot.grants),
        "privileged_grants": snapshot.privilege_count(),
    }


# --------------------------------------------------------------------------
# 출력
# --------------------------------------------------------------------------


def _source_line(source: dict | None) -> str:
    if not source:
        return "-"
    return f"{source['accounts']}계정 / {source['grants']}권한"


def to_markdown(result: dict) -> str:
    summary = result["summary"]
    source = result["source"]
    lines = ["# 계정·권한 감사 Diff", ""]

    if result["mode"] == "diff":
        lines.append(
            f"- 기준: `{source['before']['path']}` ({_source_line(source['before'])})"
        )
        lines.append(
            f"- 현재: `{source['after']['path']}` ({_source_line(source['after'])})"
        )
    else:
        lines.append(f"- 대상: `{source['after']['path']}` ({_source_line(source['after'])})")
    if source.get("roster"):
        lines.append(f"- 인사 원장: `{source['roster']['path']}` ({source['roster']['entries']}명)")
    lines.append(f"- 생성: {result['generated_at']} / 기준일: {result['as_of']}")
    if result["mode"] == "diff":
        lines.append(
            f"- 변경: 신규 계정 {summary['new_accounts']} / 회수 계정 {summary['removed_accounts']} /"
            f" 신규 권한 {summary['new_grants']} / 회수 권한 {summary['revoked_grants']}"
        )
    lines.append(
        f"- 관리자급 권한 {summary['privileged_grants_after']}건"
        f" / 확인 필요 항목: high {summary['by_severity']['high']}건,"
        f" medium {summary['by_severity']['medium']}건, low {summary['by_severity']['low']}건"
    )
    lines.append("")

    lines += ["## 먼저 볼 것", ""]
    if result["findings"]:
        for item in result["findings"][:10]:
            lines.append(
                f"- **[{item['severity']}]** {item['title']} — `{item['subject']}`: {item['detail']}"
            )
        if len(result["findings"]) > 10:
            lines.append(f"- … 외 {len(result['findings']) - 10}건 (아래 전체 목록)")
    else:
        lines.append("_두 시점 사이에 새로 생긴 계정·권한도, 남아 있는 퇴직자 계정도 없습니다._")
    lines.append("")

    lines += ["## 규칙별 집계", ""]
    if summary["by_rule"]:
        lines += ["| 규칙 | 건수 |", "| --- | --- |"]
        for rule, count in summary["by_rule"].items():
            lines.append(f"| `{rule}` — {RULE_TITLES.get(rule, rule)} | {count} |")
    else:
        lines.append("_탐지된 항목 없음_")

    labels = {"high": "High", "medium": "Medium", "low": "Low"}
    for severity in SEVERITIES:
        group = [item for item in result["findings"] if item["severity"] == severity]
        if not group:
            continue
        if lines and lines[-1] == "":
            lines.pop()
        lines += ["", f"## {labels[severity]} ({len(group)})", ""]
        for item in group:
            lines.append(f"### {item['title']}")
            lines.append("")
            lines.append(f"- 규칙: `{item['rule']}`")
            lines.append(f"- 대상: `{item['subject']}`")
            lines.append(f"- 설명: {item['detail']}")
            if item["evidence"]:
                lines.append("- 근거:")
                for evidence in item["evidence"]:
                    lines.append(f"  - {evidence}")
            lines.append("")

    if result["mode"] == "diff":
        if lines and lines[-1] == "":
            lines.pop()
        lines += ["", "## 변경 목록", ""]
        changes = result["changes"]
        sections = [
            ("신규 계정", "new_accounts", _format_account_change),
            ("회수된 계정", "removed_accounts", _format_account_change),
            ("신규 권한", "new_grants", _format_grant_change),
            ("회수된 권한", "revoked_grants", _format_grant_change),
        ]
        for title, key, formatter in sections:
            items = changes.get(key) or []
            lines += [f"### {title} ({summary.get(key) if summary.get(key) is not None else len(items)})", ""]
            if not items:
                lines.append("_없음_")
            else:
                lines += ["| 계정 | 내용 |", "| --- | --- |"]
                for entry in items:
                    lines.append(formatter(entry))
            if (changes.get("truncated") or {}).get(key):
                lines.append("")
                lines.append(
                    f"_목록이 길어 앞 {len(items)}건만 표시했습니다. 전체는 `--format json`으로 받으세요._"
                )
            lines.append("")

    if summary["top_privileged_accounts"]:
        if lines and lines[-1] == "":
            lines.pop()
        lines += ["", "## 관리자급 권한 보유 계정", ""]
        lines += ["| 계정 | 이름 | 관리자급 권한 |", "| --- | --- | --- |"]
        for item in summary["top_privileged_accounts"]:
            lines.append(
                f"| `{item['account']}` | {item['name'] or '-'} | {item['privileged_grants']} |"
            )
        lines.append("")

    if lines and lines[-1] == "":
        lines.pop()
    lines += [
        "",
        "## 읽는 법",
        "",
        "여기 적힌 것은 확정된 부정행위가 아니라 사람이 확인할 자리다. 퇴직자 계정이",
        "남아 있는 것은 대개 회수 절차가 인사 발령을 따라가지 못한 결과이고, 직무분리는",
        "작은 조직에서 업무 형편상 겸직으로 승인해 둔 경우가 적지 않다. 반대로 관리자급",
        "권한이 새로 붙은 계정은 요청·승인 기록과 부여 기간을 함께 봐야 한다.",
        "",
        "관리자급 판정과 직무분리 탐지는 권한 이름의 패턴에 기대는 휴리스틱이다.",
        "권한 이름을 `시스템.업무.동작`처럼 규칙적으로 붙여 두면 훨씬 정확해지고,",
        "`--sod-policy`로 조직의 실제 상충 조합을 glob 패턴으로 적어 넣을 수 있다.",
        "`--exclude-account`에 서비스 계정 패턴을 넣어 두면 \"원장에 없는 계정\" 경고가",
        "줄어든다. 기준일(`--as-of`)은 퇴직일이 지난 원장 행을 퇴직으로 보는 데 쓴다.",
        "",
    ]
    return "\n".join(lines)


def _format_account_change(entry: dict) -> str:
    entitlements = ", ".join(entry["entitlements"][:5]) or "-"
    if len(entry["entitlements"]) > 5:
        entitlements += " …"
    return (
        f"| `{entry['account']}` | {entry['department'] or '-'} / 권한 {entry['grants']}건"
        f" (관리자급 {entry['privileged_grants']}) — {entitlements} |"
    )


def _format_grant_change(entry: dict) -> str:
    target = f"{entry['system'] + '/' if entry['system'] else ''}{entry['entitlement']}"
    suffix = " [관리자급]" if entry["privileged"] else ""
    if entry["granted_at"]:
        suffix += f" ({entry['granted_at']})"
    return f"| `{entry['account']}` | `{target}`{suffix} |"


def format_console(result: dict) -> str:
    summary = result["summary"]
    lines = [
        f"[access] {result['mode']} — 계정 {summary['accounts_after']}개"
        f" / 권한 {summary['grants_after']}건"
        f" / 확인 항목 {summary['finding_count']}건"
        f" (high {summary['by_severity']['high']}, medium {summary['by_severity']['medium']},"
        f" low {summary['by_severity']['low']})"
    ]
    if result["mode"] == "diff":
        lines.append(
            f"  변경: 신규 계정 {summary['new_accounts']} / 회수 계정 {summary['removed_accounts']}"
            f" / 신규 권한 {summary['new_grants']} / 회수 권한 {summary['revoked_grants']}"
        )
    for item in result["findings"][:20]:
        lines.append(f"  [{item['severity']}] {item['rule']} | {item['subject']} | {item['detail']}")
    if len(result["findings"]) > 20:
        lines.append(f"  … 외 {len(result['findings']) - 20}건")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def load_sod_policy(path: str) -> list:
    source = Path(path)
    if not source.is_file():
        raise FileNotFoundError(f"SoD 정책 파일이 없습니다: {source}")
    try:
        data = json.loads(source.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"SoD 정책 파일이 JSON이 아닙니다: {source} ({exc})") from exc
    if isinstance(data, dict):
        data = data.get("rules")
    if not isinstance(data, list):
        raise ValueError("SoD 정책은 규칙 배열이어야 합니다.")
    rules = []
    for index, item in enumerate(data, start=1):
        if not isinstance(item, dict):
            raise ValueError(f"SoD 정책 {index}번째 규칙이 객체가 아닙니다.")
        left = _as_pattern_list(item.get("left"))
        right = _as_pattern_list(item.get("right"))
        if not left or not right:
            raise ValueError(f"SoD 정책 {index}번째 규칙에 left/right 패턴이 모두 필요합니다.")
        rules.append(
            SodRule(
                id=str(item.get("id") or f"policy_{index}"),
                title=str(item.get("title") or ""),
                left=left,
                right=right,
                source="policy",
            )
        )
    return rules


def _as_pattern_list(value) -> list:
    if isinstance(value, str):
        return [part.strip() for part in value.split(",") if part.strip()]
    if isinstance(value, (list, tuple)):
        return [str(part).strip() for part in value if str(part).strip()]
    return []


def _add_common_arguments(parser: argparse.ArgumentParser, roster_required: bool) -> None:
    parser.add_argument("--roster", required=roster_required, help="인사 원장 CSV")
    parser.add_argument("--delimiter", default=",", help="CSV 구분자 (기본: ,)")
    parser.add_argument(
        "--format", choices=["console", "markdown", "md", "json"], default="console",
        help="출력 형식 (기본: console, md는 markdown과 같음)",
    )
    parser.add_argument("-o", "--output", help="결과 파일 경로")
    parser.add_argument("--json", action="store_true", help="--format json 과 같음")
    parser.add_argument(
        "--as-of", help="기준일 YYYY-MM-DD (기본: 오늘). 퇴직일이 지난 원장 행을 퇴직으로 본다",
    )
    parser.add_argument(
        "--exclude-account", action="append", default=[], metavar="REGEX",
        help="이 정규식에 맞는 계정은 판정에서 제외 (서비스 계정 등, 여러 번 사용 가능)",
    )
    parser.add_argument(
        "--privileged-pattern", action="append", default=[], metavar="REGEX",
        help="관리자급으로 볼 권한 이름 패턴 추가",
    )
    parser.add_argument("--sod-policy", help="직무분리 정책 JSON 파일")
    parser.add_argument(
        "--no-default-sod", action="store_true", help="내장 직무분리 규칙을 쓰지 않는다",
    )
    parser.add_argument(
        "--no-generic-sod", action="store_true",
        help="같은 영역의 요청/승인 겸직 자동 탐지를 끈다",
    )
    parser.add_argument(
        "--change-limit", type=int, default=500, help="변경 목록 최대 건수 (기본: 500)",
    )
    parser.add_argument(
        "--evidence-limit", type=int, default=10, help="항목별 근거 최대 건수 (기본: 10)",
    )
    parser.add_argument(
        "--fail-on", choices=["none", "medium", "high"], default="none",
        help="이 심각도 이상이면 종료 코드 1 (기본: none)",
    )
    parser.add_argument(
        "--fail-on-change", action="store_true",
        help="신규 계정·신규 권한이 하나라도 있으면 종료 코드 1",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m forenzer_dfir.access_audit_diff",
        description="계정·권한 감사 Diff: 두 시점 또는 인사 원장과 시스템 계정을 견준다",
    )
    subparsers = parser.add_subparsers(dest="mode", required=True)

    diff_parser = subparsers.add_parser("diff", help="두 시점의 계정·권한 스냅샷 비교")
    diff_parser.add_argument("before", help="기준 스냅샷 CSV")
    diff_parser.add_argument("after", help="현재 스냅샷 CSV")
    _add_common_arguments(diff_parser, roster_required=False)

    roster_parser = subparsers.add_parser("roster", help="인사 원장과 현재 계정 비교")
    roster_parser.add_argument("accounts", help="현재 계정·권한 스냅샷 CSV")
    _add_common_arguments(roster_parser, roster_required=True)
    return parser


def _build_config(args) -> AuditConfig:
    as_of = dt.datetime.now().date()
    if args.as_of:
        try:
            as_of = parse_datetime(args.as_of).date()
        except ValueError as exc:
            raise ValueError(f"--as-of 날짜를 해석할 수 없습니다: {args.as_of!r}") from exc
    config = AuditConfig(as_of=as_of)
    config.generic_sod = not args.no_generic_sod
    config.sod_rules = [] if args.no_default_sod else list(DEFAULT_SOD_RULES)
    if args.sod_policy:
        config.sod_rules.extend(load_sod_policy(args.sod_policy))
    for pattern in args.exclude_account:
        config.exclude_patterns.append(re.compile(pattern))
    for pattern in args.privileged_pattern:
        config.privileged_patterns.append(re.compile(pattern, re.IGNORECASE))
    config.change_limit = max(1, args.change_limit)
    config.evidence_limit = max(1, args.evidence_limit)
    return config


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        config = _build_config(args)
        if args.mode == "diff":
            before = load_snapshot(args.before, args.delimiter, config)
            after = load_snapshot(args.after, args.delimiter, config)
            roster = load_roster(args.roster, args.delimiter, config.as_of) if args.roster else None
            result = analyse_diff(before, after, roster, config)
        else:
            snapshot = load_snapshot(args.accounts, args.delimiter, config)
            roster = load_roster(args.roster, args.delimiter, config.as_of)
            result = analyse_roster(snapshot, roster, config)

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
        if args.fail_on_change and result["mode"] == "diff":
            summary = result["summary"]
            if (summary["new_accounts"] or 0) + (summary["new_grants"] or 0) > 0:
                return 1
        return 0
    except (OSError, ValueError) as exc:
        print(f"오류: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

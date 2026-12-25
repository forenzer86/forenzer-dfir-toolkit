"""클라우드 IAM·보안그룹 정책 점검 — 과다 권한·MFA 미적용·키 노후·전체 개방을 추린다.

AWS IAM 자격증명 리포트(CSV·JSON), IAM 정책 리포트(JSON: ``get-account-authorization-details``
출력 또는 간이 리포트·단일 정책 문서), 보안그룹 인바운드 규칙(JSON: ``describe-security-groups``
출력 또는 간이 형식), GCP IAM 바인딩(JSON: ``getIamPolicy`` 출력·리소스 묶음)을 읽어 사람이
먼저 볼 항목을 규칙으로 훑고 Markdown/JSON으로 남긴다.

사용 예::

    # 예제 폴더 전체를 기준일을 고정해 Markdown 리포트로
    python3 -m forenzer_dfir.cloud_iam_audit examples/sample_cloud \\
        --as-of 2026-12-25 --format markdown --out cloud-iam-audit.md

    # 키 임계를 60일로 좁혀 Critical/High가 있으면 실패
    python3 -m forenzer_dfir.cloud_iam_audit report.csv sgs.json \\
        --key-age-days 60 --fail-on high --format json

지원 입력(디렉터리를 넘기면 확장자 ``.csv``·``.json`` 파일을 하나씩 자동 판별하고, 판별하지
못한 파일은 경고로 남기고 건너뛴다):

- **AWS 자격증명 리포트(CSV/JSON)** — ``aws iam get-credential-report`` 결과(CSV 헤더의
  ``user``, ``mfa_active``, ``access_key_1_active`` 등) 또는 같은 필드를 담은 JSON. root
  계정은 ``<root_account>`` 행으로 인식한다.
- **AWS IAM 정책 리포트(JSON)** — (1) ``aws iam get-account-authorization-details`` 출력
  (``UserDetailList``/``GroupDetailList``/``RoleDetailList``/``Policies``), (2) 간이 리포트
  ``{"users": [...], "roles": [...], "groups": [...], "policies": [...]}``, (3) ``Statement``를
  담은 단일(또는 목록) 정책 문서. 정책 문서가 URL 인코딩 문자열인 경우도 풀어서 읽는다.
- **AWS 보안그룹(JSON)** — ``aws ec2 describe-security-groups`` 출력(``SecurityGroups`` →
  ``IpPermissions``) 또는 간이 형식 ``{"security_groups": [{"group_id": ..., "rules":
  [{"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr": "0.0.0.0/0"}]}]}``.
  인바운드 규칙만 본다(이그레스는 보지 않는다).
- **GCP IAM 바인딩(JSON)** — ``getIamPolicy`` 출력 ``{"bindings": [{"role": ..., "members":
  [...]}]}``, 리소스 묶음 ``{"resources": [{"resource": ..., "bindings": [...]}]}``, 또는
  바인딩 목록. 선택 필드 ``"mfa": {"user:a@example.com": false}``(또는 ``mfa_enrolled`` 맵)로
  사용자별 MFA(2SV) 상태를 함께 넘길 수 있으며, 없으면 관리자 계정의 MFA 상태는 "미확인"으로
  남긴다.

탐지 항목과 기본 심각도:

- 와일드카드·과다 권한: ``Action "*" + Resource "*"``(CRITICAL), 서비스 민감 와일드카드
  ``iam:*`` 등(Resource ``*``면 CRITICAL, 아니면 HIGH), 일반 서비스 와일드카드(Resource ``*``면
  HIGH, 아니면 MEDIUM), ``sts:AssumeRole`` + ``*``(HIGH), 권한 상승 가능 IAM 동작 + ``*``(HIGH),
  Resource ``*``(MEDIUM), Allow + ``NotAction``(HIGH). ``Condition``이 있으면 한 단계 낮춰
  표시하고 수동 확인 대상으로 남긴다.
- 관리자 권한 + MFA 미적용: AWS ``AdministratorAccess``, GCP ``roles/owner``/``roles/editor``.
  자격증명·MFA 정보가 없으면 미적용으로 단정하지 않고 "미확인(MEDIUM)"과 경고로 남긴다.
  GCP 서비스 계정 관리자 부여(HIGH), ``allUsers``/``allAuthenticatedUsers`` 공개 바인딩(CRITICAL).
- 오래된·장기 미사용 액세스 키: 활성 키의 마지막 교체 후 임계 일수(기본 90일) 경과(HIGH),
  한 번도 사용되지 않은 키(HIGH), 마지막 사용 후 임계 일수 경과(MEDIUM). root 활성 키·root
  MFA 미사용은 CRITICAL.
- 보안그룹 전체 개방: ``0.0.0.0/0``·``::/0`` + 고위험 관리 포트(SSH 22, RDP 3389, MySQL 3306,
  PostgreSQL 5432, MSSQL 1433, MongoDB 27017, Redis 6379 등) CRITICAL, 전체 프로토콜·전체 포트
  CRITICAL, 그 밖의 포트 전체 개방 MEDIUM.

표준 라이브러리만 쓰며 Python 3.9 이상에서 동작한다. 여기서 나오는 것은 확정된 침해가 아니라
사람이 먼저 볼 후보다. 와일드카드 정책은 업무상 필요할 수 있고, 전체 개방 포트는 공개 웹
서비스일 수 있다. 결과는 근거와 함께 검토하는 출발점이다.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import io
import ipaddress
import json
import math
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote

from .common import ensure_parent, iso_utc, parse_datetime

UTC = dt.timezone.utc
SCHEMA = "forenzer.cloud_iam_audit/1"
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES)}
DEFAULT_KEY_AGE_DAYS = 90.0
JSON_SUFFIXES = {".json"}
CSV_SUFFIXES = {".csv"}

ACCESS_KEY_SLOTS = ("access_key_1", "access_key_2")
ADMIN_POLICY_NAMES = {"administratoraccess"}
SENSITIVE_WILDCARD_SERVICES = {
    "iam", "sts", "organizations", "kms", "secretsmanager", "sso",
}
PRIVILEGE_ESCALATION_ACTIONS = {
    "iam:passrole",
    "iam:createpolicyversion",
    "iam:setdefaultpolicyversion",
    "iam:attachuserpolicy",
    "iam:attachrolepolicy",
    "iam:attachgrouppolicy",
    "iam:putuserpolicy",
    "iam:putrolepolicy",
    "iam:putgrouppolicy",
    "iam:createaccesskey",
    "iam:createloginprofile",
    "iam:updateloginprofile",
    "iam:addusertogroup",
    "iam:updateassumerolepolicy",
}
GCP_ADMIN_ROLES = {"roles/owner": "CRITICAL", "roles/editor": "HIGH"}
GCP_ADMIN_GRANT_SEVERITY = {"roles/owner": "HIGH", "roles/editor": "MEDIUM"}
GCP_PUBLIC_MEMBERS = {"allusers", "allauthenticatedusers"}

HIGH_RISK_PORTS = {
    22: "SSH",
    23: "Telnet",
    445: "SMB",
    1433: "MSSQL",
    1521: "Oracle",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    5985: "WinRM",
    5986: "WinRM HTTPS",
    6379: "Redis",
    9200: "Elasticsearch",
    9300: "Elasticsearch",
    11211: "Memcached",
    2375: "Docker API",
    2376: "Docker API TLS",
    27017: "MongoDB",
    27018: "MongoDB",
    27019: "MongoDB",
}

DATE_EMPTY_VALUES = {
    "", "n/a", "na", "not_supported", "notsupported", "none", "null", "-",
}

POLICY_TITLES = {
    "policy_wildcard_admin": "전체 관리자 와일드카드 정책 (Action *, Resource *)",
    "policy_wildcard_action": "Action 전체 와일드카드 정책 (Action *)",
    "policy_sensitive_service_wildcard": "민감 서비스 와일드카드 정책 (예: iam:*)",
    "policy_service_wildcard": "서비스 와일드카드 정책 (service:*)",
    "policy_assume_role_wildcard": "와일드카드 대상 sts:AssumeRole 허용",
    "policy_privilege_escalation_wildcard": "권한 상승 가능 IAM 동작 + Resource *",
    "policy_wildcard_resource": "Resource * 과다 범위 정책",
    "policy_not_action_allow": "Allow + NotAction 광범위 허용",
}


# --------------------------------------------------------------------------
# 공통 헬퍼
# --------------------------------------------------------------------------


def _norm_key(name) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name or "").lower())


def _norm_map(mapping) -> dict:
    """딕셔너리 키를 소문자·영숫자만 남긴 이름으로 바꾼다(첫 값 우선)."""
    result = {}
    if not isinstance(mapping, dict):
        return result
    for key, value in mapping.items():
        normalized = _norm_key(key)
        if normalized and normalized not in result:
            result[normalized] = value
    return result


def _pick_norm(norm: dict, *aliases):
    """정규화된 딕셔너리에서 별칭 순서대로 값을 찾는다(빈 문자열·None은 건너뜀)."""
    for alias in aliases:
        key = _norm_key(alias)
        if key not in norm:
            continue
        value = norm[key]
        if value is None:
            continue
        if isinstance(value, str) and value.strip() == "":
            continue
        return value
    return None


def _section(mapping, *names):
    if not isinstance(mapping, dict):
        return None
    norm = _norm_map(mapping)
    for name in names:
        key = _norm_key(name)
        if key in norm:
            return norm[key]
    return None


def _warning(code: str, message: str, source: str = "") -> dict:
    return {"code": code, "message": message, "source": str(source or "")}


def _parse_bool(value):
    if isinstance(value, bool):
        return value
    if value is None:
        return None
    text = str(value).strip().lower()
    if text in ("true", "1", "yes", "y", "t", "enabled", "active"):
        return True
    if text in ("false", "0", "no", "n", "f", "disabled", "inactive"):
        return False
    return None


def _parse_date(value):
    """ISO 8601·epoch 값을 UTC datetime으로. N/A·not_supported·빈 값은 None."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, dt.datetime):
        moment = value if value.tzinfo else value.replace(tzinfo=UTC)
        return moment.astimezone(UTC)
    if isinstance(value, (int, float)):
        if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
            return None
        try:
            return dt.datetime.fromtimestamp(float(value), UTC)
        except (OverflowError, OSError, ValueError):
            return None
    text = str(value).strip()
    if text.lower() in DATE_EMPTY_VALUES:
        return None
    try:
        moment = parse_datetime(text, default_tz=UTC)
    except ValueError:
        return None
    return moment.astimezone(UTC)


def _as_port(value):
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if value.is_integer() else None
    text = str(value).strip()
    if not text or text.lower() in ("all", "*", "any", "n/a"):
        return None
    try:
        return int(text)
    except ValueError:
        return None


def _as_string_list(value) -> list:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return [item for item in value if isinstance(item, str)]
    return []


def parse_policy_document(value):
    """정책 문서를 dict로 꺼낸다. URL 인코딩된 JSON 문자열도 풀어서 시도한다."""
    if value is None:
        return None
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            parsed = json.loads(text)
        except (json.JSONDecodeError, ValueError):
            try:
                parsed = json.loads(unquote(text))
            except (json.JSONDecodeError, ValueError):
                return None
        if isinstance(parsed, dict):
            return parsed
        return None
    return None


def _days_text(days: float) -> str:
    text = f"{days:.1f}"
    return text[:-2] if text.endswith(".0") else text


def _down(severity: str, steps: int = 1) -> str:
    rank = SEVERITY_RANK.get(severity, len(SEVERITIES) - 1)
    return SEVERITIES[min(len(SEVERITIES) - 1, rank + steps)]


def _is_root_credential(user: str, arn: str = "") -> bool:
    text = str(user or "").strip().lower()
    if text in ("<root_account>", "root"):
        return True
    return str(arn or "").strip().lower().endswith(":root")


def _is_admin_policy_name(name: str) -> bool:
    low = str(name or "").strip().lower()
    if not low:
        return False
    if low in ADMIN_POLICY_NAMES:
        return True
    return low.rsplit("/", 1)[-1] in ADMIN_POLICY_NAMES


# --------------------------------------------------------------------------
# 모델
# --------------------------------------------------------------------------


@dataclass
class AccessKey:
    slot: str = ""
    active: bool = False
    last_rotated: dt.datetime | None = None
    last_used: dt.datetime | None = None
    last_used_region: str = ""


@dataclass
class CredentialRecord:
    user: str
    arn: str = ""
    password_enabled: bool | None = None
    password_last_used: dt.datetime | None = None
    mfa_active: bool | None = None
    access_keys: list = field(default_factory=list)
    source: str = ""
    is_root: bool = False


@dataclass
class PolicyRef:
    policy_name: str
    document: dict | None = None
    via: str = ""
    kind: str = "attached"  # attached | inline | standalone
    source: str = ""


@dataclass
class Principal:
    kind: str  # user | role | group
    name: str
    arn: str = ""
    policies: list = field(default_factory=list)  # list[PolicyRef]
    attached_names: list = field(default_factory=list)  # list[(name, via)]
    source: str = ""


@dataclass
class GcpBinding:
    resource: str
    role: str
    member: str
    source: str = ""


@dataclass
class SecurityGroupRule:
    group_id: str
    group_name: str
    vpc_id: str
    protocol: str
    from_port: int | None
    to_port: int | None
    cidr: str
    description: str = ""
    source: str = ""


@dataclass
class AuditInputs:
    credentials: dict = field(default_factory=dict)  # user_lower -> CredentialRecord
    principals: list = field(default_factory=list)
    standalone_policies: list = field(default_factory=list)
    policies_index: dict = field(default_factory=dict)  # name_lower -> document
    gcp_bindings: list = field(default_factory=list)
    gcp_mfa: dict = field(default_factory=dict)  # member_lower -> bool
    security_group_rules: list = field(default_factory=list)
    security_groups_seen: int = 0
    warnings: list = field(default_factory=list)
    files: list = field(default_factory=list)
    kinds: Counter = field(default_factory=Counter)
    recognized: int = 0


@dataclass
class CloudIamConfig:
    key_age_days: float = DEFAULT_KEY_AGE_DAYS
    as_of: dt.datetime = field(default_factory=lambda: dt.datetime.now(UTC))
    evidence_limit: int = 10

    def __post_init__(self):
        if not isinstance(self.key_age_days, (int, float)) or isinstance(self.key_age_days, bool):
            raise ValueError("액세스 키 임계 일수는 숫자여야 합니다.")
        if math.isnan(float(self.key_age_days)) or math.isinf(float(self.key_age_days)) or self.key_age_days <= 0:
            raise ValueError("액세스 키 임계 일수는 0보다 큰 값이어야 합니다.")
        if self.as_of.tzinfo is None:
            self.as_of = self.as_of.replace(tzinfo=UTC)
        self.as_of = self.as_of.astimezone(UTC)
        self.evidence_limit = max(1, int(self.evidence_limit))


# --------------------------------------------------------------------------
# AWS 자격증명 리포트 (CSV·JSON)
# --------------------------------------------------------------------------


def _credential_from_mapping(row, source: str, inputs: AuditInputs):
    if not isinstance(row, dict):
        return None
    norm = _norm_map(row)
    user = _pick_norm(norm, "user", "user_name", "username", "name")
    if user is None:
        return None
    user = str(user).strip()
    if not user:
        return None
    arn = str(_pick_norm(norm, "arn") or "").strip()
    record = CredentialRecord(
        user=user,
        arn=arn,
        password_enabled=_parse_bool(_pick_norm(norm, "password_enabled")),
        password_last_used=_parse_date(_pick_norm(norm, "password_last_used")),
        mfa_active=_parse_bool(_pick_norm(norm, "mfa_active", "mfa", "mfa_enabled")),
        source=source,
        is_root=_is_root_credential(user, arn),
    )

    for slot in ACCESS_KEY_SLOTS:
        raw_active = _pick_norm(norm, f"{slot}_active")
        raw_rotated = _pick_norm(
            norm, f"{slot}_last_rotated", f"{slot}_created", f"{slot}_created_date",
            f"{slot}_create_date",
        )
        raw_used = _pick_norm(norm, f"{slot}_last_used_date", f"{slot}_last_used")
        if raw_active is None and raw_rotated is None and raw_used is None:
            continue
        active = _parse_bool(raw_active)
        if active is None:
            inputs.warnings.append(_warning(
                "access_key_status_unknown",
                f"{user} {slot} 활성 여부를 해석할 수 없어 건너뜀: {raw_active!r}",
                source,
            ))
            continue
        rotated = _parse_date(raw_rotated)
        used = _parse_date(raw_used)
        if rotated is None and raw_rotated is not None and str(raw_rotated).strip().lower() not in DATE_EMPTY_VALUES:
            inputs.warnings.append(_warning(
                "invalid_date",
                f"{user} {slot} 교체 시각을 해석할 수 없음: {raw_rotated!r}",
                source,
            ))
        if used is None and raw_used is not None and str(raw_used).strip().lower() not in DATE_EMPTY_VALUES:
            inputs.warnings.append(_warning(
                "invalid_date",
                f"{user} {slot} 마지막 사용 시각을 해석할 수 없음: {raw_used!r}",
                source,
            ))
        region = str(_pick_norm(norm, f"{slot}_last_used_region") or "")
        record.access_keys.append(AccessKey(
            slot=slot, active=active, last_rotated=rotated, last_used=used,
            last_used_region=region,
        ))

    # 간이 JSON: "access_keys": [{"slot":..., "active":..., "last_rotated":..., "last_used":...}]
    keys_value = None
    for key_name, value in row.items():
        if _norm_key(key_name) in ("accesskeys", "keys", "accesskeylist"):
            keys_value = value
            break
    if isinstance(keys_value, list):
        for index, item in enumerate(keys_value):
            if not isinstance(item, dict):
                inputs.warnings.append(_warning(
                    "access_key_invalid", f"{user} access_keys {index + 1}번째 항목이 객체가 아닙니다.", source
                ))
                continue
            inorm = _norm_map(item)
            slot = str(_pick_norm(inorm, "slot", "name", "key_slot") or f"access_key_{index + 1}")
            raw_status = _pick_norm(inorm, "active", "status")
            if isinstance(raw_status, str) and raw_status.strip().lower() in ("active", "enabled"):
                active = True
            elif isinstance(raw_status, str) and raw_status.strip().lower() in ("inactive", "disabled"):
                active = False
            else:
                active = _parse_bool(raw_status)
            if active is None:
                inputs.warnings.append(_warning(
                    "access_key_status_unknown",
                    f"{user} {slot} 활성 여부를 해석할 수 없어 건너뜀: {raw_status!r}",
                    source,
                ))
                continue
            rotated = _parse_date(_pick_norm(
                inorm, "last_rotated", "last_rotated_date", "create_date", "created",
                "created_date", "rotation_date",
            ))
            used = _parse_date(_pick_norm(inorm, "last_used", "last_used_date", "last_used_time"))
            region = str(_pick_norm(inorm, "last_used_region", "region") or "")
            record.access_keys.append(AccessKey(
                slot=slot, active=active, last_rotated=rotated, last_used=used,
                last_used_region=region,
            ))
    return record


def _register_credential(inputs: AuditInputs, record: CredentialRecord):
    key = record.user.lower()
    if key in inputs.credentials:
        inputs.warnings.append(_warning(
            "credential_duplicate",
            f"자격증명 정보가 중복되어 마지막 값으로 대체합니다: {record.user}",
            record.source,
        ))
    inputs.credentials[key] = record


CREDENTIAL_HEADER_SIGNALS = {
    "mfaactive", "passwordenabled", "accesskey1active", "accesskey2active", "accesskeys",
}
CREDENTIAL_USER_HEADERS = {"user", "username", "name"}


def _load_credentials_csv(path: Path, data, inputs: AuditInputs):
    source = str(path)
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    if not text.strip():
        raise ValueError(f"AWS 자격증명 리포트 CSV가 비어 있습니다: {source}")
    reader = csv.DictReader(io.StringIO(text))
    header = reader.fieldnames or []
    keys = {_norm_key(name) for name in header}
    if not (keys & CREDENTIAL_USER_HEADERS) or not (keys & CREDENTIAL_HEADER_SIGNALS):
        raise ValueError(
            "AWS 자격증명 리포트 CSV 헤더가 아닙니다(user·mfa_active·password_enabled·"
            f"access_key_1_active 같은 열이 필요합니다): {source}"
        )
    parsed = 0
    for line_no, row in enumerate(reader, 2):
        if not row or not any(str(cell or "").strip() for cell in row.values()):
            continue
        record = _credential_from_mapping(row, f"{source}:{line_no}", inputs)
        if record is None:
            inputs.warnings.append(_warning("credential_row_invalid", f"{line_no}번째 행에서 user를 찾지 못해 건너뜀", source))
            continue
        _register_credential(inputs, record)
        parsed += 1
    if parsed == 0:
        raise ValueError(f"AWS 자격증명 리포트 CSV에서 사용자 행을 읽지 못했습니다: {source}")


def _load_credentials_json(path: Path, data, inputs: AuditInputs):
    source = str(path)
    rows = None
    if isinstance(data, list):
        rows = data
    elif isinstance(data, dict):
        rows = _section(data, "credential_report", "users", "credentials", "rows", "records")
        if not isinstance(rows, list):
            rows = [data]
    if not isinstance(rows, list) or not rows:
        raise ValueError(f"AWS 자격증명 JSON에서 사용자 목록을 찾지 못했습니다: {source}")
    parsed = 0
    for index, row in enumerate(rows):
        record = _credential_from_mapping(row, f"{source}#{index + 1}", inputs)
        if record is None:
            inputs.warnings.append(_warning("credential_row_invalid", f"{index + 1}번째 항목에서 user를 찾지 못해 건너뜀", source))
            continue
        _register_credential(inputs, record)
        parsed += 1
    if parsed == 0:
        raise ValueError(f"AWS 자격증명 JSON에서 사용자 정보를 해석하지 못했습니다: {source}")


def _has_credential_fields(entry) -> bool:
    if not isinstance(entry, dict):
        return False
    keys = set(_norm_map(entry).keys())
    return bool(keys & CREDENTIAL_HEADER_SIGNALS)


# --------------------------------------------------------------------------
# AWS IAM 정책 리포트
# --------------------------------------------------------------------------


def _resolve_attached_policy(
    name, arn, principal: Principal, inputs: AuditInputs, source: str, via: str = ""
):
    policy_name = str(name or "").strip()
    if not policy_name and arn:
        policy_name = str(arn).rsplit("/", 1)[-1]
    if not policy_name:
        return
    principal.attached_names.append((policy_name, via))
    doc = inputs.policies_index.get(policy_name.lower())
    if doc is not None:
        principal.policies.append(PolicyRef(
            policy_name=policy_name, document=doc, via=via, kind="attached", source=source,
        ))
        return
    arn_text = str(arn or "").lower()
    is_aws_managed = arn_text.startswith("arn:aws:iam::aws:policy/")
    if not is_aws_managed and policy_name.lower() not in ADMIN_POLICY_NAMES:
        inputs.warnings.append(_warning(
            "policy_document_missing",
            f"연결된 정책 문서를 찾지 못했습니다: {policy_name} ({principal.kind}:{principal.name})",
            source,
        ))


def _add_attached_items(principal, items, inputs: AuditInputs, source: str, via: str = ""):
    if items is None:
        return
    if isinstance(items, str):
        items = [items]
    if not isinstance(items, list):
        inputs.warnings.append(_warning(
            "attached_policies_invalid",
            f"연결 정책 목록을 해석할 수 없습니다: {principal.kind}:{principal.name}",
            source,
        ))
        return
    for item in items:
        if isinstance(item, str):
            _resolve_attached_policy(item, "", principal, inputs, source, via)
        elif isinstance(item, dict):
            inorm = _norm_map(item)
            name = _pick_norm(inorm, "policy_name", "name")
            arn = _pick_norm(inorm, "policy_arn", "arn")
            _resolve_attached_policy(name, arn, principal, inputs, source, via)
        else:
            inputs.warnings.append(_warning(
                "attached_policy_invalid",
                f"연결 정책 항목이 문자열·객체가 아닙니다: {principal.kind}:{principal.name}",
                source,
            ))


def _add_inline_items(principal, items, inputs: AuditInputs, source: str, via: str = ""):
    if items is None:
        return
    if isinstance(items, dict):
        items = [items]
    if not isinstance(items, list):
        inputs.warnings.append(_warning(
            "inline_policies_invalid",
            f"인라인 정책 목록을 해석할 수 없습니다: {principal.kind}:{principal.name}",
            source,
        ))
        return
    for item in items:
        if isinstance(item, str):
            doc = inputs.policies_index.get(item.lower())
            if doc is not None:
                principal.policies.append(PolicyRef(
                    policy_name=item, document=doc, via=via, kind="inline", source=source,
                ))
            else:
                inputs.warnings.append(_warning(
                    "inline_policy_document_missing",
                    f"인라인 정책 문서를 찾지 못했습니다: {item} ({principal.kind}:{principal.name})",
                    source,
                ))
            continue
        if not isinstance(item, dict):
            inputs.warnings.append(_warning(
                "inline_policy_invalid",
                f"인라인 정책 항목이 객체가 아닙니다: {principal.kind}:{principal.name}",
                source,
            ))
            continue
        inorm = _norm_map(item)
        name = str(_pick_norm(inorm, "policy_name", "name") or "inline")
        doc = parse_policy_document(_pick_norm(inorm, "policy_document", "document"))
        if doc is None:
            inputs.warnings.append(_warning(
                "policy_document_unparseable",
                f"정책 문서를 해석할 수 없습니다: {name} ({principal.kind}:{principal.name})",
                source,
            ))
            continue
        principal.policies.append(PolicyRef(
            policy_name=name, document=doc, via=via, kind="inline", source=source,
        ))


def _inherit_group_policies(principal, group_names, group_map, inputs: AuditInputs, source: str):
    for group_name in group_names:
        group = group_map.get(group_name)
        if group is None:
            inputs.warnings.append(_warning(
                "group_not_found",
                f"{principal.kind}:{principal.name}가 속한 그룹을 찾지 못했습니다: {group_name}",
                source,
            ))
            continue
        via = f"group:{group_name}"
        for ref in group.policies:
            principal.policies.append(PolicyRef(
                policy_name=ref.policy_name, document=ref.document, via=via,
                kind=ref.kind, source=ref.source or source,
            ))
        for name, _via in group.attached_names:
            principal.attached_names.append((name, via))


def _extract_group_names(value) -> list:
    names = []
    if isinstance(value, str):
        return [value.strip()] if value.strip() else []
    if not isinstance(value, list):
        return names
    for entry in value:
        if isinstance(entry, str):
            name = entry.strip()
        elif isinstance(entry, dict):
            name = str(_pick_norm(_norm_map(entry), "group_name", "name") or "").strip()
        else:
            name = ""
        if name:
            names.append(name)
    return names


def _load_authorization_details(path: Path, data, inputs: AuditInputs):
    source = str(path)
    policies = _section(data, "Policies") or []
    if not isinstance(policies, list):
        policies = []
    for policy in policies:
        if not isinstance(policy, dict):
            continue
        pnorm = _norm_map(policy)
        name = _pick_norm(pnorm, "policy_name", "name")
        doc = None
        versions = _pick_norm(pnorm, "policy_version_list", "policy_versions", "versions")
        if isinstance(versions, list) and versions:
            chosen = None
            for version in versions:
                if not isinstance(version, dict):
                    continue
                if _parse_bool(_pick_norm(_norm_map(version), "is_default_version")) is True:
                    chosen = version
                    break
            if chosen is None:
                chosen = next((v for v in versions if isinstance(v, dict)), None)
            if chosen is not None:
                vnorm = _norm_map(chosen)
                doc = parse_policy_document(_pick_norm(vnorm, "document", "policy_document"))
        if doc is None:
            doc = parse_policy_document(_pick_norm(pnorm, "policy_document", "document"))
        if not name:
            inputs.warnings.append(_warning("policy_name_missing", "이름이 없는 정책 항목을 건너뜀", source))
            continue
        if doc is not None:
            inputs.policies_index[str(name).lower()] = doc
        else:
            inputs.warnings.append(_warning(
                "managed_policy_document_missing",
                f"관리형 정책 문서가 없습니다: {name}",
                source,
            ))

    group_map = {}
    group_list = _section(data, "GroupDetailList") or []
    if not isinstance(group_list, list):
        group_list = []
    for group in group_list:
        if not isinstance(group, dict):
            continue
        gnorm = _norm_map(group)
        name = str(_pick_norm(gnorm, "group_name", "name") or "").strip()
        if not name:
            inputs.warnings.append(_warning("group_name_missing", "이름이 없는 그룹 항목을 건너뜀", source))
            continue
        principal = Principal(
            kind="group", name=name, arn=str(_pick_norm(gnorm, "arn") or ""), source=source,
        )
        _add_attached_items(principal, _pick_norm(gnorm, "attached_managed_policies", "attached_policies"), inputs, source)
        _add_inline_items(principal, _pick_norm(gnorm, "group_policy_list", "inline_policies", "policies"), inputs, source)
        group_map[name] = principal
        inputs.principals.append(principal)

    user_list = _section(data, "UserDetailList") or []
    if not isinstance(user_list, list):
        user_list = []
    for user in user_list:
        if not isinstance(user, dict):
            continue
        unorm = _norm_map(user)
        name = str(_pick_norm(unorm, "user_name", "name") or "").strip()
        if not name:
            inputs.warnings.append(_warning("user_name_missing", "이름이 없는 사용자 항목을 건너뜀", source))
            continue
        principal = Principal(
            kind="user", name=name, arn=str(_pick_norm(unorm, "arn") or ""), source=source,
        )
        _add_attached_items(principal, _pick_norm(unorm, "attached_managed_policies", "attached_policies"), inputs, source)
        _add_inline_items(principal, _pick_norm(unorm, "user_policy_list", "inline_policies", "policies"), inputs, source)
        group_names = _extract_group_names(_pick_norm(unorm, "groups"))
        _inherit_group_policies(principal, group_names, group_map, inputs, source)
        inputs.principals.append(principal)

    role_list = _section(data, "RoleDetailList") or []
    if not isinstance(role_list, list):
        role_list = []
    for role in role_list:
        if not isinstance(role, dict):
            continue
        rnorm = _norm_map(role)
        name = str(_pick_norm(rnorm, "role_name", "name") or "").strip()
        if not name:
            inputs.warnings.append(_warning("role_name_missing", "이름이 없는 역할 항목을 건너뜀", source))
            continue
        principal = Principal(
            kind="role", name=name, arn=str(_pick_norm(rnorm, "arn") or ""), source=source,
        )
        _add_attached_items(principal, _pick_norm(rnorm, "attached_managed_policies", "attached_policies"), inputs, source)
        _add_inline_items(principal, _pick_norm(rnorm, "role_policy_list", "inline_policies", "policies"), inputs, source)
        inputs.principals.append(principal)


def _load_policy_report(path: Path, data, inputs: AuditInputs):
    source = str(path)
    if isinstance(data, list):
        if not data:
            raise ValueError(f"AWS IAM 정책 리포트 JSON이 비어 있습니다: {source}")
        first_keys = set(_norm_map(data[0]).keys()) if isinstance(data[0], dict) else set()
        if first_keys & {"policydocument", "document"} and not (first_keys & {"attachedpolicies", "attachedmanagedpolicies"}):
            data = {"policies": data}
        else:
            data = {"users": data}
    if not isinstance(data, dict):
        raise ValueError(f"AWS IAM 정책 리포트 JSON으로 해석할 수 없습니다: {source}")

    policies = _section(data, "policies") or []
    if isinstance(policies, list):
        for policy in policies:
            if not isinstance(policy, dict):
                continue
            pnorm = _norm_map(policy)
            name = _pick_norm(pnorm, "policy_name", "name")
            doc = parse_policy_document(_pick_norm(pnorm, "policy_document", "document"))
            if name and doc is not None:
                inputs.policies_index[str(name).lower()] = doc
            elif name:
                inputs.warnings.append(_warning(
                    "policy_document_unparseable",
                    f"정책 문서를 해석할 수 없습니다: {name}",
                    source,
                ))

    group_map = {}

    def build_principal(entry, kind):
        if not isinstance(entry, dict):
            inputs.warnings.append(_warning(
                "principal_invalid", f"{kind} 항목이 객체가 아닙니다.", source
            ))
            return None
        norm = _norm_map(entry)
        name = _pick_norm(norm, "user_name", "role_name", "group_name", "username", "name", "user")
        if name is None:
            inputs.warnings.append(_warning(
                "principal_name_missing", f"이름이 없는 {kind} 항목을 건너뜀", source
            ))
            return None
        principal = Principal(
            kind=kind, name=str(name).strip(),
            arn=str(_pick_norm(norm, "arn") or ""), source=source,
        )
        attached = _pick_norm(norm, "attached_policies", "attached_managed_policies")
        inline = _pick_norm(
            norm, "inline_policies", "policy_list", "user_policy_list",
            "role_policy_list", "group_policy_list",
        )
        raw_policies = _pick_norm(norm, "policies")
        if isinstance(raw_policies, list):
            if raw_policies and all(isinstance(item, dict) for item in raw_policies):
                inline = (list(inline) + raw_policies) if isinstance(inline, list) else raw_policies
            elif inline is None:
                attached = (list(attached) + raw_policies) if isinstance(attached, list) else raw_policies
        _add_attached_items(principal, attached, inputs, source)
        _add_inline_items(principal, inline, inputs, source)
        return principal

    groups = _section(data, "groups") or []
    if isinstance(groups, list):
        for entry in groups:
            principal = build_principal(entry, "group")
            if principal is not None:
                group_map[principal.name] = principal
                inputs.principals.append(principal)

    users = _section(data, "users") or []
    if isinstance(users, list):
        for entry in users:
            principal = build_principal(entry, "user")
            if principal is None:
                continue
            if _has_credential_fields(entry):
                record = _credential_from_mapping(entry, source, inputs)
                if record is not None:
                    _register_credential(inputs, record)
            group_names = _extract_group_names(_pick_norm(_norm_map(entry), "groups", "group_names", "group_list"))
            _inherit_group_policies(principal, group_names, group_map, inputs, source)
            inputs.principals.append(principal)

    roles = _section(data, "roles") or []
    if isinstance(roles, list):
        for entry in roles:
            principal = build_principal(entry, "role")
            if principal is not None:
                inputs.principals.append(principal)


def _load_policy_document(path: Path, data, inputs: AuditInputs):
    source = str(path)
    docs = []
    if isinstance(data, list):
        if not data:
            raise ValueError(f"AWS IAM 정책 문서 JSON이 비어 있습니다: {source}")
        for index, item in enumerate(data):
            if not isinstance(item, dict):
                inputs.warnings.append(_warning(
                    "policy_document_unparseable", f"{index + 1}번째 정책 문서가 객체가 아닙니다.", source
                ))
                continue
            norm = _norm_map(item)
            name = str(_pick_norm(norm, "policy_name", "name") or f"{path.stem}#{index + 1}")
            if "statement" in norm:
                doc = item
            else:
                doc = parse_policy_document(_pick_norm(norm, "policy_document", "document"))
            docs.append((name, doc))
    elif isinstance(data, dict):
        norm = _norm_map(data)
        name = str(_pick_norm(norm, "policy_name", "name") or path.stem)
        if "statement" in norm:
            doc = data
        else:
            doc = parse_policy_document(_pick_norm(norm, "policy_document", "document"))
        docs.append((name, doc))
    else:
        raise ValueError(f"AWS IAM 정책 문서 JSON으로 해석할 수 없습니다: {source}")

    parsed = 0
    for name, doc in docs:
        if isinstance(doc, dict) and any(_norm_key(key) == "statement" for key in doc):
            inputs.standalone_policies.append(PolicyRef(
                policy_name=name, document=doc, via="", kind="standalone", source=source,
            ))
            parsed += 1
        else:
            inputs.warnings.append(_warning(
                "policy_document_unparseable", f"정책 문서를 해석할 수 없습니다: {name}", source
            ))
    if parsed == 0:
        raise ValueError(f"지원하는 IAM 정책 문서 형식이 아닙니다: {source}")


# --------------------------------------------------------------------------
# AWS 보안그룹
# --------------------------------------------------------------------------


def _load_security_groups(path: Path, data, inputs: AuditInputs):
    source = str(path)
    groups = None
    if isinstance(data, list):
        groups = data
    elif isinstance(data, dict):
        norm = _norm_map(data)
        groups = _pick_norm(norm, "security_groups", "groups")
        if groups is None and ("ippermissions" in norm or "rules" in norm):
            groups = [data]
    if not isinstance(groups, list):
        raise ValueError(f"AWS 보안그룹 JSON에서 SecurityGroups 목록을 찾지 못했습니다: {source}")
    for index, group in enumerate(groups):
        if not isinstance(group, dict):
            inputs.warnings.append(_warning(
                "security_group_invalid", f"보안그룹 항목이 객체가 아닙니다({index + 1}번째).", source
            ))
            continue
        gnorm = _norm_map(group)
        group_id = str(_pick_norm(gnorm, "group_id", "id") or "").strip()
        group_name = str(_pick_norm(gnorm, "group_name", "name") or "").strip()
        vpc_id = str(_pick_norm(gnorm, "vpc_id", "vpc") or "").strip()
        if not group_id and not group_name:
            group_id = f"sg-unknown-{index + 1}"
            inputs.warnings.append(_warning(
                "security_group_unidentified",
                f"보안그룹 식별자(GroupId/GroupName)가 없어 임시 이름을 붙였습니다: {group_id}",
                source,
            ))
        permissions = _pick_norm(gnorm, "ip_permissions", "ingress", "inbound_rules", "rules")
        if permissions is None:
            permissions = []
        if not isinstance(permissions, list):
            inputs.warnings.append(_warning(
                "security_group_rules_invalid",
                f"보안그룹 규칙 목록을 해석할 수 없습니다: {group_id or group_name}",
                source,
            ))
            continue
        inputs.security_groups_seen += 1
        for perm in permissions:
            if not isinstance(perm, dict):
                inputs.warnings.append(_warning(
                    "security_group_rule_invalid",
                    f"보안그룹 규칙이 객체가 아닙니다: {group_id or group_name}",
                    source,
                ))
                continue
            pnorm = _norm_map(perm)
            raw_protocol = _pick_norm(pnorm, "ip_protocol", "protocol", "proto")
            protocol = "" if raw_protocol is None else str(raw_protocol).strip()
            raw_from = _pick_norm(pnorm, "from_port", "port_from", "port")
            raw_to = _pick_norm(pnorm, "to_port", "port_to", "port")
            from_port = _as_port(raw_from)
            to_port = _as_port(raw_to)
            for raw_port in (raw_from, raw_to):
                if raw_port is None or isinstance(raw_port, bool):
                    continue
                if _as_port(raw_port) is None and str(raw_port).strip().lower() not in ("all", "*", "any"):
                    inputs.warnings.append(_warning(
                        "invalid_port",
                        f"포트 값을 해석할 수 없습니다: {raw_port!r} ({group_id or group_name})",
                        source,
                    ))
                    break
            cidr_entries = []
            for alias in ("ip_ranges", "ipv6_ranges", "cidr_blocks"):
                ranges = _pick_norm(pnorm, alias)
                if not isinstance(ranges, list):
                    continue
                for entry in ranges:
                    if isinstance(entry, dict):
                        enorm = _norm_map(entry)
                        cidr = _pick_norm(enorm, "cidr_ip", "cidr_ipv6", "cidr")
                        description = _pick_norm(enorm, "description")
                    elif isinstance(entry, str):
                        cidr = entry
                        description = None
                    else:
                        continue
                    if cidr is None:
                        continue
                    cidr_entries.append((str(cidr).strip(), str(description or "")))
            direct_cidr = _pick_norm(pnorm, "cidr", "cidr_ip", "cidr_ipv6", "source")
            if direct_cidr is not None and not cidr_entries:
                cidr_entries.append((
                    str(direct_cidr).strip(), str(_pick_norm(pnorm, "description") or ""),
                ))
            for cidr, description in cidr_entries:
                try:
                    network = ipaddress.ip_network(cidr, strict=False)
                except ValueError:
                    inputs.warnings.append(_warning(
                        "invalid_cidr",
                        f"CIDR을 해석할 수 없어 건너뜀: {cidr!r} ({group_id or group_name})",
                        source,
                    ))
                    continue
                inputs.security_group_rules.append(SecurityGroupRule(
                    group_id=group_id, group_name=group_name, vpc_id=vpc_id,
                    protocol=protocol, from_port=from_port, to_port=to_port,
                    cidr=str(network), description=description, source=source,
                ))


# --------------------------------------------------------------------------
# GCP IAM 바인딩
# --------------------------------------------------------------------------


def _gcp_resource_entries(data, source: str, inputs: AuditInputs) -> list:
    entries = []

    def add_from_obj(obj):
        if not isinstance(obj, dict):
            return False
        norm = _norm_map(obj)
        bindings = _pick_norm(norm, "bindings")
        resource = _pick_norm(
            norm, "resource", "name", "full_resource_name", "fullresourcename",
            "project", "project_id",
        )
        if isinstance(bindings, list):
            entries.append((str(resource or ""), bindings))
            return True
        policy = _pick_norm(norm, "policy")
        if isinstance(policy, dict):
            pnorm = _norm_map(policy)
            policy_bindings = _pick_norm(pnorm, "bindings")
            if isinstance(policy_bindings, list):
                entries.append((str(resource or ""), policy_bindings))
                return True
        resources = _pick_norm(norm, "resources")
        if isinstance(resources, list):
            found = False
            for item in resources:
                if add_from_obj(item):
                    found = True
            return found
        return False

    if isinstance(data, list):
        if data and all(
            isinstance(item, dict) and _pick_norm(_norm_map(item), "role") is not None
            for item in data
        ):
            entries.append(("", data))
            return entries
        for item in data:
            if not add_from_obj(item):
                inputs.warnings.append(_warning(
                    "gcp_unrecognized_entry", "GCP IAM 항목에서 bindings를 찾지 못해 건너뜀", source
                ))
    elif isinstance(data, dict):
        if not add_from_obj(data):
            inputs.warnings.append(_warning(
                "gcp_bindings_missing", "GCP IAM JSON에서 bindings를 찾지 못했습니다.", source
            ))
    return entries


def _consume_gcp_mfa_value(map_value, source: str, inputs: AuditInputs, strict: bool) -> int:
    count = 0
    if isinstance(map_value, dict):
        for member, value in map_value.items():
            flag = _parse_bool(value)
            if flag is None:
                inputs.warnings.append(_warning(
                    "gcp_mfa_invalid",
                    f"MFA 상태를 해석할 수 없습니다: {member}={value!r}",
                    source,
                ))
                continue
            inputs.gcp_mfa[str(member).strip().lower()] = flag
            count += 1
    elif isinstance(map_value, list):
        for item in map_value:
            if not isinstance(item, dict):
                inputs.warnings.append(_warning(
                    "gcp_mfa_invalid", "GCP MFA 항목이 객체가 아닙니다.", source
                ))
                continue
            norm = _norm_map(item)
            member = _pick_norm(norm, "member", "user", "email")
            flag = _parse_bool(_pick_norm(norm, "mfa", "enrolled", "mfa_enrolled", "mfa_active"))
            if member is None or flag is None:
                inputs.warnings.append(_warning(
                    "gcp_mfa_invalid", f"GCP MFA 항목을 해석할 수 없습니다: {item!r}", source
                ))
                continue
            inputs.gcp_mfa[str(member).strip().lower()] = flag
            count += 1
    else:
        inputs.warnings.append(_warning(
            "gcp_mfa_invalid", "GCP MFA 값은 맵 또는 목록이어야 합니다.", source
        ))
    if strict and count == 0:
        raise ValueError(f"GCP MFA JSON에서 MFA 상태를 해석하지 못했습니다: {source}")
    return count


def _load_gcp_mfa_map(data, source: str, inputs: AuditInputs, strict: bool = False) -> int:
    if not isinstance(data, dict):
        if strict:
            raise ValueError(f"GCP MFA JSON으로 해석할 수 없습니다: {source}")
        return 0
    norm = _norm_map(data)
    map_value = _pick_norm(norm, "mfa", "mfa_enrolled", "mfa_status")
    if map_value is None:
        if strict:
            raise ValueError(f"GCP MFA JSON에서 mfa 항목을 찾지 못했습니다: {source}")
        return 0
    return _consume_gcp_mfa_value(map_value, source, inputs, strict)


def _load_gcp_mfa_file(path: Path, data, inputs: AuditInputs):
    source = str(path)
    _load_gcp_mfa_map(data, source, inputs, strict=True)


def _load_gcp_iam(path: Path, data, inputs: AuditInputs):
    source = str(path)
    entries = _gcp_resource_entries(data, source, inputs)
    if not entries:
        raise ValueError(f"GCP IAM 바인딩 JSON으로 해석할 수 없습니다: {source}")
    if isinstance(data, dict):
        # 선택 필드: 사용자별 MFA(2SV) 상태 맵
        try:
            _load_gcp_mfa_map(data, source, inputs, strict=False)
        except ValueError:
            pass
    for resource, bindings in entries:
        if not isinstance(bindings, list):
            inputs.warnings.append(_warning(
                "gcp_bindings_invalid", f"bindings가 목록이 아닙니다: {resource or '-'}", source
            ))
            continue
        for binding in bindings:
            if not isinstance(binding, dict):
                inputs.warnings.append(_warning(
                    "gcp_binding_invalid",
                    f"GCP IAM 바인딩 항목이 객체가 아닙니다: {resource or '-'}",
                    source,
                ))
                continue
            bnorm = _norm_map(binding)
            role = str(_pick_norm(bnorm, "role") or "").strip()
            members = _pick_norm(bnorm, "members")
            if not role or not isinstance(members, list):
                inputs.warnings.append(_warning(
                    "gcp_binding_invalid",
                    f"GCP IAM 바인딩에 role 또는 members가 없습니다: {resource or '-'}",
                    source,
                ))
                continue
            valid = 0
            for member in members:
                if not isinstance(member, str) or not member.strip():
                    inputs.warnings.append(_warning(
                        "gcp_member_invalid",
                        f"구성원 값이 문자열이 아니어서 건너뜀: {member!r} ({role})",
                        source,
                    ))
                    continue
                inputs.gcp_bindings.append(GcpBinding(
                    resource=resource, role=role, member=member.strip(), source=source,
                ))
                valid += 1
            if valid == 0:
                inputs.warnings.append(_warning(
                    "gcp_binding_empty", f"members가 비어 있는 바인딩: {role} ({resource or '-'})", source
                ))


# --------------------------------------------------------------------------
# 입력 자동 판별·로딩
# --------------------------------------------------------------------------


def detect_json_kind(data):
    """JSON 최상위 구조를 보고 입력 종류를 판별한다. 판별하지 못하면 None."""
    if isinstance(data, dict):
        keys = {_norm_key(key) for key in data.keys()}
        if "bindings" in keys or "auditconfigs" in keys:
            return "gcp_iam"
        if "resources" in keys:
            resources = _section(data, "resources")
            if isinstance(resources, list):
                for item in resources:
                    if not isinstance(item, dict):
                        continue
                    item_keys = {_norm_key(key) for key in item.keys()}
                    if "bindings" in item_keys or "policy" in item_keys:
                        return "gcp_iam"
        if "policy" in keys:
            policy = _section(data, "policy")
            if isinstance(policy, dict) and "bindings" in {_norm_key(k) for k in policy.keys()}:
                return "gcp_iam"
        if "securitygroups" in keys or "ippermissions" in keys:
            return "aws_security_groups"
        if "groupid" in keys and "rules" in keys:
            return "aws_security_groups"
        if keys & {"userdetaillist", "groupdetaillist", "roledetaillist"}:
            return "aws_authorization_details"
        if "statement" in keys:
            return "aws_policy_document"
        if "credentialreport" in keys:
            return "aws_credentials_json"
        if keys & {"users", "roles", "groups", "policies"}:
            users = _section(data, "users")
            if isinstance(users, list) and users and all(isinstance(u, dict) for u in users):
                first_keys = {_norm_key(key) for key in users[0].keys()}
                policy_signals = {
                    "attachedpolicies", "attachedmanagedpolicies", "inlinepolicies",
                    "policies", "policydocument", "userpolicylist", "groups",
                    "grouplist", "groupnames",
                }
                if (first_keys & CREDENTIAL_HEADER_SIGNALS) and not (first_keys & policy_signals):
                    return "aws_credentials_json"
                return "aws_policy_report"
            policies = _section(data, "policies")
            if isinstance(policies, list) and any(
                isinstance(p, dict) and "policyversionlist" in {_norm_key(k) for k in p.keys()}
                for p in policies
            ):
                return "aws_authorization_details"
            return "aws_policy_report"
        if keys & {"policydocument", "document"}:
            return "aws_policy_document"
        if "mfa" in keys or "mfaenrolled" in keys or "mfastatus" in keys:
            return "gcp_mfa"
    elif isinstance(data, list):
        if not data or not all(isinstance(item, dict) for item in data):
            return None
        first_keys = {_norm_key(key) for key in data[0].keys()}
        if "bindings" in first_keys or ("role" in first_keys and "members" in first_keys):
            return "gcp_iam"
        if "ippermissions" in first_keys or "securitygroups" in first_keys:
            return "aws_security_groups"
        if "groupid" in first_keys and ("rules" in first_keys or "groupname" in first_keys):
            return "aws_security_groups"
        if "statement" in first_keys:
            return "aws_policy_document"
        if "policyname" in first_keys and (first_keys & {"policydocument", "document", "statement"}):
            return "aws_policy_document"
        if ("user" in first_keys or "username" in first_keys or "name" in first_keys) and (
            first_keys & CREDENTIAL_HEADER_SIGNALS
        ):
            policy_signals = {
                "attachedpolicies", "attachedmanagedpolicies", "inlinepolicies",
                "policies", "policydocument", "userpolicylist", "groups",
                "grouplist", "groupnames",
            }
            if not (first_keys & policy_signals):
                return "aws_credentials_json"
        if first_keys & {"attachedpolicies", "attachedmanagedpolicies", "inlinepolicies"}:
            return "aws_policy_report"
        if "user" in first_keys and (first_keys & CREDENTIAL_HEADER_SIGNALS):
            return "aws_credentials_json"
    return None


def _read_json_file(path: Path):
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise ValueError(f"파일을 읽을 수 없습니다: {path}: {exc}") from exc
    if not text.strip():
        raise ValueError(f"JSON 파일이 비어 있습니다: {path}")
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"JSON 파일을 해석할 수 없습니다: {path}: {exc}") from exc


LOADERS = {
    "aws_credentials_csv": _load_credentials_csv,
    "aws_credentials_json": _load_credentials_json,
    "aws_authorization_details": _load_authorization_details,
    "aws_policy_report": _load_policy_report,
    "aws_policy_document": _load_policy_document,
    "aws_security_groups": _load_security_groups,
    "gcp_iam": _load_gcp_iam,
    "gcp_mfa": _load_gcp_mfa_file,
}


def _detect_file_kind(path: Path, fmt: str = "auto"):
    """(kind, data) 반환. 판별 불가면 (None, None). 잘못된 파일이면 ValueError."""
    suffix = path.suffix.lower()
    if fmt == "auto":
        if suffix in CSV_SUFFIXES:
            return "aws_credentials_csv", None
        if suffix in JSON_SUFFIXES:
            data = _read_json_file(path)
            return detect_json_kind(data), data
        return None, None
    if fmt == "aws-credentials":
        if suffix in CSV_SUFFIXES:
            return "aws_credentials_csv", None
        if suffix in JSON_SUFFIXES:
            return "aws_credentials_json", _read_json_file(path)
        raise ValueError(f"--input-format aws-credentials는 CSV·JSON만 지원합니다: {path}")
    if fmt == "aws-policies":
        if suffix not in JSON_SUFFIXES:
            raise ValueError(f"--input-format aws-policies는 JSON만 지원합니다: {path}")
        data = _read_json_file(path)
        kind = detect_json_kind(data)
        if kind in ("aws_authorization_details", "aws_policy_report", "aws_policy_document"):
            return kind, data
        raise ValueError(f"AWS IAM 정책 JSON으로 해석할 수 없습니다: {path}")
    if fmt == "aws-security-groups":
        if suffix not in JSON_SUFFIXES:
            raise ValueError(f"--input-format aws-security-groups는 JSON만 지원합니다: {path}")
        data = _read_json_file(path)
        if detect_json_kind(data) == "aws_security_groups":
            return "aws_security_groups", data
        raise ValueError(f"AWS 보안그룹 JSON으로 해석할 수 없습니다: {path}")
    if fmt == "gcp-iam":
        if suffix not in JSON_SUFFIXES:
            raise ValueError(f"--input-format gcp-iam은 JSON만 지원합니다: {path}")
        data = _read_json_file(path)
        kind = detect_json_kind(data)
        if kind in ("gcp_iam", "gcp_mfa"):
            return kind, data
        raise ValueError(f"GCP IAM 바인딩 JSON으로 해석할 수 없습니다: {path}")
    raise ValueError(f"알 수 없는 입력 형식입니다: {fmt!r}")


def _iter_input_files(paths):
    """[(Path, explicit)] 반환. 디렉터리는 그 안의 .csv/.json 파일을 정렬해 펼친다."""
    if isinstance(paths, (str, Path)):
        paths = [paths]
    result = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            found = []
            for child in sorted(path.iterdir()):
                if not child.is_file() or child.name.startswith("."):
                    continue
                if child.suffix.lower() in (JSON_SUFFIXES | CSV_SUFFIXES):
                    found.append((child, False))
            if not found:
                raise FileNotFoundError(f"디렉터리에 읽을 .json/.csv 파일이 없습니다: {path}")
            result.extend(found)
        elif path.is_file():
            result.append((path, True))
        else:
            raise FileNotFoundError(f"입력 파일이 없습니다: {path}")
    seen = set()
    unique = []
    for path, explicit in result:
        key = str(path.resolve())
        if key in seen:
            continue
        seen.add(key)
        unique.append((path, explicit))
    if not unique:
        raise FileNotFoundError("읽을 입력 파일이 없습니다.")
    return unique


def load_inputs(paths, fmt: str = "auto") -> AuditInputs:
    """입력 파일·디렉터리를 읽어 AuditInputs를 만든다."""
    fmt = (fmt or "auto").strip().lower()
    valid_formats = ("auto", "aws-credentials", "aws-policies", "aws-security-groups", "gcp-iam")
    if fmt not in valid_formats:
        raise ValueError(f"--input-format은 {', '.join(valid_formats)} 중 하나입니다: {fmt!r}")
    inputs = AuditInputs()
    for path, explicit in _iter_input_files(paths):
        try:
            kind, data = _detect_file_kind(path, fmt)
        except ValueError as exc:
            if explicit:
                raise
            inputs.warnings.append(_warning("file_parse_error", str(exc), str(path)))
            continue
        if kind is None:
            message = f"지원하는 클라우드 IAM·보안그룹 입력 형식이 아닙니다: {path}"
            if explicit:
                raise ValueError(message)
            inputs.warnings.append(_warning("unrecognized_input", message, str(path)))
            continue
        try:
            LOADERS[kind](path, data, inputs)
        except (ValueError, OSError) as exc:
            if explicit:
                raise
            inputs.warnings.append(_warning("file_parse_error", str(exc), str(path)))
            continue
        inputs.files.append(str(path))
        inputs.kinds[kind] += 1
        inputs.recognized += 1
    if inputs.recognized == 0:
        raise ValueError("판별 가능한 클라우드 IAM·보안그룹 입력이 없습니다.")
    return inputs


# --------------------------------------------------------------------------
# 정책 문 분석
# --------------------------------------------------------------------------


def classify_statement(statement):
    """Allow 문 하나를 와일드카드·과다 권한 관점으로 분류한다.

    반환: ``{"context": {...}, "findings": [{"rule", "severity", "actions", "resources"}]}``
    (Deny·잘못된 문은 None).
    """
    if not isinstance(statement, dict):
        return None
    effect = str(statement.get("Effect", "")).strip().lower()
    if effect != "allow":
        return None
    has_condition = bool(statement.get("Condition"))
    actions = _as_string_list(statement.get("Action"))
    resources = _as_string_list(statement.get("Resource"))
    not_action = statement.get("NotAction") is not None
    if not actions and not not_action:
        return None
    not_resource = statement.get("NotResource") is not None and not resources
    resource_all = ("*" in [r.strip() for r in resources]) or not_resource
    context = {
        "has_condition": has_condition,
        "actions": actions[:20],
        "resources": (resources[:20] if resources else (["*"] if resource_all else [])),
        "not_action": not_action,
        "not_resource": not_resource,
        "resource_all": resource_all,
        "action_all": False,
        "service_wildcards": [],
        "specific_actions": [],
    }
    results = []
    if not_action:
        not_actions = _as_string_list(statement.get("NotAction"))
        results.append({
            "rule": "policy_not_action_allow",
            "severity": "HIGH",
            "actions": not_actions[:20],
            "resources": context["resources"],
        })
        return {"context": context, "findings": results}

    action_all = "*" in [a.strip() for a in actions]
    context["action_all"] = action_all
    service_wildcards = []
    specific_actions = []
    for action in actions:
        text = action.strip()
        if not text or text == "*":
            continue
        if text.endswith(":*") and ":" in text:
            service = text.split(":", 1)[0].strip().lower()
            if service:
                service_wildcards.append(service)
        else:
            specific_actions.append(text.lower())
    service_wildcards = list(dict.fromkeys(service_wildcards))
    specific_actions = list(dict.fromkeys(specific_actions))
    context["service_wildcards"] = service_wildcards
    context["specific_actions"] = specific_actions

    if action_all:
        if resource_all:
            results.append({
                "rule": "policy_wildcard_admin", "severity": "CRITICAL",
                "actions": ["*"], "resources": context["resources"] or ["*"],
            })
        else:
            results.append({
                "rule": "policy_wildcard_action", "severity": "HIGH",
                "actions": ["*"], "resources": context["resources"],
            })
    elif service_wildcards:
        sensitive = [s for s in service_wildcards if s in SENSITIVE_WILDCARD_SERVICES]
        if sensitive:
            results.append({
                "rule": "policy_sensitive_service_wildcard",
                "severity": "CRITICAL" if resource_all else "HIGH",
                "actions": [f"{s}:*" for s in service_wildcards],
                "resources": context["resources"] or ["*"],
            })
        else:
            results.append({
                "rule": "policy_service_wildcard",
                "severity": "HIGH" if resource_all else "MEDIUM",
                "actions": [f"{s}:*" for s in service_wildcards],
                "resources": context["resources"] or ["*"],
            })
    elif resource_all:
        escalating = [a for a in specific_actions if a in PRIVILEGE_ESCALATION_ACTIONS]
        if escalating:
            results.append({
                "rule": "policy_privilege_escalation_wildcard", "severity": "HIGH",
                "actions": escalating, "resources": context["resources"] or ["*"],
            })
        if "sts:assumerole" in specific_actions:
            results.append({
                "rule": "policy_assume_role_wildcard", "severity": "HIGH",
                "actions": ["sts:AssumeRole"], "resources": context["resources"] or ["*"],
            })
        if not results:
            results.append({
                "rule": "policy_wildcard_resource", "severity": "MEDIUM",
                "actions": specific_actions[:20], "resources": context["resources"] or ["*"],
            })
    return {"context": context, "findings": results}


def _policy_detail(item: dict, context: dict) -> str:
    rule = item["rule"]
    actions = item.get("actions") or []
    resources = item.get("resources") or []
    if rule == "policy_wildcard_admin":
        text = 'Allow Action "*" + Resource "*" — 사실상 전체 관리자 권한'
    elif rule == "policy_wildcard_action":
        text = f'Allow Action "*" — Resource: {", ".join(resources) or "-"}'
    elif rule == "policy_sensitive_service_wildcard":
        text = (
            f"민감 서비스 전체 와일드카드 허용 — {', '.join(context['service_wildcards'])}"
            f" (Resource: {', '.join(resources) or '-'})"
        )
    elif rule == "policy_service_wildcard":
        text = (
            f"서비스 전체 와일드카드 허용 — {', '.join(context['service_wildcards'])}"
            f" (Resource: {', '.join(resources) or '-'})"
        )
    elif rule == "policy_assume_role_wildcard":
        text = 'sts:AssumeRole + Resource "*" — 모든 대상으로의 역할 전환 허용(권한 상승 경로)'
    elif rule == "policy_privilege_escalation_wildcard":
        text = f'권한 상승에 악용될 수 있는 IAM 동작 + Resource "*" — {", ".join(actions)}'
    elif rule == "policy_wildcard_resource":
        text = f'Resource "*" + 구체 Action — {", ".join(actions) or "-"}'
    elif rule == "policy_not_action_allow":
        text = f"Allow + NotAction — {', '.join(actions) or '-'} 제외 모든 동작 허용"
    else:
        text = "와일드카드·과다 권한"
    if context.get("not_resource"):
        text += " (NotResource 사용)"
    if context.get("has_condition"):
        text += " — Condition 있음: 제한 범위 수동 확인 필요(한 단계 하향)"
    return text


def _policy_ref_findings(
    subject: str, subject_kind: str, principal_arn: str, ref: PolicyRef, inputs: AuditInputs
) -> list:
    findings = []
    document = ref.document
    if not isinstance(document, dict):
        return findings
    raw = None
    for key, value in document.items():
        if _norm_key(key) == "statement":
            raw = value
            break
    if raw is None:
        inputs.warnings.append(_warning(
            "policy_statement_missing",
            f"정책 문서에 Statement가 없습니다: {ref.policy_name}",
            ref.source,
        ))
        return findings
    if isinstance(raw, dict):
        statements = [raw]
    elif isinstance(raw, list):
        statements = raw
    else:
        inputs.warnings.append(_warning(
            "policy_document_invalid",
            f"정책 문서의 Statement 형식을 해석할 수 없습니다: {ref.policy_name}",
            ref.source,
        ))
        return findings

    for index, statement in enumerate(statements):
        if not isinstance(statement, dict):
            inputs.warnings.append(_warning(
                "statement_invalid",
                f"정책 문이 객체가 아닙니다: {ref.policy_name} #{index + 1}",
                ref.source,
            ))
            continue
        effect = str(statement.get("Effect", "")).strip().lower()
        if effect == "deny":
            continue
        if effect != "allow":
            inputs.warnings.append(_warning(
                "policy_effect_unknown",
                f"Effect를 해석할 수 없어 건너뜀: {statement.get('Effect')!r} ({ref.policy_name} #{index + 1})",
                ref.source,
            ))
            continue
        if statement.get("NotAction") is None and not _as_string_list(statement.get("Action")):
            inputs.warnings.append(_warning(
                "statement_without_action",
                f"Action이 없거나 해석할 수 없는 Allow 문을 건너뜀: {ref.policy_name} #{index + 1}",
                ref.source,
            ))
            continue
        classified = classify_statement(statement)
        if not classified:
            continue
        context = classified["context"]
        for item in classified["findings"]:
            severity = item["severity"]
            if context["has_condition"]:
                severity = _down(severity)
            evidence = {
                "file": ref.source,
                "policy": ref.policy_name,
                "policy_kind": ref.kind,
                "via": ref.via or "",
                "principal_kind": subject_kind,
                "principal": principal_arn or subject,
                "statement_index": index + 1,
                "actions": item.get("actions", context["actions"]),
                "resources": item.get("resources", context["resources"]),
                "has_condition": context["has_condition"],
            }
            if context["has_condition"] and statement.get("Condition") is not None:
                evidence["condition"] = statement.get("Condition")
            findings.append(_finding(
                rule=item["rule"],
                severity=severity,
                title=POLICY_TITLES.get(item["rule"], "와일드카드·과다 권한 정책"),
                subject=subject,
                provider="aws",
                category="iam_policy",
                detail=_policy_detail(item, context),
                evidence=[evidence],
            ))
    return findings


# --------------------------------------------------------------------------
# 탐지 규칙
# --------------------------------------------------------------------------


def _finding(rule, severity, title, subject, provider, category, detail, evidence):
    return {
        "rule": rule,
        "severity": severity,
        "title": title,
        "subject": subject,
        "provider": provider,
        "category": category,
        "detail": detail,
        "evidence": list(evidence),
    }


def _analyze_credentials(inputs: AuditInputs, config: CloudIamConfig) -> list:
    findings = []
    as_of = config.as_of
    threshold = float(config.key_age_days)
    for key in sorted(inputs.credentials):
        record = inputs.credentials[key]
        subject = f"user:{record.user}"
        if record.is_root:
            if record.mfa_active is False:
                findings.append(_finding(
                    "root_mfa_disabled", "CRITICAL", "root 계정 MFA 미사용",
                    subject, "aws", "credential",
                    "root 계정에 MFA가 활성화되어 있지 않습니다. root는 계정 전체 권한을 가지므로 MFA를 즉시 켜야 합니다.",
                    [{
                        "file": record.source, "user": record.user, "arn": record.arn,
                        "mfa_active": False, "password_enabled": record.password_enabled,
                    }],
                ))
            active_keys = [item for item in record.access_keys if item.active]
            if active_keys:
                findings.append(_finding(
                    "root_access_key_active", "CRITICAL", "root 계정 활성 액세스 키 보유",
                    subject, "aws", "credential",
                    f"root 계정에 활성 액세스 키 {len(active_keys)}개가 있습니다: "
                    f"{', '.join(item.slot for item in active_keys)}. root 액세스 키는 삭제하는 것이 원칙입니다.",
                    [{
                        "file": record.source, "user": record.user, "slot": item.slot,
                        "last_rotated": iso_utc(item.last_rotated) if item.last_rotated else "",
                        "last_used": iso_utc(item.last_used) if item.last_used else "",
                    } for item in active_keys],
                ))
            continue

        for access_key in record.access_keys:
            if not access_key.active:
                continue
            ev_base = {
                "file": record.source, "user": record.user, "arn": record.arn,
                "slot": access_key.slot,
            }
            rotated = access_key.last_rotated
            used = access_key.last_used
            age = None
            if rotated is None:
                inputs.warnings.append(_warning(
                    "access_key_date_missing",
                    f"활성 키의 교체 시각이 없어 키 나이를 계산하지 못했습니다: {record.user} {access_key.slot}",
                    record.source,
                ))
            else:
                age = (as_of - rotated).total_seconds() / 86400.0
                if age < 0:
                    inputs.warnings.append(_warning(
                        "date_in_future",
                        f"키 교체 시각이 기준 시각(as-of)보다 미래입니다: {record.user} {access_key.slot} ({iso_utc(rotated)})",
                        record.source,
                    ))
                elif age >= threshold:
                    findings.append(_finding(
                        "access_key_old", "HIGH", "오래된 액세스 키 (교체 지연)",
                        subject, "aws", "credential",
                        f"활성 액세스 키 {access_key.slot}가 마지막 교체({iso_utc(rotated)}) 후 "
                        f"{_days_text(age)}일 경과했습니다 (임계 {threshold:g}일).",
                        [dict(
                            ev_base, last_rotated=iso_utc(rotated),
                            age_days=round(age, 1), threshold_days=threshold,
                        )],
                    ))
            if used is None:
                if rotated is not None and age is not None and 0 <= age and age >= threshold:
                    findings.append(_finding(
                        "access_key_unused", "HIGH", "미사용 액세스 키 (생성 후 한 번도 사용 안 됨)",
                        subject, "aws", "credential",
                        f"활성 액세스 키 {access_key.slot}가 생성/교체({iso_utc(rotated)}) 후 "
                        f"{_days_text(age)}일 동안 한 번도 사용되지 않았습니다 (임계 {threshold:g}일).",
                        [dict(
                            ev_base, last_rotated=iso_utc(rotated), last_used="",
                            unused_days=round(age, 1), never_used=True, threshold_days=threshold,
                        )],
                    ))
                elif rotated is None:
                    inputs.warnings.append(_warning(
                        "access_key_date_missing",
                        f"활성 키의 마지막 사용·교체 시각이 없어 미사용 기간을 계산하지 못했습니다: "
                        f"{record.user} {access_key.slot}",
                        record.source,
                    ))
            else:
                unused = (as_of - used).total_seconds() / 86400.0
                if unused < 0:
                    inputs.warnings.append(_warning(
                        "date_in_future",
                        f"키 마지막 사용 시각이 기준 시각(as-of)보다 미래입니다: "
                        f"{record.user} {access_key.slot} ({iso_utc(used)})",
                        record.source,
                    ))
                elif unused >= threshold:
                    findings.append(_finding(
                        "access_key_unused", "MEDIUM", "장기 미사용 활성 액세스 키",
                        subject, "aws", "credential",
                        f"활성 액세스 키 {access_key.slot}의 마지막 사용({iso_utc(used)}) 후 "
                        f"{_days_text(unused)}일 경과했습니다 (임계 {threshold:g}일).",
                        [dict(
                            ev_base, last_used=iso_utc(used), last_rotated=iso_utc(rotated) if rotated else "",
                            unused_days=round(unused, 1), never_used=False, threshold_days=threshold,
                        )],
                    ))
    return findings


def _analyze_policies(inputs: AuditInputs, config: CloudIamConfig) -> list:
    findings = []
    for principal in inputs.principals:
        subject = f"{principal.kind}:{principal.name}"
        for ref in principal.policies:
            findings.extend(_policy_ref_findings(
                subject, principal.kind, principal.arn, ref, inputs,
            ))
    for ref in inputs.standalone_policies:
        findings.extend(_policy_ref_findings(
            f"policy:{ref.policy_name}", "policy", "", ref, inputs,
        ))
    return findings


def _analyze_admin(inputs: AuditInputs, config: CloudIamConfig) -> list:
    findings = []
    for principal in inputs.principals:
        admin_entries = []
        seen = set()
        for name, via in principal.attached_names:
            if _is_admin_policy_name(name) and name.lower() not in seen:
                seen.add(name.lower())
                admin_entries.append((name, via))
        if not admin_entries:
            continue
        subject = f"{principal.kind}:{principal.name}"
        for policy_name, via in admin_entries:
            evidence = {
                "file": principal.source,
                "principal": principal.arn or principal.name,
                "policy": policy_name,
                "via": via or "",
                "mfa_active": None,
            }
            if principal.kind == "user":
                record = inputs.credentials.get(principal.name.lower())
                mfa = record.mfa_active if record is not None else None
                evidence["mfa_active"] = mfa
                if record is not None:
                    evidence["credential_file"] = record.source
                if mfa is None:
                    inputs.warnings.append(_warning(
                        "admin_mfa_unknown",
                        f"관리자 권한 계정의 MFA 상태를 확인할 수 없습니다: {principal.name}",
                        principal.source,
                    ))
                    findings.append(_finding(
                        "admin_mfa_unknown", "MEDIUM", "관리자 권한 — MFA 상태 미확인",
                        subject, "aws", "iam_admin",
                        f"'{policy_name}' 관리자 정책이 부여된 계정의 MFA 상태를 자격증명 리포트에서 "
                        "확인하지 못했습니다. MFA 설정을 직접 확인해야 합니다.",
                        [evidence],
                    ))
                elif mfa is False:
                    findings.append(_finding(
                        "admin_without_mfa", "CRITICAL", "관리자 권한 + MFA 미적용",
                        subject, "aws", "iam_admin",
                        f"'{policy_name}' 관리자 정책이 부여되어 있으나 MFA가 활성화되어 있지 않습니다.",
                        [evidence],
                    ))
                else:
                    findings.append(_finding(
                        "admin_privilege_granted", "HIGH", "관리자 권한 보유",
                        subject, "aws", "iam_admin",
                        f"'{policy_name}' 관리자 정책이 부여되어 있습니다(MFA 활성). "
                        "최소 권한 원칙과 부여 사유를 확인하세요.",
                        [evidence],
                    ))
            elif principal.kind == "role":
                findings.append(_finding(
                    "admin_privilege_granted", "HIGH", "관리자 권한 보유 (역할)",
                    subject, "aws", "iam_admin",
                    f"역할에 '{policy_name}' 관리자 정책이 부여되어 있습니다. "
                    "AssumeRole 정책과 세션 정책, 사용 주체를 확인하세요.",
                    [evidence],
                ))
            else:
                findings.append(_finding(
                    "admin_privilege_granted", "MEDIUM", "관리자 권한 보유 (그룹)",
                    subject, "aws", "iam_admin",
                    f"그룹에 '{policy_name}' 관리자 정책이 부여되어 있습니다. "
                    "구성원 계정별 MFA·사용 여부를 확인하세요.",
                    [evidence],
                ))
    return findings


def _analyze_security_groups(inputs: AuditInputs, config: CloudIamConfig) -> list:
    findings = []
    for rule in inputs.security_group_rules:
        try:
            network = ipaddress.ip_network(rule.cidr, strict=False)
        except ValueError:
            continue  # 로딩 단계에서 경고·제외된 CIDR
        if network.prefixlen != 0:
            continue
        subject = rule.group_id or rule.group_name or "sg-unknown"
        group_label = rule.group_id or rule.group_name
        evidence = {
            "file": rule.source,
            "group_id": rule.group_id,
            "group_name": rule.group_name,
            "vpc_id": rule.vpc_id,
            "protocol": rule.protocol or "(미지정)",
            "from_port": rule.from_port,
            "to_port": rule.to_port,
            "cidr": str(network),
            "description": rule.description,
        }
        protocol = (rule.protocol or "").strip().lower()
        if protocol in ("", "-1", "all", "*"):
            if protocol == "":
                inputs.warnings.append(_warning(
                    "protocol_missing",
                    f"보안그룹 규칙의 프로토콜이 비어 있어 전체 프로토콜로 간주했습니다: {group_label}",
                    rule.source,
                ))
            findings.append(_finding(
                "public_all_protocols", "CRITICAL", "보안그룹 전체 프로토콜·포트 전체 개방",
                subject, "aws", "security_group",
                f"{group_label} 인바운드에서 {network} 전체에 모든 프로토콜(-1)이 열려 있습니다.",
                [evidence],
            ))
            continue
        if protocol in ("icmp", "icmpv6", "1", "58"):
            findings.append(_finding(
                "security_group_public", "MEDIUM", "보안그룹 ICMP 전체 개방",
                subject, "aws", "security_group",
                f"{group_label} 인바운드 ICMP가 {network}에 열려 있습니다.",
                [evidence],
            ))
            continue
        from_port, to_port = rule.from_port, rule.to_port
        if from_port is None or to_port is None:
            inputs.warnings.append(_warning(
                "port_range_missing",
                f"보안그룹 규칙의 포트 범위가 없어 전체 포트로 간주했습니다: {group_label} {protocol}",
                rule.source,
            ))
            findings.append(_finding(
                "public_open_all_ports", "CRITICAL", "보안그룹 전체 포트 범위 개방 (포트 미지정)",
                subject, "aws", "security_group",
                f"{group_label} 인바운드 {protocol} 규칙에 포트 범위가 없어 전체 포트(0-65535)로 간주합니다.",
                [evidence],
            ))
            continue
        if (from_port < 0 or to_port < 0 or from_port > 65535 or to_port > 65535
                or from_port > to_port):
            inputs.warnings.append(_warning(
                "invalid_port_range",
                f"보안그룹 포트 범위가 올바르지 않아 전체 포트로 간주했습니다: "
                f"{group_label} {from_port}-{to_port}",
                rule.source,
            ))
            findings.append(_finding(
                "public_open_all_ports", "CRITICAL", "보안그룹 전체 포트 범위 개방 (범위 오류)",
                subject, "aws", "security_group",
                f"{group_label} 인바운드 {protocol} 포트 범위 {from_port}-{to_port}가 올바르지 않아 "
                "전체 포트로 간주합니다.",
                [evidence],
            ))
            continue
        if from_port <= 0 and to_port >= 65535:
            findings.append(_finding(
                "public_open_all_ports", "CRITICAL", "보안그룹 전체 포트 범위 개방",
                subject, "aws", "security_group",
                f"{group_label} 인바운드 {protocol} 0-65535 전체 포트가 {network}에 열려 있습니다.",
                [evidence],
            ))
            continue
        matched = [
            (port, name) for port, name in sorted(HIGH_RISK_PORTS.items())
            if from_port <= port <= to_port
        ]
        if matched:
            ports_text = ", ".join(f"{protocol}/{port}({name})" for port, name in matched)
            findings.append(_finding(
                "public_high_risk_port", "CRITICAL", "보안그룹 고위험 관리 포트 전체 개방",
                subject, "aws", "security_group",
                f"{group_label} 인바운드에서 {network}에 고위험 포트가 열려 있습니다: {ports_text}.",
                [evidence],
            ))
        else:
            port_text = f"{from_port}" if from_port == to_port else f"{from_port}-{to_port}"
            findings.append(_finding(
                "security_group_public", "MEDIUM", "보안그룹 포트 전체 개방",
                subject, "aws", "security_group",
                f"{group_label} 인바운드 {protocol}/{port_text}가 {network}에 열려 있습니다"
                "(고위험 관리 포트 목록에는 없음 — 용도 확인).",
                [evidence],
            ))
    return findings


def _analyze_gcp(inputs: AuditInputs, config: CloudIamConfig) -> list:
    findings = []
    for binding in inputs.gcp_bindings:
        member = binding.member.strip()
        low = member.lower()
        role = binding.role.strip()
        subject = member
        evidence_base = {
            "file": binding.source,
            "resource": binding.resource or "",
            "role": role,
            "member": member,
        }
        if low in GCP_PUBLIC_MEMBERS:
            findings.append(_finding(
                "gcp_public_binding", "CRITICAL", "IAM 정책 공개 바인딩 (allUsers/allAuthenticatedUsers)",
                subject, "gcp", "gcp_iam",
                f"{binding.resource or '리소스'}의 '{role}' 역할이 {member}에 공개되어 있습니다. "
                "인터넷의 모든 사용자에게 권한이 열립니다.",
                [evidence_base],
            ))
            continue
        if role not in GCP_ADMIN_ROLES:
            continue
        evidence = dict(evidence_base, mfa_enrolled=None)
        if low.startswith("serviceaccount:"):
            findings.append(_finding(
                "gcp_service_account_admin", "HIGH", "서비스 계정에 관리자 역할 부여",
                subject, "gcp", "gcp_iam",
                f"서비스 계정 {member}에 '{role}' 관리자 역할이 부여되어 있습니다. "
                "서비스 계정은 MFA 대신 키·바인딩 최소화로 관리해야 합니다.",
                [evidence],
            ))
        elif low.startswith("user:"):
            mfa = inputs.gcp_mfa.get(low)
            evidence["mfa_enrolled"] = mfa
            if mfa is None:
                inputs.warnings.append(_warning(
                    "admin_mfa_unknown",
                    f"GCP 관리자 역할 구성원의 MFA 상태를 확인할 수 없습니다: {member} ({role})",
                    binding.source,
                ))
                findings.append(_finding(
                    "admin_mfa_unknown", "MEDIUM", "관리자 권한 — MFA 상태 미확인 (GCP)",
                    subject, "gcp", "gcp_iam",
                    f"'{role}' 관리자 역할이 부여된 사용자 {member}의 MFA(2SV) 상태가 입력에 없습니다. "
                    "관리 콘솔에서 직접 확인해야 합니다.",
                    [evidence],
                ))
            elif mfa is False:
                findings.append(_finding(
                    "admin_without_mfa", GCP_ADMIN_ROLES[role],
                    "관리자 권한 + MFA 미적용 (GCP)",
                    subject, "gcp", "gcp_iam",
                    f"'{role}' 관리자 역할이 부여되어 있으나 MFA(2SV)가 적용되지 않은 것으로 보고되었습니다.",
                    [evidence],
                ))
            else:
                findings.append(_finding(
                    "admin_privilege_granted", GCP_ADMIN_GRANT_SEVERITY[role],
                    "관리자 권한 보유 (GCP)",
                    subject, "gcp", "gcp_iam",
                    f"'{role}' 관리자 역할이 부여되어 있습니다(MFA 적용). 최소 권한 원칙과 부여 사유를 확인하세요.",
                    [evidence],
                ))
        else:
            findings.append(_finding(
                "admin_privilege_granted", "MEDIUM", "관리자 권한 보유 (GCP 그룹/도메인)",
                subject, "gcp", "gcp_iam",
                f"{member}에 '{role}' 관리자 역할이 부여되어 있습니다. "
                "그룹·도메인 구성원 개별 계정의 MFA를 별도로 확인하세요.",
                [evidence],
            ))
    return findings


# --------------------------------------------------------------------------
# 분석
# --------------------------------------------------------------------------


def _dedupe_findings(findings: list) -> list:
    seen = set()
    result = []
    for item in findings:
        key = (
            item["rule"], item["severity"], item["subject"],
            json.dumps(item["evidence"], sort_keys=True, ensure_ascii=False, default=str),
        )
        if key in seen:
            continue
        seen.add(key)
        result.append(item)
    return result


def _dedupe_warnings(warnings: list) -> list:
    seen = set()
    result = []
    for item in warnings:
        key = (item.get("code"), item.get("message"), item.get("source"))
        if key in seen:
            continue
        seen.add(key)
        result.append(item)
    return result


def analyze(inputs: AuditInputs, config: CloudIamConfig | None = None) -> dict:
    config = config or CloudIamConfig()
    findings = []
    findings.extend(_analyze_credentials(inputs, config))
    findings.extend(_analyze_policies(inputs, config))
    findings.extend(_analyze_admin(inputs, config))
    findings.extend(_analyze_security_groups(inputs, config))
    findings.extend(_analyze_gcp(inputs, config))
    for item in findings:
        if len(item["evidence"]) > config.evidence_limit:
            item["evidence"] = item["evidence"][: config.evidence_limit]
    findings = _dedupe_findings(findings)
    findings.sort(key=lambda item: (
        SEVERITY_RANK.get(item["severity"], 99), item["rule"], item["subject"], item["title"],
    ))
    warnings = _dedupe_warnings(inputs.warnings)
    by_severity = Counter(item["severity"] for item in findings)
    by_rule = Counter(item["rule"] for item in findings)
    by_category = Counter(item["category"] for item in findings)
    return {
        "schema": SCHEMA,
        "tool": "forenzer_dfir.cloud_iam_audit",
        "generated_at": iso_utc(dt.datetime.now(UTC)),
        "config": {
            "key_age_days": config.key_age_days,
            "as_of": iso_utc(config.as_of),
            "evidence_limit": config.evidence_limit,
        },
        "source": {
            "files": list(inputs.files),
            "kinds": dict(inputs.kinds),
            "users": len(inputs.credentials),
            "principals": len(inputs.principals),
            "policies": len(inputs.policies_index),
            "standalone_policies": len(inputs.standalone_policies),
            "security_groups": inputs.security_groups_seen,
            "security_group_rules": len(inputs.security_group_rules),
            "gcp_bindings": len(inputs.gcp_bindings),
            "warnings": len(warnings),
        },
        "summary": {
            "finding_count": len(findings),
            "by_severity": {name: by_severity.get(name, 0) for name in SEVERITIES},
            "by_rule": dict(sorted(by_rule.items(), key=lambda pair: (-pair[1], pair[0]))),
            "by_category": dict(sorted(by_category.items())),
            "warning_count": len(warnings),
        },
        "findings": findings,
        "warnings": warnings,
    }


# --------------------------------------------------------------------------
# 출력
# --------------------------------------------------------------------------


def _md_cell(text, limit: int = 120) -> str:
    value = re.sub(r"\s+", " ", "" if text is None else str(text)).replace("|", "\\|")
    if limit and len(value) > limit:
        value = value[: limit - 1] + "…"
    return value


def _evidence_line(row: dict) -> str:
    parts = []
    for key, value in row.items():
        if value is None or value == "":
            continue
        if isinstance(value, bool):
            value = "true" if value else "false"
        elif isinstance(value, (list, dict)):
            value = json.dumps(value, ensure_ascii=False)
        text = _md_cell(value, 160)
        parts.append(f"{key}={text}")
    return " ".join(parts) if parts else "-"


def to_markdown(result: dict) -> str:
    source = result["source"]
    summary = result["summary"]
    config = result["config"]
    kinds_text = ", ".join(f"{name} {count}건" for name, count in source["kinds"].items())
    lines = [
        "# 클라우드 IAM·보안그룹 정책 점검",
        "",
        f"- 생성: {result['generated_at']}",
        f"- 기준 시각(as-of): {config['as_of']} / 액세스 키 임계: {config['key_age_days']:g}일",
        f"- 입력 파일 {len(source['files'])}개"
        + (f" — {kinds_text}" if kinds_text else ""),
        f"- 사용자 {source['users']}명 / IAM 주체 {source['principals']}개 / 정책 문서 {source['policies']}개"
        f" / 보안그룹 {source['security_groups']}개(규칙 {source['security_group_rules']}건)"
        f" / GCP 바인딩 {source['gcp_bindings']}건",
        f"- 확인 필요 항목: CRITICAL {summary['by_severity']['CRITICAL']}건 /"
        f" HIGH {summary['by_severity']['HIGH']}건 /"
        f" MEDIUM {summary['by_severity']['MEDIUM']}건 /"
        f" LOW {summary['by_severity']['LOW']}건"
        + (f" (경고 {summary['warning_count']}건)" if summary["warning_count"] else ""),
    ]

    lines += ["", "## 규칙별 집계", ""]
    if summary["by_rule"]:
        lines += ["| 규칙 | 건수 |", "| --- | --- |"]
        for rule, count in summary["by_rule"].items():
            lines.append(f"| {rule} | {count} |")
    else:
        lines.append("_탐지된 항목 없음_")

    for severity in SEVERITIES:
        group = [item for item in result["findings"] if item["severity"] == severity]
        if not group:
            continue
        lines += ["", f"## {severity} ({len(group)})", ""]
        for item in group:
            lines.append(f"### {item['title']}")
            lines.append("")
            lines.append(
                f"- 규칙: `{item['rule']}` / 분류: `{item['category']}` / 제공자: `{item['provider']}`"
            )
            lines.append(f"- 주체: `{item['subject']}`")
            lines.append(f"- 설명: {item['detail']}")
            if item["evidence"]:
                lines.append(f"- 근거(최대 {len(item['evidence'])}건):")
                for row in item["evidence"]:
                    lines.append(f"  - {_evidence_line(row)}")
            lines.append("")

    lines += ["", f"## 경고 ({len(result['warnings'])})", ""]
    if result["warnings"]:
        for warning in result["warnings"]:
            source_text = f" (source: {warning['source']})" if warning.get("source") else ""
            lines.append(f"- `{warning.get('code', 'warning')}`: {warning.get('message', '')}{source_text}")
    else:
        lines.append("_경고 없음_")

    lines += [
        "",
        "## 읽는 법",
        "",
        "여기 표시된 것은 확정된 침해가 아니라 사람이 먼저 볼 후보다. 와일드카드 정책은 업무상",
        "필요해 승인된 것일 수 있고, Condition으로 범위를 좁힌 정책은 자동으로 한 단계 낮춰",
        "표시했을 뿐 안전하다고 판정한 것이 아니다. 관리자 권한은 MFA 여부와 부여 사유를 함께",
        "보고, MFA 상태가 입력에 없으면 '미확인'으로 남긴 것이므로 관리 콘솔에서 직접 확인하라.",
        "액세스 키는 마지막 교체·사용 날짜가 기준 시각(as-of)보다 미래면 경고로 남기고 판정하지",
        "않는다. 보안그룹의 전체 개방 포트는 공개 웹 서비스(80/443)처럼 정상일 수 있으므로 해당",
        "자원의 용도와 함께 보고, 고위험 포트 목록(22, 3389, 3306, 5432, 1433, 27017, 6379 등)에",
        "없는 포트도 전체 개방이면 Medium으로 남긴다.",
        "",
        "지원 입력: AWS 자격증명 리포트 CSV/JSON, IAM 정책 리포트 JSON(get-account-authorization-",
        "details·간이 리포트·단일 정책 문서), 보안그룹 JSON(describe-security-groups·간이 형식),",
        "GCP IAM 바인딩 JSON(선택 필드 mfa 맵). 입력 형식을 판별하지 못한 파일은 경고로 남기고",
        "건너뛴다.",
        "",
    ]
    return "\n".join(lines)


def format_console(result: dict) -> str:
    source = result["source"]
    summary = result["summary"]
    lines = [
        f"[cloud-iam] 파일 {len(source['files'])}개 / 사용자 {source['users']}명"
        f" / 주체 {source['principals']}개 / 정책 {source['policies']}개"
        f" / 보안그룹 {source['security_groups']}개 / GCP 바인딩 {source['gcp_bindings']}건",
        f"           확인 항목 {summary['finding_count']}건"
        f" (CRITICAL {summary['by_severity']['CRITICAL']}, HIGH {summary['by_severity']['HIGH']},"
        f" MEDIUM {summary['by_severity']['MEDIUM']}, LOW {summary['by_severity']['LOW']})"
        f" / 경고 {summary['warning_count']}건",
    ]
    for item in result["findings"][:20]:
        lines.append(
            f"  [{item['severity']}] {item['rule']} | {item['subject']} | {item['detail'][:90]}"
        )
    if len(result["findings"]) > 20:
        lines.append(f"  … 외 {len(result['findings']) - 20}건")
    for warning in result["warnings"][:10]:
        lines.append(f"  ! {warning.get('code', 'warning')}: {warning.get('message', '')}")
    if len(result["warnings"]) > 10:
        lines.append(f"  ! … 경고 외 {len(result['warnings']) - 10}건")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m forenzer_dfir.cloud_iam_audit",
        description=(
            "AWS IAM 정책·자격증명·보안그룹과 GCP IAM 바인딩에서 와일드카드 과다 권한, "
            "MFA 미적용 관리자, 오래된 액세스 키, 전체 개방 포트를 점검한다"
        ),
    )
    parser.add_argument(
        "paths", nargs="+",
        help="AWS 자격증명·정책·보안그룹 또는 GCP IAM JSON/CSV 파일 또는 디렉터리 (여러 개 가능)",
    )
    parser.add_argument(
        "--input-format",
        choices=["auto", "aws-credentials", "aws-policies", "aws-security-groups", "gcp-iam"],
        default="auto",
        help="입력 형식 (기본: auto — 확장자·JSON 구조로 판별)",
    )
    parser.add_argument(
        "--format", choices=["console", "markdown", "md", "json"], default="console",
        help="출력 형식 (기본: console, md는 markdown과 같음)",
    )
    parser.add_argument("-o", "--output", "--out", dest="output", help="결과 파일 경로")
    parser.add_argument("--json", action="store_true", help="--format json 과 같음")
    parser.add_argument(
        "--key-age-days", type=float, default=DEFAULT_KEY_AGE_DAYS,
        help=f"액세스 키 교체 경과·미사용 임계 일수 (기본: {DEFAULT_KEY_AGE_DAYS:g})",
    )
    parser.add_argument(
        "--as-of",
        help="키 나이 계산 기준 시각 (예: 2026-12-25 또는 ISO 8601, 기본: 현재 UTC)",
    )
    parser.add_argument(
        "--evidence-limit", type=int, default=10, help="항목별 근거 최대 건수 (기본: 10)"
    )
    parser.add_argument(
        "--fail-on", choices=["none", "low", "medium", "high", "critical"], default="none",
        help="이 심각도 이상이면 종료 코드 1 (기본: none)",
    )
    return parser


def _build_config(args) -> CloudIamConfig:
    if args.as_of:
        try:
            as_of = parse_datetime(args.as_of, default_tz=UTC).astimezone(UTC)
        except ValueError as exc:
            raise ValueError(f"--as-of 시각을 해석할 수 없습니다: {args.as_of!r}") from exc
    else:
        as_of = dt.datetime.now(UTC)
    if (
        args.key_age_days is None
        or math.isnan(args.key_age_days)
        or math.isinf(args.key_age_days)
        or args.key_age_days <= 0
    ):
        raise ValueError("--key-age-days는 0보다 큰 값이어야 합니다.")
    return CloudIamConfig(
        key_age_days=float(args.key_age_days),
        as_of=as_of,
        evidence_limit=max(1, args.evidence_limit),
    )


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        config = _build_config(args)
        inputs = load_inputs(args.paths, fmt=args.input_format)
        result = analyze(inputs, config)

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
            limit = SEVERITIES.index(args.fail_on.upper())
            if any(SEVERITY_RANK.get(item["severity"], 99) <= limit for item in result["findings"]):
                return 1
        return 0
    except (OSError, ValueError) as exc:
        print(f"오류: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

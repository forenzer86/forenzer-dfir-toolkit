"""로그·텍스트에서 IOC(침해지표)를 뽑아 집계하는 도구.

사고 대응 초기에 로그를 훑을 때 사람이 눈으로 세는 대신, IPv4·도메인·URL·
이메일·해시(SHA-256/SHA-1/MD5)를 뽑아 중복을 제거하고 등장 횟수를 세어
JSON 또는 Markdown 리포트로 남긴다. 사내 IP를 그대로 공유하기 곤란한
상황을 위해 제외(--exclude-private)와 마스킹(--mask-private), 그리고
바로 붙여 넣을 수 있는 defang 출력(--defang)을 제공한다.

사용 예::

    python3 -m forenzer_dfir.ioc_scanner examples/sample_logs \\
        --format markdown --output ioc-report.md --mask-private --defang

    python3 -m forenzer_dfir.ioc_scanner auth.log --types ipv4,sha256 --json
"""

from __future__ import annotations

import argparse
import fnmatch
import ipaddress
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from .common import ensure_parent, iso_utc

SCHEMA = "forenzer.ioc_report/1"
IOC_TYPES = ("ipv4", "domain", "url", "email", "sha256", "sha1", "md5")
DEFAULT_TYPES = IOC_TYPES

URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`]+", re.IGNORECASE)
EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+"
)
IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
DOMAIN_RE = re.compile(
    r"(?<![A-Za-z0-9@._-])"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"([A-Za-z]{2,24})"
    r"(?![A-Za-z0-9-])"
)
HASH_RES = {
    "sha256": re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{64}(?![0-9A-Fa-f])"),
    "sha1": re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{40}(?![0-9A-Fa-f])"),
    "md5": re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{32}(?![0-9A-Fa-f])"),
}

# 도메인 오탐(config.json, setup.exe 같은 파일명)을 줄이기 위한 TLD 목록.
# 새 gTLD가 계속 나오므로 필요하면 이 집합에 추가해 쓴다.
TLDS = {
    "com", "net", "org", "edu", "gov", "mil", "int", "info", "biz", "name",
    "pro", "aero", "coop", "museum", "mobi", "asia", "jobs", "travel", "tel",
    "cat", "xxx", "app", "dev", "page", "cloud", "online", "site", "shop",
    "store", "tech", "xyz", "top", "club", "live", "life", "world", "today",
    "news", "blog", "space", "website", "digital", "email", "link", "click",
    "help", "support", "center", "company", "group", "team", "works", "tools",
    "solutions", "services", "systems", "network", "security", "zone", "agency",
    "studio", "design", "media", "market", "trade", "global", "one", "vip",
    "icu", "buzz", "fun", "wiki", "host", "press", "art", "law", "party",
    # 국가 코드
    "kr", "kp", "jp", "cn", "ru", "io", "co", "me", "tv", "cc", "ai", "ly",
    "to", "gg", "de", "uk", "fr", "nl", "se", "no", "fi", "dk", "es", "it",
    "ch", "at", "be", "ca", "au", "nz", "br", "mx", "ar", "cl", "in", "id",
    "sg", "my", "th", "vn", "ph", "tw", "hk", "tr", "il", "sa", "ae", "za",
    "eg", "ng", "ke", "ua", "cz", "hu", "ro", "gr", "pt", "ie", "is", "lu",
    "ee", "lv", "lt", "sk", "si", "hr", "rs", "bg", "mo", "kz", "uz", "by",
    "am", "ge", "az", "pk", "bd", "lk", "np",
}

# 사설·예약 대역. 마스킹 시 어디까지 남길지(옥텟 수)를 함께 둔다.
MASK_NETWORKS = [
    (ipaddress.ip_network("10.0.0.0/8"), 1),
    (ipaddress.ip_network("172.16.0.0/12"), 2),
    (ipaddress.ip_network("192.168.0.0/16"), 2),
    (ipaddress.ip_network("100.64.0.0/10"), 2),
    (ipaddress.ip_network("127.0.0.0/8"), 1),
    (ipaddress.ip_network("169.254.0.0/16"), 2),
    (ipaddress.ip_network("192.0.2.0/24"), 3),
    (ipaddress.ip_network("198.51.100.0/24"), 3),
    (ipaddress.ip_network("203.0.113.0/24"), 3),
    (ipaddress.ip_network("0.0.0.0/8"), 1),
]

BINARY_PROBE = 4096


# --------------------------------------------------------------------------
# 판정 헬퍼
# --------------------------------------------------------------------------


def is_valid_ipv4(value: str) -> bool:
    parts = value.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if not part.isdigit():
            return False
        number = int(part)
        if number > 255:
            return False
        if len(part) > 1 and part.startswith("0"):
            return False
    return True


def is_non_public_ipv4(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    if not address.is_global:
        return True
    return any(address in network for network, _ in MASK_NETWORKS)


def mask_ipv4(value: str) -> str:
    """사설 IP의 호스트 부분을 ``x`` 로 가린다. 예: 10.20.30.40 → 10.x.x.x"""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return value
    octets = value.split(".")
    keep = 2
    for network, count in MASK_NETWORKS:
        if address in network:
            keep = count
            break
    return ".".join(octets[:keep] + ["x"] * (4 - keep))


def is_valid_domain(value: str, *, check_tld: bool = True) -> bool:
    value = value.strip().rstrip(".")
    if not value or len(value) > 253 or "." not in value:
        return False
    labels = value.split(".")
    if any(not label or len(label) > 63 for label in labels):
        return False
    tld = labels[-1].lower()
    if not tld.isalpha():
        return False
    if check_tld and tld not in TLDS:
        return False
    return True


def defang(value: str, kind: str) -> str:
    """공유용으로 안전하게 바꾼 표기(hxxp, [.], [at])."""
    if kind == "url":
        text = re.sub(r"^https", "hxxps", value, flags=re.IGNORECASE)
        text = re.sub(r"^http", "hxxp", text, flags=re.IGNORECASE)
        text = re.sub(r"^ftp", "fxp", text, flags=re.IGNORECASE)
    else:
        text = value
    if kind == "email":
        text = text.replace("@", "[at]")
    return text.replace(".", "[.]")


def clean_url(value: str) -> str:
    return value.rstrip(".,;:!?)\\]}\"'").strip()


# --------------------------------------------------------------------------
# 수집기
# --------------------------------------------------------------------------


class IocCollector:
    """IOC 값별 등장 횟수와 출처 파일을 모은다."""

    def __init__(self, *, exclude_private=False, mask_private=False, check_tld=True):
        self.exclude_private = exclude_private
        self.mask_private = mask_private
        self.check_tld = check_tld
        self.values: dict[str, Counter] = {kind: Counter() for kind in IOC_TYPES}
        self.sources: dict[str, dict[str, set]] = {
            kind: defaultdict(set) for kind in IOC_TYPES
        }

    def add(self, kind: str, value: str, source: str | None = None) -> None:
        if not value:
            return
        if kind == "ipv4":
            value = value.strip()
            if not is_valid_ipv4(value):
                return
            if self.exclude_private and is_non_public_ipv4(value):
                return
            if self.mask_private and is_non_public_ipv4(value):
                value = mask_ipv4(value)
        elif kind == "domain":
            value = value.strip().rstrip(".").lower()
            if not is_valid_domain(value, check_tld=self.check_tld):
                return
        elif kind == "email":
            value = value.strip().lower()
        elif kind in HASH_RES:
            value = value.strip().lower()
        elif kind == "url":
            value = clean_url(value)
            if not value:
                return
        self.values[kind][value] += 1
        if source:
            self.sources[kind][value].add(source)

    def results(self, *, defanged=False, min_count=1) -> dict:
        report = {}
        for kind in IOC_TYPES:
            rows = []
            for value, count in self.values[kind].most_common():
                if count < min_count:
                    continue
                rows.append(
                    {
                        "value": defang(value, kind) if defanged else value,
                        "count": count,
                        "files": sorted(self.sources[kind].get(value, ())),
                    }
                )
            report[kind] = rows
        return report


def scan_text(text: str, collector: IocCollector, source: str | None = None) -> None:
    """텍스트 한 덩어리에서 IOC를 뽑아 수집기에 넣는다."""
    blanked = list(text)

    def blank(start: int, end: int) -> None:
        for index in range(start, end):
            blanked[index] = " "

    # 1) URL과 그 호스트
    for match in URL_RE.finditer(text):
        url = clean_url(match.group(0))
        if not url:
            continue
        collector.add("url", url, source)
        try:
            host = urlsplit(url).hostname
        except ValueError:
            host = None
        if host:
            if is_valid_ipv4(host):
                collector.add("ipv4", host, source)
            elif is_valid_domain(host, check_tld=collector.check_tld):
                collector.add("domain", host, source)
        blank(match.start(), match.start() + len(match.group(0)))

    # 2) 이메일과 그 도메인
    for match in EMAIL_RE.finditer(text):
        email = match.group(0)
        collector.add("email", email, source)
        domain = email.rsplit("@", 1)[-1]
        if is_valid_domain(domain, check_tld=collector.check_tld):
            collector.add("domain", domain, source)
        blank(match.start(), match.end())

    # 3) 해시는 원문에서 찾는다(URL 경로 안의 해시도 포함).
    for kind, pattern in HASH_RES.items():
        for match in pattern.finditer(text):
            collector.add(kind, match.group(0), source)

    # 4) URL·이메일을 지운 자리에서 IPv4와 도메인
    remainder = "".join(blanked)
    for match in IPV4_RE.finditer(remainder):
        collector.add("ipv4", match.group(0), source)
    for match in DOMAIN_RE.finditer(remainder):
        collector.add("domain", match.group(0), source)


def looks_binary(path: Path) -> bool:
    try:
        with open(path, "rb") as handle:
            chunk = handle.read(BINARY_PROBE)
    except OSError:
        return True
    return b"\x00" in chunk


def iter_scan_targets(paths, *, exclude=()):
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            for candidate in sorted(path.rglob("*")):
                if not candidate.is_file() or candidate.is_symlink():
                    continue
                if any(
                    fnmatch.fnmatch(candidate.name, pattern)
                    or fnmatch.fnmatch(candidate.as_posix(), pattern)
                    for pattern in exclude
                ):
                    continue
                yield candidate
        elif path.is_file():
            yield path
        else:
            print(f"건너뜀: {path} (파일/디렉터리가 아님)", file=sys.stderr)


def scan_paths(
    paths,
    *,
    types=DEFAULT_TYPES,
    exclude=(),
    exclude_private=False,
    mask_private=False,
    defang_output=False,
    min_count=1,
    max_file_bytes=100 * 1024 * 1024,
    check_tld=True,
) -> dict:
    collector = IocCollector(
        exclude_private=exclude_private,
        mask_private=mask_private,
        check_tld=check_tld,
    )
    unknown = [kind for kind in types if kind not in IOC_TYPES]
    if unknown:
        raise ValueError(f"지원하지 않는 IOC 유형: {', '.join(unknown)}")

    scanned, skipped, total_bytes = [], [], 0
    for path in iter_scan_targets(paths, exclude=exclude):
        try:
            size = path.stat().st_size
        except OSError:
            skipped.append({"path": str(path), "reason": "stat 실패"})
            continue
        if size > max_file_bytes:
            skipped.append({"path": str(path), "reason": f"파일 크기 초과 ({size} bytes)"})
            continue
        if looks_binary(path):
            skipped.append({"path": str(path), "reason": "바이너리로 보임"})
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            skipped.append({"path": str(path), "reason": f"읽기 실패: {exc}"})
            continue
        scan_text(text, collector, str(path))
        scanned.append({"path": str(path), "bytes": size})
        total_bytes += size

    indicators = collector.results(defanged=defang_output, min_count=min_count)
    for kind in indicators:
        if kind not in types:
            indicators[kind] = []
    indicators = {kind: indicators.get(kind, []) for kind in types}
    return {
        "schema": SCHEMA,
        "tool": "forenzer_dfir.ioc_scanner",
        "generated_at": iso_utc(datetime.now(timezone.utc)),
        "types": list(types),
        "options": {
            "exclude_private": bool(exclude_private),
            "mask_private": bool(mask_private),
            "defanged": bool(defang_output),
            "min_count": min_count,
        },
        "summary": {
            "scanned_files": len(scanned),
            "scanned_bytes": total_bytes,
            "skipped_files": len(skipped),
            "indicator_total": sum(len(rows) for rows in indicators.values()),
            "by_type": {kind: len(rows) for kind, rows in indicators.items()},
        },
        "scanned_files": scanned,
        "skipped_files": skipped,
        "indicators": indicators,
    }


# --------------------------------------------------------------------------
# 리포트
# --------------------------------------------------------------------------


def to_markdown(report: dict) -> str:
    summary = report["summary"]
    lines = [
        "# IOC 스캔 결과",
        "",
        f"- 생성: {report['generated_at']}",
        f"- 스캔 파일: {summary['scanned_files']}개"
        f" ({summary['scanned_bytes']:,} bytes), 건너뜀: {summary['skipped_files']}개",
        f"- 지표 합계: {summary['indicator_total']}개"
        f" (중복 제거 후)",
        "",
        "## 유형별 개수",
        "",
        "| 유형 | 개수 |",
        "| --- | --- |",
    ]
    for kind in report["types"]:
        lines.append(f"| {kind} | {summary['by_type'].get(kind, 0)} |")

    labels = {
        "ipv4": "IPv4",
        "domain": "도메인",
        "url": "URL",
        "email": "이메일",
        "sha256": "SHA-256",
        "sha1": "SHA-1",
        "md5": "MD5",
    }
    for kind in report["types"]:
        rows = report["indicators"].get(kind) or []
        lines += ["", f"## {labels[kind]} ({len(rows)})", ""]
        if not rows:
            lines.append("_없음_")
            continue
        lines += ["| 값 | 횟수 | 출처 파일 |", "| --- | --- | --- |"]
        for row in rows[:50]:
            files = ", ".join(row.get("files") or []) or "-"
            lines.append(f"| `{row['value']}` | {row['count']} | {files} |")
        if len(rows) > 50:
            lines.append(f"| … 외 {len(rows) - 50}개 | | |")
    lines += [
        "",
        "## 해석할 때",
        "",
        "이 리포트는 로그에 등장한 문자열을 센 것이지 악성 여부를 판정한 것이 아니다.",
        "사내 IP·CDN 주소·문서 예제 도메인처럼 정상 트래픽에서도 흔히 나오므로,",
        "횟수와 출처 파일을 함께 보고 맥락에서 다시 확인해야 한다.",
        "",
    ]
    return "\n".join(lines)


def format_console(report: dict) -> str:
    summary = report["summary"]
    lines = [
        f"[ioc] 파일 {summary['scanned_files']}개 스캔, 지표 {summary['indicator_total']}개",
    ]
    for kind in report["types"]:
        rows = report["indicators"].get(kind) or []
        if not rows:
            continue
        lines.append(f"  {kind}: {len(rows)}개")
        for row in rows[:5]:
            lines.append(f"    - {row['value']} ({row['count']}회)")
        if len(rows) > 5:
            lines.append(f"    … 외 {len(rows) - 5}개")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m forenzer_dfir.ioc_scanner",
        description="로그/텍스트에서 IOC(IP·도메인·URL·이메일·해시) 추출·집계",
    )
    parser.add_argument("paths", nargs="+", help="스캔할 파일 또는 디렉터리")
    parser.add_argument(
        "--types",
        default=",".join(DEFAULT_TYPES),
        help=f"추출할 유형, 쉼표 구분 (기본: {','.join(DEFAULT_TYPES)})",
    )
    parser.add_argument(
        "--format", choices=["json", "markdown", "console"], default="console",
        help="출력 형식 (기본: console)",
    )
    parser.add_argument("-o", "--output", help="리포트 파일 경로")
    parser.add_argument("--json", action="store_true", help="--format json 과 같음")
    parser.add_argument(
        "--exclude-private",
        action="store_true",
        help="사설·예약 IP는 결과에서 제외",
    )
    parser.add_argument(
        "--mask-private",
        action="store_true",
        help="사설·예약 IP의 호스트 부분을 x로 마스킹 (예: 10.20.30.40 → 10.x.x.x)",
    )
    parser.add_argument(
        "--defang", action="store_true", help="결과 값을 hxxp/[.]/[at] 형태로 변환"
    )
    parser.add_argument(
        "--min-count", type=int, default=1, help="이 횟수 이상 등장한 값만 출력 (기본: 1)"
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="PATTERN",
        help="제외할 파일명 glob (여러 번 사용 가능)",
    )
    parser.add_argument(
        "--max-file-size",
        type=float,
        default=100,
        metavar="MB",
        help="이 크기를 넘는 파일은 건너뜀 (기본: 100MB)",
    )
    parser.add_argument(
        "--no-tld-check",
        action="store_true",
        help="도메인 TLD 검사를 끈다(오탐이 늘어나는 대신 놓침이 줄어든다)",
    )
    parser.add_argument(
        "--fail-on-ioc",
        action="store_true",
        help="지표가 하나라도 나오면 종료 코드 1",
    )
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.exclude_private and args.mask_private:
        parser.error("--exclude-private 와 --mask-private 는 함께 쓸 수 없습니다.")

    types = [item.strip().lower() for item in args.types.split(",") if item.strip()]
    fmt = "json" if args.json else args.format
    try:
        report = scan_paths(
            args.paths,
            types=types,
            exclude=args.exclude,
            exclude_private=args.exclude_private,
            mask_private=args.mask_private,
            defang_output=args.defang,
            min_count=max(1, args.min_count),
            max_file_bytes=int(args.max_file_size * 1024 * 1024),
            check_tld=not args.no_tld_check,
        )
        if fmt == "markdown":
            text = to_markdown(report)
        elif fmt == "json":
            text = json.dumps(report, ensure_ascii=False, indent=2)
        else:
            text = format_console(report)
        if args.output:
            ensure_parent(args.output).write_text(text + "\n", encoding="utf-8")
            print(format_console(report), file=sys.stderr)
            print(f"리포트 저장: {args.output}", file=sys.stderr)
        else:
            print(text)
        if args.fail_on_ioc and report["summary"]["indicator_total"] > 0:
            return 1
        return 0
    except (OSError, ValueError) as exc:
        print(f"오류: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

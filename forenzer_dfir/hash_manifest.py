"""파일 해시 매니페스트 생성·검증 도구.

증거 수집 직후의 "이 시점 파일 목록"을 해시와 함께 남겨 두고, 나중에 같은
디렉터리를 다시 훑어 추가·누락·변경을 가려내는 것이 목적이다. 매니페스트는
JSON 또는 CSV로 남길 수 있고, CSV는 엑셀로 열어 검토하기 좋다.

사용 예::

    python3 -m forenzer_dfir.hash_manifest create ./evidence \\
        --output manifest.json --algo sha256,md5

    python3 -m forenzer_dfir.hash_manifest verify manifest.json \\
        --root ./evidence --json

종료 코드: ``0`` 변경 없음, ``1`` 추가/누락/변경 있음, ``2`` 실행 오류.
"""

from __future__ import annotations

import argparse
import csv
import fnmatch
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from .common import ensure_parent, human_bytes, iso_utc

SCHEMA = "forenzer.hash_manifest/1"
VERIFY_SCHEMA = "forenzer.hash_manifest.verify/1"
SUPPORTED_ALGORITHMS = ("sha256", "sha1", "md5")
DEFAULT_ALGORITHMS = ("sha256",)
CHUNK_SIZE = 1024 * 1024
MTIME_TOLERANCE_SECONDS = 0.001
CSV_FIELDS = ["path", "size_bytes", "mtime_utc"] + list(SUPPORTED_ALGORITHMS)


# --------------------------------------------------------------------------
# 해시 계산
# --------------------------------------------------------------------------


def hash_file(path: str | Path, algorithms=DEFAULT_ALGORITHMS) -> dict[str, str]:
    """파일 하나를 한 번 읽으면서 여러 알고리즘 해시를 동시에 계산한다."""
    hashers = {}
    for name in algorithms:
        key = name.lower()
        if key not in SUPPORTED_ALGORITHMS:
            raise ValueError(f"지원하지 않는 해시 알고리즘: {name}")
        hashers[key] = hashlib.new(key, usedforsecurity=False)
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            for hasher in hashers.values():
                hasher.update(chunk)
    return {name: hasher.hexdigest() for name, hasher in hashers.items()}


# --------------------------------------------------------------------------
# 파일 탐색
# --------------------------------------------------------------------------


def is_excluded(relative_path: str, name: str, patterns) -> bool:
    """상대 경로 또는 파일명이 제외 패턴 중 하나에 걸리는지."""
    for pattern in patterns:
        candidate = pattern.strip()
        if not candidate:
            continue
        if fnmatch.fnmatch(relative_path, candidate) or fnmatch.fnmatch(name, candidate):
            return True
    return False


def iter_files(root: str | Path, *, exclude=(), follow_symlinks: bool = False):
    """디렉터리를 재귀 탐색해 ``(절대경로, 상대경로)`` 를 정렬된 순서로 낸다.

    심볼릭 링크는 기본적으로 건너뛴다. 링크를 따라가면 증거 디렉터리 밖의
    파일까지 매니페스트에 섞여 들어갈 수 있기 때문이다.
    """
    root_path = Path(root)
    if not root_path.is_dir():
        raise NotADirectoryError(f"디렉터리가 아닙니다: {root_path}")

    for dirpath, dirnames, filenames in os.walk(root_path, followlinks=follow_symlinks):
        current = Path(dirpath)
        kept_dirs = []
        for dirname in sorted(dirnames):
            rel = (current / dirname).relative_to(root_path).as_posix()
            if is_excluded(rel, dirname, exclude):
                continue
            if not follow_symlinks and (current / dirname).is_symlink():
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            full = current / filename
            rel = full.relative_to(root_path).as_posix()
            if is_excluded(rel, filename, exclude):
                continue
            if full.is_symlink() and not follow_symlinks:
                continue
            if not full.exists():
                # 깨진 심볼릭 링크 등은 목록에서 뺀다.
                continue
            yield full, rel


def build_entry(full_path: Path, relative_path: str, algorithms) -> dict:
    stat = full_path.stat()
    entry = {
        "path": relative_path,
        "size_bytes": stat.st_size,
        "mtime_utc": iso_utc(datetime.fromtimestamp(stat.st_mtime, timezone.utc)),
        "mtime_epoch": round(stat.st_mtime, 6),
    }
    entry.update(hash_file(full_path, algorithms))
    return entry


# --------------------------------------------------------------------------
# 매니페스트 생성
# --------------------------------------------------------------------------


def build_manifest(
    root: str | Path,
    *,
    algorithms=DEFAULT_ALGORITHMS,
    exclude=(),
    follow_symlinks: bool = False,
) -> dict:
    """디렉터리 전체의 매니페스트 딕셔너리를 만든다."""
    algorithms = [name.lower() for name in algorithms]
    entries = []
    total_bytes = 0
    for full, rel in iter_files(root, exclude=exclude, follow_symlinks=follow_symlinks):
        entry = build_entry(full, rel, algorithms)
        entries.append(entry)
        total_bytes += entry["size_bytes"]
    return {
        "schema": SCHEMA,
        "tool": "forenzer_dfir.hash_manifest",
        "generated_at": iso_utc(datetime.now(timezone.utc)),
        "root": str(root),
        "algorithms": algorithms,
        "exclude": list(exclude),
        "follow_symlinks": bool(follow_symlinks),
        "file_count": len(entries),
        "total_bytes": total_bytes,
        "entries": entries,
    }


def manifest_to_csv_rows(manifest: dict):
    algorithms = manifest.get("algorithms") or list(DEFAULT_ALGORITHMS)
    for entry in manifest["entries"]:
        row = {
            "path": entry["path"],
            "size_bytes": entry["size_bytes"],
            "mtime_utc": entry.get("mtime_utc", ""),
        }
        for name in SUPPORTED_ALGORITHMS:
            if name in algorithms:
                row[name] = entry.get(name, "")
        yield row


def write_manifest(manifest: dict, path: str | Path, fmt: str = "json") -> Path:
    target = ensure_parent(path)
    fmt = fmt.lower()
    if fmt == "json":
        target.write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
    elif fmt == "csv":
        algorithms = manifest.get("algorithms") or list(DEFAULT_ALGORITHMS)
        fields = ["path", "size_bytes", "mtime_utc"] + [
            name for name in SUPPORTED_ALGORITHMS if name in algorithms
        ]
        # newline="" 는 csv 모듈이 직접 개행을 다루게 하기 위해 필요하다.
        with open(target, "w", encoding="utf-8-sig", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
            writer.writeheader()
            for row in manifest_to_csv_rows(manifest):
                writer.writerow(row)
    else:
        raise ValueError(f"출력 형식은 json 또는 csv만 지원합니다: {fmt}")
    return target


def load_manifest(path: str | Path, fmt: str = "auto") -> dict:
    """JSON/CSV 매니페스트를 읽어 공통 구조로 돌려준다."""
    source = Path(path)
    if not source.is_file():
        raise FileNotFoundError(f"매니페스트 파일이 없습니다: {source}")
    fmt = (fmt or "auto").lower()
    if fmt == "auto":
        fmt = "csv" if source.suffix.lower() == ".csv" else "json"

    if fmt == "json":
        data = json.loads(source.read_text(encoding="utf-8"))
        if isinstance(data, list):
            raise ValueError("JSON 매니페스트는 entries를 가진 객체여야 합니다.")
        algorithms = data.get("algorithms") or [
            name for name in SUPPORTED_ALGORITHMS if name in (data.get("entries") or [{}])[0]
        ]
        data.setdefault("algorithms", algorithms)
        data.setdefault("entries", [])
        data.setdefault("exclude", [])
        return data

    if fmt == "csv":
        with open(source, "r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            fields = [name.strip() for name in (reader.fieldnames or [])]
            algorithms = [name for name in SUPPORTED_ALGORITHMS if name in fields]
            entries = []
            for row in reader:
                if not row.get("path"):
                    continue
                entry = {
                    "path": row["path"],
                    "size_bytes": int(row.get("size_bytes") or 0),
                    "mtime_utc": row.get("mtime_utc", ""),
                }
                if row.get("mtime_utc"):
                    entry["mtime_epoch"] = _epoch_from_utc(row["mtime_utc"])
                for name in algorithms:
                    if row.get(name):
                        entry[name] = row[name].strip().lower()
                entries.append(entry)
        return {
            "schema": SCHEMA,
            "tool": "forenzer_dfir.hash_manifest",
            "generated_at": "",
            "root": "",
            "algorithms": algorithms,
            "exclude": [],
            "file_count": len(entries),
            "total_bytes": sum(entry["size_bytes"] for entry in entries),
            "entries": entries,
        }

    raise ValueError(f"매니페스트 형식은 json 또는 csv만 지원합니다: {fmt}")


def _epoch_from_utc(text: str) -> float | None:
    try:
        moment = datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return moment.timestamp()


# --------------------------------------------------------------------------
# 매니페스트 검증
# --------------------------------------------------------------------------


def verify_manifest(
    manifest: dict,
    *,
    root: str | Path | None = None,
    algorithms=None,
    exclude=None,
    follow_symlinks=None,
) -> dict:
    """현재 디렉터리 상태를 매니페스트와 비교한다."""
    base = Path(root) if root is not None else Path(manifest.get("root") or "")
    if not str(base) or not base.is_dir():
        raise NotADirectoryError(
            "비교할 디렉터리를 찾지 못했습니다: "
            f"{str(manifest.get('root') or '')!r}. "
            "CSV 매니페스트에는 root 정보가 없으므로 --root 로 지정하세요."
        )

    manifest_algos = [name.lower() for name in (manifest.get("algorithms") or DEFAULT_ALGORITHMS)]
    if algorithms:
        requested = [name.lower() for name in algorithms]
        missing = [name for name in requested if name not in manifest_algos]
        if missing:
            raise ValueError(
                "매니페스트에 없는 알고리즘입니다: " + ", ".join(missing)
                + f" (매니페스트: {', '.join(manifest_algos)})"
            )
        algos = requested
    else:
        algos = manifest_algos

    if exclude is None:
        exclude = manifest.get("exclude") or []
    if follow_symlinks is None:
        follow_symlinks = bool(manifest.get("follow_symlinks", False))

    expected = {entry["path"]: entry for entry in manifest.get("entries", [])}
    added, missing, modified, metadata_changed = [], [], [], []
    unchanged = 0
    seen = set()

    for full, rel in iter_files(base, exclude=exclude, follow_symlinks=follow_symlinks):
        seen.add(rel)
        if rel not in expected:
            added.append(rel)
            continue
        entry = expected[rel]
        actual = build_entry(full, rel, algos)
        changes = {}
        for name in algos:
            if name in entry and entry[name].lower() != actual[name]:
                changes[name] = {"expected": entry[name].lower(), "actual": actual[name]}
        if "size_bytes" in entry and entry["size_bytes"] != actual["size_bytes"]:
            changes["size_bytes"] = {
                "expected": entry["size_bytes"],
                "actual": actual["size_bytes"],
            }
        if changes:
            modified.append({"path": rel, "changes": changes})
            continue
        expected_epoch = entry.get("mtime_epoch")
        if expected_epoch is None and entry.get("mtime_utc"):
            expected_epoch = _epoch_from_utc(entry["mtime_utc"])
        if (
            expected_epoch is not None
            and abs(expected_epoch - actual["mtime_epoch"]) > MTIME_TOLERANCE_SECONDS
        ):
            metadata_changed.append(
                {
                    "path": rel,
                    "expected_mtime_utc": entry.get("mtime_utc", ""),
                    "actual_mtime_utc": actual["mtime_utc"],
                }
            )
        else:
            unchanged += 1

    missing = sorted(path for path in expected if path not in seen)
    added.sort()
    modified.sort(key=lambda item: item["path"])

    return {
        "schema": VERIFY_SCHEMA,
        "verified_at": iso_utc(datetime.now(timezone.utc)),
        "root": str(base),
        "manifest_generated_at": manifest.get("generated_at", ""),
        "algorithms": algos,
        "summary": {
            "expected": len(expected),
            "found": len(seen),
            "unchanged": unchanged,
            "added": len(added),
            "missing": len(missing),
            "modified": len(modified),
            "metadata_changed": len(metadata_changed),
        },
        "added": added,
        "missing": missing,
        "modified": modified,
        "metadata_changed": metadata_changed,
    }


def verify_exit_code(result: dict) -> int:
    summary = result["summary"]
    return 0 if not (summary["added"] or summary["missing"] or summary["modified"]) else 1


def format_verify_report(result: dict) -> str:
    summary = result["summary"]
    lines = [
        f"[verify] {result['root']}",
        f"  매니페스트 생성: {result['manifest_generated_at'] or '알 수 없음'}",
        f"  기대 {summary['expected']}개 / 현재 {summary['found']}개"
        f" / 변경 없음 {summary['unchanged']}개",
    ]
    if not (summary["added"] or summary["missing"] or summary["modified"]):
        if summary["metadata_changed"]:
            lines.append("  결과: 내용 변경 없음 (수정 시각만 다름)")
        else:
            lines.append("  결과: 변경 없음 (무결성 유지)")
    if summary["modified"]:
        lines.append(f"  내용 변경 {summary['modified']}건")
        for item in result["modified"]:
            detail = ", ".join(
                f"{field} {'→'.join(str(value) for value in (change['expected'], change['actual']))}"
                if isinstance(change, dict) and "expected" in change
                else field
                for field, change in item["changes"].items()
            )
            lines.append(f"    - {item['path']} ({detail})")
    if summary["missing"]:
        lines.append(f"  누락 {summary['missing']}건")
        for path in result["missing"]:
            lines.append(f"    - {path}")
    if summary["added"]:
        lines.append(f"  추가 {summary['added']}건")
        for path in result["added"]:
            lines.append(f"    + {path}")
    if summary["metadata_changed"]:
        lines.append(f"  시각만 변경(내용 동일) {summary['metadata_changed']}건")
        for item in result["metadata_changed"]:
            lines.append(
                f"    ~ {item['path']} ({item['expected_mtime_utc']} → {item['actual_mtime_utc']})"
            )
    return "\n".join(lines)


def format_manifest_summary(manifest: dict, path: str) -> str:
    return (
        f"[create] {path}\n"
        f"  파일 {manifest['file_count']}개, 합계 {human_bytes(manifest['total_bytes'])}\n"
        f"  알고리즘: {', '.join(manifest['algorithms'])}"
    )


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def _split_csv(value: str | None, default=()) -> list[str]:
    if not value:
        return list(default)
    return [item.strip() for item in value.split(",") if item.strip()]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m forenzer_dfir.hash_manifest",
        description="디렉터리 해시 매니페스트 생성/검증 (SHA-256, SHA-1, MD5)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    create = sub.add_parser("create", help="매니페스트 생성")
    create.add_argument("directory", help="대상 디렉터리")
    create.add_argument("-o", "--output", help="출력 파일 (기본: 표준출력)")
    create.add_argument(
        "--format", choices=["json", "csv"], default="json", help="출력 형식 (기본: json)"
    )
    create.add_argument(
        "--algo",
        default="sha256",
        help=f"해시 알고리즘, 쉼표 구분 (지원: {', '.join(SUPPORTED_ALGORITHMS)})",
    )
    create.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="PATTERN",
        help="제외할 경로/파일명 glob (여러 번 사용 가능, 예: '*.tmp')",
    )
    create.add_argument(
        "--follow-symlinks",
        action="store_true",
        help="심볼릭 링크를 따라간다 (기본: 건너뜀)",
    )

    verify = sub.add_parser("verify", help="매니페스트와 현재 상태 비교")
    verify.add_argument("manifest", help="매니페스트 파일 (.json 또는 .csv)")
    verify.add_argument("--root", help="비교할 디렉터리 (기본: 매니페스트의 root)")
    verify.add_argument(
        "--format", choices=["auto", "json", "csv"], default="auto", help="매니페스트 형식"
    )
    verify.add_argument("--algo", help="비교할 알고리즘 (기본: 매니페스트 기준)")
    verify.add_argument(
        "--exclude",
        action="append",
        default=None,
        metavar="PATTERN",
        help="제외 패턴 (기본: 매니페스트에 기록된 값)",
    )
    verify.add_argument("--json", action="store_true", help="결과를 JSON으로 출력")
    verify.add_argument("-o", "--output", help="결과를 파일로 저장")
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "create":
            algorithms = _split_csv(args.algo, DEFAULT_ALGORITHMS)
            manifest = build_manifest(
                args.directory,
                algorithms=algorithms,
                exclude=args.exclude,
                follow_symlinks=args.follow_symlinks,
            )
            if args.output:
                target = write_manifest(manifest, args.output, args.format)
                print(format_manifest_summary(manifest, str(target)), file=sys.stderr)
            else:
                if args.format == "csv":
                    writer = csv.DictWriter(
                        sys.stdout,
                        fieldnames=["path", "size_bytes", "mtime_utc"]
                        + [name for name in SUPPORTED_ALGORITHMS if name in algorithms],
                        extrasaction="ignore",
                    )
                    writer.writeheader()
                    for row in manifest_to_csv_rows(manifest):
                        writer.writerow(row)
                else:
                    json.dump(manifest, sys.stdout, ensure_ascii=False, indent=2)
                    sys.stdout.write("\n")
                print(format_manifest_summary(manifest, "<stdout>"), file=sys.stderr)
            return 0

        manifest = load_manifest(args.manifest, args.format)
        result = verify_manifest(
            manifest,
            root=args.root,
            algorithms=_split_csv(args.algo) or None,
            exclude=args.exclude,
        )
        text = (
            json.dumps(result, ensure_ascii=False, indent=2)
            if args.json
            else format_verify_report(result)
        )
        if args.output:
            target = ensure_parent(args.output)
            target.write_text(text + "\n", encoding="utf-8")
            print(text, file=sys.stderr)
        else:
            print(text)
        return verify_exit_code(result)
    except (OSError, ValueError) as exc:
        print(f"오류: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

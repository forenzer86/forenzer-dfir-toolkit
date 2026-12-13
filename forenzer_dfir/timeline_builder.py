"""파일시스템 타임라인 생성·필터 도구.

증거 디렉터리의 mtime/ctime/atime을 한 축으로 세워 시간순 타임라인을 만든다.
"언제 무엇이 몰려서 바뀌었나"를 눈으로 잡는 것이 목적이라, 특정 시간 창
필터와 짧은 시간에 이벤트가 몰린 구간(burst) 탐지를 함께 제공한다.

사용 예::

    python3 -m forenzer_dfir.timeline_builder build ./evidence \\
        --output timeline.csv

    python3 -m forenzer_dfir.timeline_builder build ./evidence --axis mtime \\
        --start "2026-12-01 00:00" --end "2026-12-02 00:00" \\
        --only-night --burst-window 300 --burst-min-count 5 --format json

ctime은 POSIX에서 "inode 변경 시각"이라 파일명·권한·소유자가 바뀔 때도
갱신된다. mtime과 ctime이 크게 벌어져 있으면 "내용은 그대로인데 메타데이터가
바뀐 파일"로 의심해 볼 수 있다 — 이 도구가 그 차이를 지우지 않고 남긴다.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from .common import ensure_parent, iso_local, iso_utc, parse_datetime
from .hash_manifest import iter_files

AXES = ("mtime", "ctime", "atime", "birth")
CSV_FIELDS = [
    "timestamp_utc",
    "timestamp_local",
    "path",
    "axis",
    "size_bytes",
    "extension",
    "mtime_utc",
    "ctime_utc",
    "atime_utc",
    "night",
    "burst_id",
]


def _stat_time(stat, axis: str) -> float | None:
    if axis == "mtime":
        return stat.st_mtime
    if axis == "ctime":
        return stat.st_ctime
    if axis == "atime":
        return stat.st_atime
    if axis == "birth":
        value = getattr(stat, "st_birthtime", None)
        return float(value) if value is not None else None
    raise ValueError(f"지원하지 않는 시간 축: {axis}")


def collect_events(
    root: str | Path,
    *,
    axis: str = "mtime",
    exclude=(),
    follow_symlinks: bool = False,
) -> list[dict]:
    """디렉터리의 파일들을 시간 축 기준으로 모아 정렬해 돌려준다."""
    if axis not in AXES:
        raise ValueError(f"시간 축은 {', '.join(AXES)} 중 하나여야 합니다: {axis}")

    events = []
    skipped_no_birthtime = 0
    for full, rel in iter_files(root, exclude=exclude, follow_symlinks=follow_symlinks):
        stat = full.stat()
        epoch = _stat_time(stat, axis)
        if epoch is None:
            skipped_no_birthtime += 1
            continue
        moment = datetime.fromtimestamp(epoch, timezone.utc)
        local_hour = moment.astimezone().hour
        events.append(
            {
                "path": rel,
                "axis": axis,
                "ts_epoch": round(epoch, 6),
                "time_utc": iso_utc(moment),
                "time_local": iso_local(moment),
                "local_hour": local_hour,
                "size_bytes": stat.st_size,
                "extension": Path(rel).suffix.lower(),
                "mode": oct(stat.st_mode & 0o777),
                "mtime_utc": iso_utc(datetime.fromtimestamp(stat.st_mtime, timezone.utc)),
                "ctime_utc": iso_utc(datetime.fromtimestamp(stat.st_ctime, timezone.utc)),
                "atime_utc": iso_utc(datetime.fromtimestamp(stat.st_atime, timezone.utc)),
                "night": None,
                "burst_id": None,
            }
        )
    events.sort(key=lambda item: (item["ts_epoch"], item["path"]))
    if skipped_no_birthtime:
        print(
            f"참고: birth 시각을 제공하지 않는 파일 {skipped_no_birthtime}개를 건너뛰었습니다.",
            file=sys.stderr,
        )
    return events


def parse_night_window(text: str) -> tuple[int, int]:
    """``22:00-06:00`` → (22, 6). 자정을 넘는 구간을 허용한다."""
    try:
        start_text, end_text = text.split("-", 1)
        start = int(start_text.split(":")[0])
        end = int(end_text.split(":")[0])
    except (ValueError, IndexError) as exc:
        raise ValueError(f"야간 구간 형식은 HH:MM-HH:MM 입니다: {text!r}") from exc
    if not (0 <= start <= 23 and 0 <= end <= 24):
        raise ValueError(f"시(hour) 범위를 벗어났습니다: {text!r}")
    return start, end


def in_night_window(hour: int, window: tuple[int, int]) -> bool:
    start, end = window
    if start == end:
        return False
    if start < end:
        return start <= hour < end
    # 자정을 넘는 구간 (예: 22시~6시)
    return hour >= start or hour < end


def filter_events(
    events: list[dict],
    *,
    start=None,
    end=None,
    only_night: bool = False,
    night_window: tuple[int, int] = (22, 6),
    extensions=None,
) -> list[dict]:
    """시간 창, 야간 여부, 확장자로 이벤트를 걸러낸다."""
    start_epoch = start.timestamp() if isinstance(start, datetime) else start
    end_epoch = end.timestamp() if isinstance(end, datetime) else end
    suffix_filter = None
    if extensions:
        suffix_filter = {
            (item if item.startswith(".") else f".{item}").lower() for item in extensions
        }

    selected = []
    for event in events:
        if start_epoch is not None and event["ts_epoch"] < start_epoch:
            continue
        if end_epoch is not None and event["ts_epoch"] >= end_epoch:
            continue
        is_night = in_night_window(event["local_hour"], night_window)
        event["night"] = is_night
        if only_night and not is_night:
            continue
        if suffix_filter is not None and event["extension"] not in suffix_filter:
            continue
        selected.append(event)
    return selected


def detect_bursts(
    events: list[dict],
    *,
    window_seconds: float = 300,
    min_count: int = 5,
) -> list[dict]:
    """연속 간격이 ``window_seconds`` 이하인 이벤트를 묶어 대량 변경 구간을 찾는다.

    정렬된 이벤트 목록을 받아, 앞 이벤트와의 간격이 기준 이하이면 같은 묶음으로
    본다. 묶음 크기가 ``min_count`` 이상이면 burst로 인정하고 ``burst_id`` 를
    이벤트에 붙인다(``B1``, ``B2`` ...).
    """
    if window_seconds <= 0:
        raise ValueError("burst-window는 0보다 커야 합니다.")
    if min_count < 2:
        raise ValueError("burst-min-count는 2 이상이어야 합니다.")

    ordered = sorted(events, key=lambda item: (item["ts_epoch"], item["path"]))
    clusters: list[list[dict]] = []
    for event in ordered:
        if clusters and event["ts_epoch"] - clusters[-1][-1]["ts_epoch"] <= window_seconds:
            clusters[-1].append(event)
        else:
            clusters.append([event])

    bursts = []
    for cluster in clusters:
        if len(cluster) < min_count:
            continue
        burst_id = f"B{len(bursts) + 1}"
        for event in cluster:
            event["burst_id"] = burst_id
        bursts.append(
            {
                "burst_id": burst_id,
                "start_utc": iso_utc(cluster[0]["ts_epoch"]),
                "end_utc": iso_utc(cluster[-1]["ts_epoch"]),
                "start_local": cluster[0]["time_local"],
                "end_local": cluster[-1]["time_local"],
                "count": len(cluster),
                "span_seconds": round(cluster[-1]["ts_epoch"] - cluster[0]["ts_epoch"], 3),
                "paths": [event["path"] for event in cluster],
            }
        )
    return bursts


def summarize(events: list[dict], bursts: list[dict]) -> dict:
    by_day: dict[str, int] = {}
    by_hour: dict[str, int] = {}
    by_extension: dict[str, int] = {}
    night_count = 0
    for event in events:
        day = event["time_local"][:10]
        by_day[day] = by_day.get(day, 0) + 1
        hour_key = event["time_local"][:13]
        by_hour[hour_key] = by_hour.get(hour_key, 0) + 1
        ext = event["extension"] or "(없음)"
        by_extension[ext] = by_extension.get(ext, 0) + 1
        if event.get("night"):
            night_count += 1
    top_extensions = sorted(by_extension.items(), key=lambda item: (-item[1], item[0]))[:10]
    return {
        "event_count": len(events),
        "night_events": night_count,
        "burst_count": len(bursts),
        "first_event_utc": events[0]["time_utc"] if events else "",
        "last_event_utc": events[-1]["time_utc"] if events else "",
        "by_day": dict(sorted(by_day.items())),
        "busiest_hours": dict(
            sorted(by_hour.items(), key=lambda item: (-item[1], item[0]))[:10]
        ),
        "top_extensions": [{"extension": ext, "count": count} for ext, count in top_extensions],
        "bursts": bursts,
    }


def _csv_row(event: dict) -> dict:
    """CSV 헤더 이름(timestamp_*)에 맞춘 출력 행."""
    night = event.get("night")
    return {
        "timestamp_utc": event["time_utc"],
        "timestamp_local": event["time_local"],
        "path": event["path"],
        "axis": event["axis"],
        "size_bytes": event["size_bytes"],
        "extension": event["extension"],
        "mtime_utc": event["mtime_utc"],
        "ctime_utc": event["ctime_utc"],
        "atime_utc": event["atime_utc"],
        "night": "" if night is None else night,
        "burst_id": event.get("burst_id") or "",
    }


def write_timeline(events: list[dict], path: str | Path | None, fmt: str = "csv") -> str:
    """타임라인을 파일(또는 표준출력용 문자열)로 직렬화한다."""
    fmt = fmt.lower()
    if fmt == "json":
        payload = json.dumps(events, ensure_ascii=False, indent=2) + "\n"
        if path:
            ensure_parent(path).write_text(payload, encoding="utf-8")
        return payload
    if fmt == "csv":
        if path:
            target = ensure_parent(path)
            with open(target, "w", encoding="utf-8-sig", newline="") as handle:
                writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS, extrasaction="ignore")
                writer.writeheader()
                for event in events:
                    writer.writerow(_csv_row(event))
            return ""
        from io import StringIO

        buffer = StringIO()
        writer = csv.DictWriter(buffer, fieldnames=CSV_FIELDS, extrasaction="ignore")
        writer.writeheader()
        for event in events:
            writer.writerow(_csv_row(event))
        return buffer.getvalue()
    raise ValueError(f"출력 형식은 csv 또는 json만 지원합니다: {fmt}")


def format_summary(summary: dict, *, night_window=None) -> str:
    lines = [
        f"[timeline] 이벤트 {summary['event_count']}건"
        f" ({summary['first_event_utc']} ~ {summary['last_event_utc']})",
        f"  야간 이벤트 {summary['night_events']}건, 대량 변경 구간 {summary['burst_count']}개",
    ]
    for burst in summary["bursts"]:
        lines.append(
            f"  - {burst['burst_id']}: {burst['start_local']} ~ {burst['end_local']}"
            f" / {burst['count']}건 / {burst['span_seconds']:.0f}초"
        )
    if summary["by_day"]:
        days = ", ".join(f"{day}({count})" for day, count in summary["by_day"].items())
        lines.append(f"  날짜별: {days}")
    if summary["top_extensions"]:
        exts = ", ".join(
            f"{item['extension']}({item['count']})" for item in summary["top_extensions"]
        )
        lines.append(f"  확장자: {exts}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m forenzer_dfir.timeline_builder",
        description="파일시스템 타임스탬프 타임라인 생성/필터",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("build", help="타임라인 생성")
    build.add_argument("directory", help="대상 디렉터리")
    build.add_argument("-o", "--output", help="출력 파일 (기본: 표준출력)")
    build.add_argument("--format", choices=["csv", "json"], default="csv", help="출력 형식")
    build.add_argument(
        "--axis", choices=list(AXES), default="mtime", help="시간 축 (기본: mtime)"
    )
    build.add_argument("--start", help="시작 시각 (포함). 예: '2026-12-01 00:00'")
    build.add_argument("--end", help="끝 시각 (미포함)")
    build.add_argument(
        "--assume-tz",
        default=None,
        help="시간대 없는 시각의 기본 시간대 (예: UTC, +09:00). 기본: 로컬",
    )
    build.add_argument(
        "--night",
        default="22:00-06:00",
        help="야간 구간 정의 (기본: 22:00-06:00)",
    )
    build.add_argument("--only-night", action="store_true", help="야간 이벤트만 출력")
    build.add_argument(
        "--ext", help="확장자 필터, 쉼표 구분 (예: .log,.csv 또는 log,csv)"
    )
    build.add_argument(
        "--burst-window",
        type=float,
        default=300,
        help="대량 변경 판정 시 연속 간격 기준(초, 기본: 300)",
    )
    build.add_argument(
        "--burst-min-count",
        type=int,
        default=5,
        help="burst로 인정할 최소 이벤트 수 (기본: 5)",
    )
    build.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="PATTERN",
        help="제외할 경로/파일명 glob (여러 번 사용 가능)",
    )
    build.add_argument(
        "--follow-symlinks", action="store_true", help="심볼릭 링크를 따라간다"
    )
    build.add_argument("--summary-json", help="요약을 JSON 파일로 저장")
    build.add_argument("--quiet", action="store_true", help="요약을 표준오류로 내보내지 않는다")
    return parser


def _parse_tz(text: str | None) -> timezone | None:
    if not text:
        return None
    from datetime import timedelta

    value = text.strip().upper()
    if value in ("UTC", "Z", "GMT"):
        return timezone.utc
    if value.startswith(("+", "-")):
        sign = -1 if value[0] == "-" else 1
        body = value[1:]
        hours, _, minutes = body.partition(":")
        return timezone(sign * timedelta(hours=int(hours), minutes=int(minutes or 0)))
    raise ValueError(f"시간대 표기를 해석할 수 없습니다: {text!r} (예: UTC, +09:00)")


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        assume_tz = _parse_tz(args.assume_tz)
        night_window = parse_night_window(args.night)
        start = parse_datetime(args.start, assume_tz) if args.start else None
        end = parse_datetime(args.end, assume_tz) if args.end else None

        events = collect_events(
            args.directory,
            axis=args.axis,
            exclude=args.exclude,
            follow_symlinks=args.follow_symlinks,
        )
        events = filter_events(
            events,
            start=start,
            end=end,
            only_night=args.only_night,
            night_window=night_window,
            extensions=[item.strip() for item in args.ext.split(",")] if args.ext else None,
        )
        bursts = detect_bursts(
            events,
            window_seconds=args.burst_window,
            min_count=args.burst_min_count,
        )
        summary = summarize(events, bursts)

        if args.output:
            write_timeline(events, args.output, args.format)
        else:
            sys.stdout.write(write_timeline(events, None, args.format))
        if args.summary_json:
            target = ensure_parent(args.summary_json)
            target.write_text(
                json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
            )
        if not args.quiet:
            print(format_summary(summary), file=sys.stderr)
        return 0
    except (OSError, ValueError) as exc:
        print(f"오류: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

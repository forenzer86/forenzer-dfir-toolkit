"""Report empty time windows in exported log-ingestion acknowledgements."""
import argparse
import csv
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import sys

STAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)
SOURCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")


def parse_time(value):
    if STAMP.fullmatch(value) is None or value.endswith("-00:00"):
        raise ValueError("시간은 UTC 또는 명시적 오프셋이 필요합니다.")
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(value).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise ValueError("달력, 시계 또는 UTC 범위를 벗어난 시각입니다.") from None


def zulu(dt):
    return dt.isoformat().replace("+00:00", "Z")


def inspect(stream, sources, start, end, minutes):
    if not sources or len(sources) > 512 or len(set(sources)) != len(sources):
        raise ValueError("중복 없이 수집원 1~512개가 필요합니다.")
    if not all(SOURCE.fullmatch(s) for s in sources):
        raise ValueError("수집원은 영숫자로 시작하는 영문·숫자·._- 1~64자 ID여야 합니다.")
    if not 1 <= minutes <= 1440:
        raise ValueError("구간 길이는 1~1440분이어야 합니다.")
    interval = timedelta(minutes=minutes)
    duration = end - start
    if not timedelta(0) < duration <= timedelta(days=366) or duration % interval:
        raise ValueError("기간은 366일 이하의 양수이며 구간 길이의 정수배여야 합니다.")
    windows = duration // interval
    if windows * len(sources) > 1_000_000:
        raise ValueError("예상 구간이 100만 개를 넘습니다. 기간 또는 수집원을 나눠 실행하세요.")

    bins = {s: set() for s in sorted(sources)}
    counts = {"rows": 0, "accepted": 0, "unknown_source": 0, "outside": 0}
    reader = csv.reader(stream, strict=True)
    try:
        header = next(reader, [])
        if sorted(header) != ["ack_at", "source_id"]:
            raise ValueError("CSV 열은 source_id,ack_at 두 개여야 합니다.")
        source_index = header.index("source_id")
        time_index = header.index("ack_at")
        for row in reader:
            if len(row) != 2 or SOURCE.fullmatch(row[source_index]) is None:
                raise ValueError("CSV {}행: 잘못된 행 또는 수집원 ID입니다.".format(reader.line_num))
            try:
                when = parse_time(row[time_index])
            except ValueError as exc:
                raise ValueError("CSV {}행: {}".format(reader.line_num, exc)) from None
            s = row[source_index]
            counts["rows"] += 1
            if s not in bins:
                counts["unknown_source"] += 1
            elif not start <= when < end:
                counts["outside"] += 1
            else:
                counts["accepted"] += 1
                bins[s].add((when - start) // interval)
    except csv.Error:
        raise ValueError("CSV {}행 부근: CSV 형식 오류입니다.".format(reader.line_num)) from None

    report = {
        "window": {"start": zulu(start), "end_exclusive": zulu(end), "interval_minutes": minutes},
        "input_counts": counts,
        "missing_windows": 0,
        "sources": [],
    }
    for s, present in bins.items():
        gaps = []
        previous = 0
        for occupied in sorted(present) + [windows]:
            if occupied > previous:
                gaps.append({
                    "start": zulu(start + previous * interval),
                    "end_exclusive": zulu(start + occupied * interval),
                    "windows": occupied - previous,
                })
            previous = occupied + 1
        missing = windows - len(present)
        report["sources"].append({
            "source_id": s, "expected": windows, "observed": len(present),
            "missing": missing, "gaps": gaps,
        })
        report["missing_windows"] += missing
    return report


def main(argv=None):
    p = argparse.ArgumentParser(description="수집기가 보관을 확인한 점검 신호의 빈 구간을 확인합니다.")
    p.add_argument("csv_path", type=Path, help="source_id,ack_at CSV (UTF-8)")
    p.add_argument("--source", action="append", required=True, help="예상 수집원 ID (반복 지정)")
    p.add_argument("--start", required=True, help="점검 시작 시각 포함")
    p.add_argument("--end", required=True, help="점검 종료 시각 제외")
    p.add_argument("--interval-minutes", type=int, required=True, help="점검 구간 길이(분)")
    args = p.parse_args(argv)
    try:
        start, end = parse_time(args.start), parse_time(args.end)
        with args.csv_path.open(encoding="utf-8-sig", newline="") as stream:
            report = inspect(stream, args.source, start, end, args.interval_minutes)
    except (OSError, ValueError) as exc:
        print("점검 실패: {}".format(exc), file=sys.stderr)
        return 2
    json.dump(report, sys.stdout, ensure_ascii=True, indent=2)
    print()
    return int(report["missing_windows"] > 0)


if __name__ == "__main__":
    sys.exit(main())

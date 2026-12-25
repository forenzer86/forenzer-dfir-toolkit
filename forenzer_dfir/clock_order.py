"""Offline, bounded clock-offset comparison; not a causal or authenticity test."""
import argparse
import csv
import json
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

UTC = timezone.utc
TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})\Z")
# Limit offsets/uncertainties to 24 hours each to catch input unit mistakes.
MAX_MS = 86400000

def timestamp(value):
    if not TIME.fullmatch(value):
        raise ValueError("timestamp must be ISO 8601 with explicit Z or +/-HH:MM")
    if value.endswith("-00:00"):
        raise ValueError("unknown UTC offset -00:00 is not accepted")
    if not value.endswith("Z") and (int(value[-5:-3]) > 23 or int(value[-2:]) > 59):
        raise ValueError("invalid UTC offset")
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(UTC)

def ms(value, signed=False):
    if not re.fullmatch(r"-?\d{1,9}" if signed else r"\d{1,9}", value):
        raise ValueError("invalid integer milliseconds")
    n = int(value)
    if abs(n) > MAX_MS:
        raise ValueError("milliseconds outside +/-24h")
    return n

def rows(path, columns):
    with Path(path).open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f, strict=True)
        if reader.fieldnames != columns.split(","):
            raise ValueError("unexpected CSV header: " + Path(path).name)
        for number, row in enumerate(reader, 1):
            if None in row or any(value is None for value in row.values()):
                raise ValueError("wrong CSV column count at record " + str(number))
            yield number, {key: value.strip() for key, value in row.items()}

def ident(value):
    if not value or len(value) > 128 or any(ord(c) < 32 for c in value):
        raise ValueError("missing or invalid identifier")
    return value

@dataclass(frozen=True)
class Calibration:
    start: datetime
    end: datetime
    offset_ms: int
    error_ms: int

@dataclass(frozen=True)
class Event:
    number: int
    source: str
    at: datetime
    error_ms: object

def load_calibrations(path):
    result = {}
    for _, r in rows(path, "source,valid_from,valid_until,offset_ms,max_error_ms"):
        source = ident(r["source"])
        x = Calibration(timestamp(r["valid_from"]), timestamp(r["valid_until"]),
                        ms(r["offset_ms"], signed=True), ms(r["max_error_ms"]))
        if x.start >= x.end:
            raise ValueError("calibration window must be nonempty")
        result.setdefault(source, []).append(x)
    for values in result.values():
        values.sort(key=lambda x: x.start)
        for a, b in zip(values, values[1:]):
            if b.start < a.end:
                raise ValueError("overlapping calibration windows")
    return result

def load_events(path):
    result = {}
    for number, r in rows(path, "event_id,source,logged_at,event_error_ms"):
        key = ident(r["event_id"])
        if key in result:
            raise ValueError("duplicate event ID")
        result[key] = Event(number, ident(r["source"]), timestamp(r["logged_at"]),
                            ms(r["event_error_ms"]) if r["event_error_ms"] else None)
    return result

def interval(event, calibrations):
    if event.error_ms is None:
        return None, "event_error_unknown"
    # Validity is expressed in UTC-normalized *recorded* time, not corrected time.
    # Require the whole reported event-error range to be covered.
    e = timedelta(milliseconds=event.error_ms)
    lo, hi = event.at - e, event.at + e
    eligible = [c for c in calibrations.get(event.source, [])
                if c.start <= lo and hi < c.end]
    if not eligible:
        return None, "calibration_missing_or_outside_window"
    c = eligible[0]
    center = event.at - timedelta(milliseconds=c.offset_ms)
    error = timedelta(milliseconds=c.error_ms + event.error_ms)
    return (center - error, center + error), None

def classify(a, b):
    if a is None or b is None:
        return "undetermined"
    if a[1] < b[0]:
        return "a_before_b"
    if b[1] < a[0]:
        return "b_before_a"
    return "intervals_overlap_or_touch"

def iso(t):
    return t.isoformat(timespec="microseconds").replace("+00:00", "Z")

def evaluate(events_path, calibration_path, pairs_path, include_ids=False):
    events = load_events(events_path)
    calibrations = load_calibrations(calibration_path)
    bounds = {k: interval(v, calibrations) for k, v in events.items()}
    output, seen = [], set()
    counts = {s: 0 for s in ("a_before_b", "b_before_a", "intervals_overlap_or_touch", "undetermined")}
    for number, r in rows(pairs_path, "event_a,event_b"):
        a, b = ident(r["event_a"]), ident(r["event_b"])
        if a == b or (a, b) in seen or (b, a) in seen:
            raise ValueError("self or duplicate comparison")
        seen.add((a, b))
        ai, ar = bounds.get(a, (None, "event_missing"))
        bi, br = bounds.get(b, (None, "event_missing"))
        status = classify(ai, bi)
        counts[status] += 1
        item = {"pair_record": number, "status": status}
        for label, key, times, reason in (("a", a, ai, ar), ("b", b, bi, br)):
            item[label] = {"event_record": events[key].number if key in events else None,
                           "earliest_utc": iso(times[0]) if times else None,
                           "latest_utc": iso(times[1]) if times else None,
                           "reason": reason}
            if include_ids:
                item[label]["event_id"] = key
        output.append(item)
    if not output:
        raise ValueError("comparison CSV has no data rows")
    return {"counts": counts, "comparisons": output,
            "interpretation": "Conditional on supplied clock/error bounds; not causality or evidence authenticity."}

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("events")
    parser.add_argument("calibrations")
    parser.add_argument("pairs")
    parser.add_argument("--include-ids", action="store_true")
    args = parser.parse_args(argv)
    try:
        result = evaluate(args.events, args.calibrations, args.pairs, args.include_ids)
    except (ValueError, OSError, UnicodeError, OverflowError, csv.Error) as exc:
        print("Input error: " + str(exc), file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return int(bool(result["counts"]["undetermined"] or result["counts"]["intervals_overlap_or_touch"]))

if __name__ == "__main__":
    sys.exit(main())

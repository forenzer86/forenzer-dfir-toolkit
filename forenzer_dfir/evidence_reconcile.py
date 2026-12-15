"""Offline comparison of evidence CSVs already mapped to a shared ID."""
import argparse
import csv
import json
import sys
from collections import Counter
from typing import Optional, Sequence


def load_counts(path: str, column: str) -> Counter:
    """Read exact case-sensitive IDs after stripping outer whitespace."""
    counts = Counter()
    with open(path, "r", encoding="utf-8-sig", newline="") as file:
        reader = csv.reader(file, strict=True)
        header = next(reader, [])
        if header.count(column) != 1:
            raise ValueError(f"{path}: column {column!r} must occur exactly once")
        index = header.index(column)
        for row in reader:
            if len(row) != len(header):
                raise ValueError(f"{path}:{reader.line_num}: wrong number of columns")
            value = row[index].strip()
            if not value:
                raise ValueError(f"{path}:{reader.line_num}: blank ID")
            counts[value] += 1
    return counts


def reconcile(source: Counter, received: Counter, excluded: Counter) -> dict:
    source_ids = set(source)
    received_ids = set(received)
    excluded_ids = set(excluded)
    expected = source_ids - excluded_ids
    details = {
        "missing": sorted(expected - received_ids),
        "unexpected": sorted(received_ids - source_ids),
        "excluded_but_received": sorted(source_ids & excluded_ids & received_ids),
        "exclusion_not_in_source": sorted(excluded_ids - source_ids),
        "duplicate_source_ids": sorted(k for k, n in source.items() if n > 1),
        "duplicate_received_ids": sorted(k for k, n in received.items() if n > 1),
        "duplicate_exclusion_ids": sorted(k for k, n in excluded.items() if n > 1),
    }
    return {
        "status": "review_required" if any(details.values()) else "matched",
        "counts": {
            "source_rows": sum(source.values()),
            "source_unique": len(source_ids),
            "received_rows": sum(received.values()),
            "received_unique": len(received_ids),
            "excluded_source_unique": len(source_ids & excluded_ids),
            "expected_unique": len(expected),
            "matched_unique": len(expected & received_ids),
            **{k: len(v) for k, v in details.items()},
        },
        "details": details,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source")
    parser.add_argument("received")
    parser.add_argument("--exclude", help="CSV of previously approved excluded IDs")
    parser.add_argument("--column", default="event_id")
    parser.add_argument("--allow-empty-source", action="store_true")
    parser.add_argument("--summary-only", action="store_true", help="omit all row IDs")
    args = parser.parse_args(argv)
    try:
        source = load_counts(args.source, args.column)
        if not source and not args.allow_empty_source:
            raise ValueError("source is empty; verify extraction or use --allow-empty-source")
        received = load_counts(args.received, args.column)
        excluded = load_counts(args.exclude, args.column) if args.exclude else Counter()
    except (OSError, UnicodeError, csv.Error, ValueError) as exc:
        print(f"input error: {exc}", file=sys.stderr)
        return 2
    result = reconcile(source, received, excluded)
    if args.summary_only:
        del result["details"]
    print(json.dumps(result, indent=2))
    return 1 if result["status"] == "review_required" else 0


if __name__ == "__main__":
    sys.exit(main())

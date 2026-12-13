"""여러 도구가 함께 쓰는 시각·출력 헬퍼."""

from __future__ import annotations

import datetime as dt
from pathlib import Path

UTC = dt.timezone.utc


def local_tz() -> dt.tzinfo:
    """현재 시스템의 로컬 시간대."""
    return dt.datetime.now().astimezone().tzinfo


def parse_datetime(value, default_tz: dt.tzinfo | None = None) -> dt.datetime:
    """다양한 표기의 시각을 timezone-aware datetime으로 변환한다.

    지원 표기: ``2026-12-01``, ``2026-12-01 13:00``, ``2026-12-01T13:00:00``,
    ``...Z``, ``...+09:00``. 시간대가 생략된 값은 ``default_tz``(기본: 로컬
    시간대)로 해석한다. 해석 규칙을 분명히 하지 않으면 타임라인이 조용히
    어긋나므로, 호출하는 쪽에서 기본 시간대를 항상 의식한다.
    """
    if isinstance(value, dt.datetime):
        parsed = value
    else:
        text = str(value).strip()
        if not text:
            raise ValueError("빈 시각 값은 해석할 수 없습니다.")
        normalized = text.replace("Z", "+00:00").replace("z", "+00:00")
        if "T" not in normalized and " " in normalized:
            normalized = normalized.replace(" ", "T", 1)
        try:
            parsed = dt.datetime.fromisoformat(normalized)
        except ValueError as exc:
            raise ValueError(f"시각 형식을 해석할 수 없습니다: {value!r}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=default_tz or local_tz())
    return parsed


def iso_utc(moment) -> str:
    """UTC 기준 ``YYYY-MM-DDTHH:MM:SSZ`` 문자열. 숫자는 epoch 초로 본다."""
    if isinstance(moment, (int, float)):
        moment = dt.datetime.fromtimestamp(moment, UTC)
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def iso_local(moment) -> str:
    """로컬 시간대 오프셋을 붙인 ISO 8601 문자열."""
    if isinstance(moment, (int, float)):
        moment = dt.datetime.fromtimestamp(moment, UTC)
    return moment.astimezone().isoformat(timespec="seconds")


def parse_epoch(value, default_tz: dt.tzinfo | None = None) -> float:
    return parse_datetime(value, default_tz=default_tz).timestamp()


def ensure_parent(path: str | Path) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    return target


def human_bytes(size: float) -> str:
    units = ["B", "KB", "MB", "GB", "TB", "PB"]
    value = float(size)
    index = 0
    while value >= 1024 and index < len(units) - 1:
        value /= 1024
        index += 1
    if index == 0:
        return f"{int(value)} {units[index]}"
    return f"{value:.1f} {units[index]}"

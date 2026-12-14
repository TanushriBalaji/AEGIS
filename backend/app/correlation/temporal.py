"""Timestamp normalization and bounded temporal proximity checks."""

from datetime import datetime, timezone


def utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def interval_distance_seconds(left: datetime, right: datetime) -> float:
    return abs((utc(left) - utc(right)).total_seconds())


def temporally_close(left: datetime, right: datetime, within_seconds: float) -> bool:
    if within_seconds < 0:
        raise ValueError("within_seconds must be nonnegative")
    return interval_distance_seconds(left, right) <= within_seconds

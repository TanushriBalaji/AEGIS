from datetime import datetime, timedelta, timezone
import json

import pytest

from app.incidents.repository import bounded_json_object, make_incident_key, should_notify


BASE = datetime(2026, 12, 1, tzinfo=timezone.utc)


def test_bounded_json_evidence_keeps_small_objects_and_marks_truncation() -> None:
    ordinary, ordinary_truncated = bounded_json_object({"metric": "error_rate", "value": 0.2}, max_bytes=512)
    assert not ordinary_truncated
    assert ordinary == {"metric": "error_rate", "value": 0.2}

    bounded, truncated = bounded_json_object({"payload": "x" * 5000, "source": "detector"}, max_bytes=256)
    assert truncated and bounded["truncated"] is True
    assert len(json.dumps(bounded, ensure_ascii=False, separators=(", ", ": ")).encode("utf-8")) <= 256


def test_incident_key_is_stable_and_scoped_by_signal_dimensions() -> None:
    first = make_incident_key("rule-1", "svc-a", "route:/orders", "fingerprint-a")
    assert first == make_incident_key("rule-1", "svc-a", "route:/orders", "fingerprint-a")
    assert len(first) == 64
    assert first != make_incident_key("rule-1", "svc-b", "route:/orders", "fingerprint-a")


def test_material_changes_notify_immediately_and_routine_updates_are_throttled() -> None:
    assert should_notify(now=BASE, last_notified_at=BASE, material_change=True, interval_seconds=300)
    assert not should_notify(now=BASE + timedelta(seconds=299), last_notified_at=BASE, material_change=False, interval_seconds=300)
    assert should_notify(now=BASE + timedelta(seconds=300), last_notified_at=BASE, material_change=False, interval_seconds=300)
    assert should_notify(now=BASE, last_notified_at=None, material_change=False, interval_seconds=300)

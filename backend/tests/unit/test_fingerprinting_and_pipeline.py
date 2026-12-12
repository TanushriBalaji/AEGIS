from datetime import datetime, timezone

from app.ingestion.schemas import LogEventIn
from app.processing.pipeline import process_incoming


def test_fingerprint_deterministic_and_normalizes_volatile_tokens() -> None:
    trace_a = (
        'Traceback (most recent call last):\n'
        '  File "/app/services/orders.py", line 42, in create_order\n'
        '    return repo.save(order)\n'
        '  File "/app/repo/db.py", line 88, in save\n'
        '    raise ConnectionError("lost connection")\n'
    )
    trace_b = (
        'Traceback (most recent call last):\n'
        '  File "/opt/deploy/services/orders.py", line 99, in create_order\n'
        '    return repo.save(order)\n'
        '  File "/opt/deploy/repo/db.py", line 120, in save\n'
        '    raise ConnectionError("lost connection")\n'
    )

    event_1 = LogEventIn(
        timestamp=datetime.now(timezone.utc),
        service_name="orders-api",
        environment="production",
        severity="ERROR",
        message=(
            "Order 550e8400-e29b-41d4-a716-446655440000 failed at 2026-12-12T10:15:30Z "
            "from 10.0.1.24 object 0x7f1a2b3c request_id=req-11111 retries=3 "
            "password=FIRST_SECRET_111"
        ),
        exception_type="builtins.ConnectionError",
        stack_trace=trace_a,
    )
    event_2 = LogEventIn(
        timestamp=datetime.now(timezone.utc),
        service_name="orders-api",
        environment="production",
        severity="ERROR",
        message=(
            "Order 123e4567-e89b-12d3-a456-426614174000 failed at 2026-12-12T11:45:01Z "
            "from 192.168.42.9 object 0xdeadbeef request_id=req-99999 retries=9 "
            "password=SECOND_SECRET_222"
        ),
        exception_type="ConnectionError",
        stack_trace=trace_b,
    )

    sanitized_1 = process_incoming(event_1)
    sanitized_2 = process_incoming(event_2)

    assert len(sanitized_1.fingerprint) == 64
    assert sanitized_1.fingerprint == sanitized_2.fingerprint
    assert sanitized_1.grouping_key == "orders-api:ConnectionError"
    assert sanitized_1.event_id != sanitized_2.event_id
    assert "FIRST_SECRET_111" not in sanitized_1.message
    assert "SECOND_SECRET_222" not in sanitized_2.message


def test_different_exception_or_service_changes_fingerprint() -> None:
    base = dict(
        timestamp=datetime.now(timezone.utc),
        service_name="orders-api",
        environment="development",
        severity="ERROR",
        message="Database call failed",
        exception_type="TimeoutError",
    )
    fp_timeout = process_incoming(LogEventIn(**base)).fingerprint
    fp_value_err = process_incoming(LogEventIn(**{**base, "exception_type": "ValueError"})).fingerprint
    fp_other_svc = process_incoming(LogEventIn(**{**base, "service_name": "payments-api"})).fingerprint

    assert fp_timeout != fp_value_err
    assert fp_timeout != fp_other_svc


def test_plain_log_grouping_key_is_nullable() -> None:
    event = LogEventIn(
        timestamp=datetime.now(timezone.utc),
        service_name="demo-app",
        environment="development",
        severity="INFO",
        message="Worker started",
    )
    sanitized = process_incoming(event)
    assert sanitized.grouping_key is None
    assert len(sanitized.fingerprint) == 64

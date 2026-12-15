"""Unit coverage for the detection worker's isolated transport and ack boundary."""

import ast
import inspect
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from sqlalchemy.dialects import postgresql
from sqlalchemy import func, select

from app.detection.clock import FixedClock
from app.incidents.repository import ApplySignalResult
from app.models.detection import (
    DetectionRule,
    DetectorType,
    Incident,
    IncidentSeverity,
    IncidentStatus,
    MetricBucket,
    ServiceRegistry,
)
from app.models.telemetry_event import TelemetryEvent
from app.messaging.detection_topology import DetectionTopology
from app.messaging.detection_transport import DetectionTransport
from app.workers import detection_evaluator, detection_manager, detection_worker
from app.workers.detection_manager import DetectionManagerConsumer
from app.workers.detection_evaluator import (
    _candidate_windows,
    _recover_active_incidents,
    seed_missing_default_rules,
)
from app.detection.rules import DEFAULT_RULES


def _signal_payload() -> dict:
    return {
        "signal_id": "a" * 64,
        "incident_key": "b" * 64,
        "rule_id": "builtin.error_rate_spike.v1",
        "primary_service": "test-worker-service",
        "title": "Error rate spike",
        "description": "test fixture detection signal",
        "detection_source": "detection_worker",
        "severity": "SEV-3",
        "evidence": {"window_end": "2026-12-13T12:00:00+00:00"},
    }


def test_detection_topology_is_separate_from_telemetry_live() -> None:
    topology = DetectionTopology()
    assert topology.manager_queue_name == "aegis.incident.manager"
    assert topology.signal_exchange_name == "aegis.detection.signals"
    assert topology.live_exchange_name == "aegis.incidents.live"
    source = "\n".join(
        inspect.getsource(module)
        for module in (detection_evaluator, detection_manager, detection_worker)
    )
    assert "TelemetryConsumer" not in source
    assert "aegis.telemetry.live" not in source


def test_detection_evaluator_only_reads_telemetry_events() -> None:
    tree = ast.parse(inspect.getsource(detection_evaluator))
    telemetry_functions = {
        node.name: node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and any(isinstance(child, ast.Name) and child.id == "TelemetryEvent" for child in ast.walk(node))
    }
    assert set(telemetry_functions) == {"_window_sample", "_correlation_context"}
    for function in telemetry_functions.values():
        calls = [node for node in ast.walk(function) if isinstance(node, ast.Call)]
        call_names = {
            node.func.attr if isinstance(node.func, ast.Attribute)
            else node.func.id if isinstance(node.func, ast.Name)
            else ""
            for node in calls
        }
        assert "select" in call_names
        assert not ({"insert", "update", "delete", "add", "bulk_save_objects"} & call_names)


def test_default_rule_seeding_never_updates_existing_rows() -> None:
    class ExistingRuleSession:
        def __init__(self):
            self.statements = []

        def scalar(self, statement):
            self.statements.append(statement)
            return None  # Simulate ON CONFLICT: an admin-owned row already exists.

        def add(self, _row):
            raise AssertionError("existing rule must not get a replacement version")

    db = ExistingRuleSession()
    assert seed_missing_default_rules(db) == 0
    assert len(db.statements) == 8
    compiled = [str(statement.compile(dialect=postgresql.dialect())) for statement in db.statements]
    assert all("ON CONFLICT (rule_id) DO NOTHING" in sql for sql in compiled)
    assert all("DO UPDATE" not in sql for sql in compiled)


def test_candidate_windows_include_latest_closed_window() -> None:
    latest = datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)
    one_window_rule = next(rule for rule in DEFAULT_RULES if rule.rule_id == "builtin.http_5xx_spike.v1")
    two_window_rule = next(rule for rule in DEFAULT_RULES if rule.rule_id == "builtin.error_rate_spike.v1")
    assert _candidate_windows(one_window_rule, latest) == (latest,)
    assert _candidate_windows(two_window_rule, latest) == (
        latest - timedelta(minutes=5),
        latest,
    )


def test_recovery_evaluator_needs_two_healthy_windows_and_writes_no_telemetry(db_session) -> None:
    first_end = datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)
    rule = DetectionRule(
        rule_id="test-worker-recovery-rule",
        name="Recovery test",
        description="",
        detector_type=DetectorType.ERROR_RATE_SPIKE,
        enabled=True,
        applicable_services=["test-worker-recovery-service"],
        window_minutes=1,
        params={"threshold": 0.1, "min_requests": 1, "recovery_threshold": 0.05},
        severity_mapping={},
        cooldown_seconds=0,
        recovery_params={"threshold": 0.05, "consecutive": 2, "window_seconds": 60},
        version=1,
    )
    service = ServiceRegistry(service_name="test-worker-recovery-service")
    incident = Incident(
        incident_key="c" * 64,
        rule_id=rule.rule_id,
        primary_service=service.service_name,
        scope="*",
        title="Recovery test",
        description="",
        detection_source="test",
        affected_services=[service.service_name],
        evidence={},
        severity=IncidentSeverity.SEV_3,
        severity_reason={},
        status=IncidentStatus.DETECTED,
        updated_at=first_end - timedelta(minutes=1),
        detected_at=first_end - timedelta(minutes=5),
        first_seen_at=first_end - timedelta(minutes=5),
        last_seen_at=first_end - timedelta(minutes=5),
    )
    db_session.add_all(
        [
            rule,
            service,
            incident,
            MetricBucket(
                service_name=service.service_name,
                bucket_start=first_end - timedelta(minutes=1),
                event_count=10,
                request_count=10,
                error_count=0,
            ),
            MetricBucket(
                service_name=service.service_name,
                bucket_start=first_end,
                event_count=10,
                request_count=10,
                error_count=0,
            ),
        ]
    )
    db_session.flush()
    summaries: list[dict] = []
    cfg = detection_evaluator.settings.model_copy(
        update={"detection_baseline_lookback_windows": 60, "detection_min_requests_per_window": 1}
    )
    _recover_active_incidents(
        db_session,
        rows=[rule],
        services={service.service_name: service},
        clock=FixedClock(first_end),
        window_end=first_end,
        cfg=cfg,
        summaries=summaries,
    )
    assert incident.status is IncidentStatus.DETECTED
    assert incident.recovery_streak == 1
    assert summaries == []

    second_end = first_end + timedelta(minutes=1)
    _recover_active_incidents(
        db_session,
        rows=[rule],
        services={service.service_name: service},
        clock=FixedClock(second_end),
        window_end=second_end,
        cfg=cfg,
        summaries=summaries,
    )
    assert incident.status is IncidentStatus.RESOLVED
    assert len(summaries) == 1
    assert db_session.scalar(select(func.count()).select_from(TelemetryEvent)) == 0


def test_exception_recovery_requires_data_and_tracks_the_incident_fingerprint(db_session) -> None:
    first_end = datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)
    fingerprint = "d" * 64
    rule = DetectionRule(
        rule_id="test-worker-exception-recovery-rule",
        name="Exception recovery test",
        description="",
        detector_type=DetectorType.EXCEPTION_FREQUENCY,
        enabled=True,
        applicable_services=["test-worker-exception-recovery"],
        window_minutes=1,
        params={"threshold": 3, "recovery_threshold": 1},
        severity_mapping={},
        cooldown_seconds=0,
        recovery_params={"threshold": 1, "consecutive": 2, "window_seconds": 60},
        version=1,
    )
    service = ServiceRegistry(service_name="test-worker-exception-recovery")
    incident = Incident(
        incident_key="e" * 64,
        rule_id=rule.rule_id,
        primary_service=service.service_name,
        scope=fingerprint,
        title="Exception recovery test",
        description="",
        detection_source="test",
        fingerprint=fingerprint,
        affected_services=[service.service_name],
        evidence={},
        severity=IncidentSeverity.SEV_3,
        severity_reason={},
        status=IncidentStatus.DETECTED,
        updated_at=first_end - timedelta(minutes=1),
        detected_at=first_end - timedelta(minutes=5),
        first_seen_at=first_end - timedelta(minutes=5),
        last_seen_at=first_end - timedelta(minutes=5),
    )
    db_session.add_all([rule, service, incident])
    db_session.flush()
    cfg = detection_evaluator.settings.model_copy(
        update={"detection_baseline_lookback_windows": 60, "detection_min_requests_per_window": 1}
    )
    summaries: list[dict] = []

    _recover_active_incidents(
        db_session,
        rows=[rule],
        services={service.service_name: service},
        clock=FixedClock(first_end),
        window_end=first_end,
        cfg=cfg,
        summaries=summaries,
    )
    assert incident.status is IncidentStatus.DETECTED
    assert incident.recovery_streak == 0

    db_session.add(
        MetricBucket(
            service_name=service.service_name,
            bucket_start=first_end,
            event_count=1,
            request_count=0,
        )
    )
    db_session.flush()
    second_end = first_end + timedelta(minutes=1)
    _recover_active_incidents(
        db_session,
        rows=[rule],
        services={service.service_name: service},
        clock=FixedClock(second_end),
        window_end=second_end,
        cfg=cfg,
        summaries=summaries,
    )
    assert incident.status is IncidentStatus.DETECTED
    assert incident.recovery_streak == 1

    db_session.add(
        MetricBucket(
            service_name=service.service_name,
            bucket_start=second_end,
            event_count=1,
            request_count=0,
        )
    )
    db_session.flush()
    third_end = second_end + timedelta(minutes=1)
    _recover_active_incidents(
        db_session,
        rows=[rule],
        services={service.service_name: service},
        clock=FixedClock(third_end),
        window_end=third_end,
        cfg=cfg,
        summaries=summaries,
    )
    assert incident.status is IncidentStatus.RESOLVED
    assert summaries[-1]["action"] == "resolved"


@pytest.mark.anyio
async def test_detection_signal_publish_requires_confirm(monkeypatch: pytest.MonkeyPatch) -> None:
    class Exchange:
        async def publish(self, message, **kwargs):
            self.message = message
            self.kwargs = kwargs
            return True

    exchange = Exchange()
    transport = DetectionTransport(rabbitmq_url="amqp://unit:test@localhost/aegis")
    transport._declared = SimpleNamespace(signal_exchange=exchange)

    async def connected():
        return None

    monkeypatch.setattr(transport, "connect", connected)
    await transport.publish_signal(_signal_payload(), signal_id="a" * 64)
    assert exchange.kwargs["mandatory"] is True
    assert exchange.message.message_id == "a" * 64


@pytest.mark.anyio
async def test_detection_signal_unconfirmed_publish_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    class Exchange:
        async def publish(self, _message, **_kwargs):
            return False

    transport = DetectionTransport(rabbitmq_url="amqp://unit:test@localhost/aegis")
    transport._declared = SimpleNamespace(signal_exchange=Exchange())

    async def connected():
        return None

    monkeypatch.setattr(transport, "connect", connected)
    with pytest.raises(RuntimeError, match="not confirmed"):
        await transport.publish_signal(_signal_payload(), signal_id="a" * 64)


class _Message:
    def __init__(self, body: bytes, *, headers: dict | None = None) -> None:
        self.body = body
        self.headers = headers or {}
        self.message_id = "worker-test-message"
        self.actions: list[str] = []

    async def ack(self) -> None:
        self.actions.append("ack")

    async def nack(self, *, requeue: bool) -> None:
        self.actions.append(f"nack:{requeue}")


@pytest.mark.anyio
async def test_live_publish_and_manual_ack_follow_service_commit(monkeypatch: pytest.MonkeyPatch) -> None:
    class Service:
        committed = False

        def apply_signal(self, _signal):
            self.committed = True
            return ApplySignalResult(1, "a" * 64, True, False, False, False, False, False, True, 0, 0, 0, False)

    class Transport:
        topology = DetectionTopology()

        async def publish_incident_live(self, _summary):
            assert service.committed is True
            actions.append("live")

    actions: list[str] = []

    service = Service()
    monkeypatch.setattr(detection_manager, "publish_status", lambda *_args, **_kwargs: None)
    consumer = DetectionManagerConsumer(
        service=service,
        session_factory=lambda: None,
        transport=Transport(),
        clock=FixedClock(datetime(2026, 12, 13, tzinfo=timezone.utc)),
        concurrency=2,
    )
    monkeypatch.setattr(
        detection_manager,
        "_safe_summary",
        lambda *_args, **_kwargs: {"action": "created"},
    )
    message = _Message(json.dumps(_signal_payload()).encode())

    original_ack = message.ack

    async def assert_committed_ack():
        assert service.committed is True
        assert actions == ["live"]
        actions.append("ack")
        await original_ack()

    message.ack = assert_committed_ack
    await consumer._process(message)
    assert message.actions == ["ack"]
    assert actions == ["live", "ack"]


@pytest.mark.anyio
async def test_poison_message_routes_to_dlq_before_ack(monkeypatch: pytest.MonkeyPatch) -> None:
    actions: list[str] = []

    class Service:
        def apply_signal(self, _signal):
            raise AssertionError("poison payload must not reach persistence")

    class Transport:
        topology = DetectionTopology()

        async def publish_dead_letter(self, **_kwargs):
            actions.append("dlq_confirmed")

    monkeypatch.setattr(detection_manager, "publish_status", lambda *_args, **_kwargs: None)
    consumer = DetectionManagerConsumer(
        service=Service(),
        session_factory=lambda: None,
        transport=Transport(),
        clock=FixedClock(datetime(2026, 12, 13, tzinfo=timezone.utc)),
    )
    message = _Message(b"not-json")

    async def ack():
        actions.append("ack")
        message.actions.append("ack")

    message.ack = ack
    await consumer._process(message)
    assert actions == ["dlq_confirmed", "ack"]


@pytest.mark.anyio
async def test_transient_failure_uses_confirmed_jitter_retry_then_acks(monkeypatch: pytest.MonkeyPatch) -> None:
    actions: list[tuple[str, int]] = []

    class Service:
        def apply_signal(self, _signal):
            raise RuntimeError("temporary database outage")

    class Transport:
        topology = DetectionTopology()

        async def publish_retry(self, **kwargs):
            actions.append(("retry_confirmed", kwargs["retry_count"]))

    monkeypatch.setattr(detection_manager, "publish_status", lambda *_args, **_kwargs: None)
    consumer = DetectionManagerConsumer(
        service=Service(),
        session_factory=lambda: None,
        transport=Transport(),
        clock=FixedClock(datetime(2026, 12, 13, tzinfo=timezone.utc)),
    )
    message = _Message(json.dumps(_signal_payload()).encode())

    async def ack():
        actions.append(("ack", 0))
        message.actions.append("ack")

    message.ack = ack
    await consumer._process(message)
    assert actions == [("retry_confirmed", 1), ("ack", 0)]


def test_initial_five_minute_detection_cannot_bypass_sev1_duration_guard() -> None:
    from uuid import uuid4
    from app.detection.rules import DetectionSample
    from app.detection.severity import EvidenceStrength
    from app.models.detection import CriticalityTier

    rule = next(r for r in DEFAULT_RULES if r.rule_id == "builtin.http_5xx_spike.v1")
    stored = DetectionRule(
        rule_id=rule.rule_id,
        name=rule.name,
        description="test",
        detector_type=DetectorType.HTTP_5XX_SPIKE,
        enabled=True,
        applicable_services=["*"],
        window_minutes=5,
        params={"threshold": 0.03, "min_requests": 20},
        severity_mapping={},
        cooldown_seconds=300,
        recovery_params={},
        version=1,
    )
    service = ServiceRegistry(
        service_name="demo-app",
        criticality_tier=CriticalityTier.MEDIUM,
        is_test=False,
    )
    end = datetime(2026, 12, 13, 17, 47, tzinfo=timezone.utc)
    sample = DetectionSample(
        service_name="demo-app",
        window_end=end,
        event_count=60,
        request_count=58,
        error_rate=0.0345,
        http_5xx_rate=0.0345,
    )
    ev_id = uuid4()
    direct_multi = {str(ev_id): (("demo-app", "demo-inventory"), EvidenceStrength.DIRECT, ("shared_trace",))}

    initial_signal = detection_evaluator._build_signal(
        rule=rule,
        stored=stored,
        service=service,
        sample=sample,
        observed=0.0345,
        baseline=None,
        scope=None,
        event_ids=(ev_id,),
        correlation=direct_multi,
        detector_evidence=("requests=58", "http_5xx_rate=0.0345"),
        end=end,
        duration_seconds=0.0,
    )
    assert initial_signal.severity is not IncidentSeverity.SEV_1
    assert initial_signal.severity is IncidentSeverity.SEV_3

    sustained_signal = detection_evaluator._build_signal(
        rule=rule,
        stored=stored,
        service=service,
        sample=sample,
        observed=0.0345,
        baseline=None,
        scope=None,
        event_ids=(ev_id,),
        correlation=direct_multi,
        detector_evidence=("requests=58", "http_5xx_rate=0.0345"),
        end=end,
        duration_seconds=300.0,
    )
    assert sustained_signal.severity is IncidentSeverity.SEV_1


def test_correlation_context_ignores_healthy_info_traffic(db_session) -> None:
    from uuid import uuid4

    end = datetime(2026, 12, 13, 17, 47, tzinfo=timezone.utc)
    healthy_trace = "1" * 32
    error_trace = "2" * 32
    info_a = TelemetryEvent(
        event_id=uuid4(),
        timestamp=end - timedelta(minutes=2),
        service_name="demo-app",
        environment="test",
        severity="INFO",
        message="GET /items 200",
        event_type="http.request",
        trace_id=healthy_trace,
        fingerprint="a" * 64,
        redaction_applied=False,
    )
    info_b = TelemetryEvent(
        event_id=uuid4(),
        timestamp=end - timedelta(minutes=2),
        service_name="demo-inventory",
        environment="test",
        severity="INFO",
        message="GET /stock 200",
        event_type="http.request",
        trace_id=healthy_trace,
        fingerprint="b" * 64,
        redaction_applied=False,
    )
    err_a = TelemetryEvent(
        event_id=uuid4(),
        timestamp=end - timedelta(minutes=1),
        service_name="demo-app",
        environment="test",
        severity="ERROR",
        message="downstream failure",
        event_type="unhandled_exception",
        trace_id=error_trace,
        fingerprint="c" * 64,
        redaction_applied=False,
    )
    err_b = TelemetryEvent(
        event_id=uuid4(),
        timestamp=end - timedelta(minutes=1),
        service_name="demo-inventory",
        environment="test",
        severity="ERROR",
        message="inventory error",
        event_type="unhandled_exception",
        trace_id=error_trace,
        fingerprint="d" * 64,
        redaction_applied=False,
    )
    db_session.add_all([info_a, info_b, err_a, err_b])
    db_session.flush()

    context, count = detection_evaluator._correlation_context(
        db_session, end=end, cfg=detection_evaluator.settings
    )
    assert count == 2
    assert str(info_a.event_id) not in context
    assert str(info_b.event_id) not in context
    assert str(err_a.event_id) in context
    assert context[str(err_a.event_id)][0] == ("demo-app", "demo-inventory")


def test_evaluate_tick_sync_sustained_multi_service_reaches_sev1(db_session, monkeypatch: pytest.MonkeyPatch) -> None:
    from contextlib import contextmanager
    from uuid import uuid4
    from app.models.detection import CriticalityTier, DetectionWorkerStatus

    # Bypass Postgres-specific ON CONFLICT rule seeding in SQLite unit session.
    monkeypatch.setattr(detection_evaluator, "seed_missing_default_rules", lambda _db: 0)

    target_end = datetime(2026, 12, 13, 18, 0, tzinfo=timezone.utc)
    now = target_end + timedelta(seconds=detection_evaluator.settings.detection_window_grace_seconds + 5)

    rule = DetectionRule(
        rule_id="test.sev1.sustained.v1",
        name="HTTP 5xx spike",
        description="test",
        detector_type=DetectorType.HTTP_5XX_SPIKE,
        enabled=True,
        applicable_services=["svc-a"],
        window_minutes=5,
        params={"threshold": 0.03, "min_requests": 20, "consecutive_windows": 1},
        severity_mapping={},
        cooldown_seconds=0,
        recovery_params={},
        version=1,
    )
    svc_a = ServiceRegistry(service_name="svc-a", criticality_tier=CriticalityTier.MEDIUM, is_test=True)
    svc_b = ServiceRegistry(service_name="svc-b", criticality_tier=CriticalityTier.MEDIUM, is_test=True)
    bucket = MetricBucket(
        service_name="svc-a",
        bucket_start=target_end - timedelta(minutes=1),
        event_count=25,
        request_count=25,
        error_count=5,
        status_5xx=5,
    )
    shared_trace = "f" * 32
    err_a = TelemetryEvent(
        event_id=uuid4(),
        timestamp=target_end - timedelta(seconds=30),
        service_name="svc-a",
        environment="test",
        severity="ERROR",
        message="upstream 500",
        event_type="http.request",
        trace_id=shared_trace,
        fingerprint="1" * 64,
        redaction_applied=False,
    )
    err_b = TelemetryEvent(
        event_id=uuid4(),
        timestamp=target_end - timedelta(seconds=29),
        service_name="svc-b",
        environment="test",
        severity="ERROR",
        message="downstream 500",
        event_type="http.request",
        trace_id=shared_trace,
        fingerprint="2" * 64,
        redaction_applied=False,
    )
    worker_status = DetectionWorkerStatus(
        worker_name="detection_worker",
        last_tick_at=now - timedelta(minutes=1),
    )
    active = Incident(
        incident_key="9" * 64,
        rule_id=rule.rule_id,
        primary_service="svc-a",
        scope="*",
        title="HTTP 5xx spike",
        description="active",
        detection_source="detection_worker",
        affected_services=["svc-a", "svc-b"],
        evidence={},
        severity=IncidentSeverity.SEV_2,
        severity_reason={},
        status=IncidentStatus.DETECTED,
        detected_at=target_end - timedelta(seconds=120),
        first_seen_at=target_end - timedelta(seconds=120),
        last_seen_at=target_end - timedelta(seconds=60),
        updated_at=target_end,
    )
    db_session.add_all([rule, svc_a, svc_b, bucket, err_a, err_b, worker_status, active])
    db_session.commit()

    @contextmanager
    def _no_close_session():
        yield db_session

    # 120s active (< 300s sustained guard): must NOT reach SEV-1.
    tick_short = detection_evaluator._evaluate_tick_sync(
        _no_close_session, clock=FixedClock(now), cfg=detection_evaluator.settings  # type: ignore[arg-type]
    )
    assert len(tick_short.signals) == 1
    assert tick_short.signals[0].severity is not IncidentSeverity.SEV_1

    # 300s active (>= 300s sustained guard) + multi-service DIRECT evidence: MUST reach SEV-1.
    active.first_seen_at = target_end - timedelta(seconds=300)
    db_session.commit()
    tick_sustained = detection_evaluator._evaluate_tick_sync(
        _no_close_session, clock=FixedClock(now), cfg=detection_evaluator.settings  # type: ignore[arg-type]
    )
    assert len(tick_sustained.signals) == 1
    assert tick_sustained.signals[0].severity is IncidentSeverity.SEV_1
    assert tick_sustained.signals[0].affected_services == ("svc-a", "svc-b")
    assert "sev1_guard:sustained_and_critical_or_multi_service_with_direct_or_strong_evidence" in (
        tick_sustained.signals[0].severity_reason.get("reason_factors", [])
    )


def test_non_latency_rule_with_no_baseline_does_not_inflate_latency_ratio_to_sev2() -> None:
    from app.detection.rules import DetectionSample
    from app.detection.severity import EvidenceStrength
    from app.models.detection import CriticalityTier

    rule = next(r for r in DEFAULT_RULES if r.rule_id == "builtin.http_5xx_spike.v1")
    service = ServiceRegistry(
        service_name="demo-app",
        criticality_tier=CriticalityTier.MEDIUM,
        is_test=True,
    )
    end = datetime(2026, 12, 13, 18, 0, tzinfo=timezone.utc)
    sample = DetectionSample(
        service_name="demo-app",
        window_end=end,
        event_count=25,
        request_count=25,
        error_rate=0.08,
        http_5xx_rate=0.08,
        p95_latency_ms=50.0,
    )
    severity, _reason = detection_evaluator._severity(
        sample,
        rule=rule,
        service=service,
        baseline=None,
        evidence_strength=EvidenceStrength.DIRECT,
        affected_services=("demo-app",),
        duration_seconds=0.0,
        clock=FixedClock(end),
    )
    assert severity is IncidentSeverity.SEV_3


def test_inactive_service_cutoff_guards_and_heartbeat_loss_detection(
    db_session, monkeypatch: pytest.MonkeyPatch
) -> None:
    from contextlib import contextmanager
    from uuid import uuid4
    from app.models.detection import CriticalityTier, Incident

    monkeypatch.setattr(detection_evaluator, "seed_missing_default_rules", lambda _db: 0)

    target_end = datetime(2026, 12, 15, 18, 0, tzinfo=timezone.utc)
    now_clock = FixedClock(
        target_end + timedelta(seconds=detection_evaluator.settings.detection_window_grace_seconds + 5)
    )

    def _seed_hb_service(name: str, *, last_seen: datetime, is_test: bool) -> None:
        db_session.add(
            ServiceRegistry(
                service_name=name,
                criticality_tier=CriticalityTier.MEDIUM,
                expects_heartbeat=True,
                heartbeat_interval_seconds=30,
                first_seen_at=last_seen - timedelta(minutes=10),
                last_seen_at=last_seen,
                is_test=is_test,
            )
        )
        db_session.add(
            TelemetryEvent(
                event_id=uuid4(),
                timestamp=last_seen,
                service_name=name,
                environment="test",
                severity="INFO",
                message="service heartbeat",
                event_type="service.heartbeat",
                fingerprint="f" * 64,
                redaction_applied=False,
            )
        )

    # Seed builtin.service_unavailable.v1 and an explicit rule targeting e2e-named-test-svc.
    db_session.add(
        DetectionRule(
            rule_id="builtin.service_unavailable.v1",
            name="Service heartbeat missing",
            description="Wildcard heartbeat rule",
            detector_type=DetectorType.SERVICE_UNAVAILABLE,
            enabled=True,
            applicable_services=["*"],
            window_minutes=1,
            params={"threshold": 3, "stale_multiplier": 3, "min_requests": 0},
            severity_mapping={},
            cooldown_seconds=0,
            recovery_params={},
            version=1,
        )
    )
    # 1. Stale non-test service (>24h old, no active incident) -> MUST be skipped.
    _seed_hb_service("retired-prod-svc", last_seen=target_end - timedelta(hours=25), is_test=False)
    # 2. Stale non-test service (>24h old) WITH an active incident -> MUST NOT be skipped.
    _seed_hb_service("stale-active-inc-svc", last_seen=target_end - timedelta(hours=25), is_test=False)
    db_session.add(
        Incident(
            incident_key="a" * 64,
            rule_id="builtin.service_unavailable.v1",
            primary_service="stale-active-inc-svc",
            title="Service heartbeat missing",
            description="active incident",
            detection_source="detection_worker",
            status=IncidentStatus.DETECTED,
            severity=IncidentSeverity.INFORMATIONAL,
            is_test=False,
            first_seen_at=target_end - timedelta(hours=25),
            last_seen_at=target_end - timedelta(hours=25),
            detected_at=target_end - timedelta(hours=25),
        )
    )
    # 3. Stale is_test service (>30m old, no active incident) -> skipped on "*" rules.
    _seed_hb_service("e2e-old-test-svc", last_seen=target_end - timedelta(minutes=45), is_test=True)
    # 4. Stale is_test service (>30m old) explicitly named in a rule -> MUST NOT be skipped.
    _seed_hb_service("e2e-named-test-svc", last_seen=target_end - timedelta(minutes=45), is_test=True)
    db_session.add(
        DetectionRule(
            rule_id="e2e.explicit.hb",
            name="Explicit HB rule",
            description="Explicitly targets e2e-named-test-svc",
            detector_type=DetectorType.SERVICE_UNAVAILABLE,
            enabled=True,
            applicable_services=["e2e-named-test-svc"],
            window_minutes=1,
            params={"threshold": 3, "stale_multiplier": 3, "min_requests": 0},
            severity_mapping={},
            cooldown_seconds=0,
            recovery_params={},
            version=1,
        )
    )
    # 5. Fresh non-test service silent for 10 minutes with expects_heartbeat=True -> MUST trigger service_unavailable.
    _seed_hb_service("silent-10m-svc", last_seen=target_end - timedelta(minutes=10), is_test=False)
    # 6. Fresh is_test service (10 minutes old, within 30m cutoff) -> MUST still be evaluated on "*" rules.
    _seed_hb_service("e2e-fresh-test-svc", last_seen=target_end - timedelta(minutes=10), is_test=True)
    db_session.flush()

    class _WrappedSession:
        def __getattr__(self, name):
            return getattr(db_session, name)

        @contextmanager
        def begin(self):
            yield

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    tick = detection_evaluator.evaluate_tick(
        lambda: _WrappedSession(),
        clock=now_clock,
    )
    triggered = {(sig.rule_id, sig.primary_service) for sig in tick.signals}

    # Stale retired-prod-svc (>24h, no active incident) and e2e-old-test-svc (>30m, wildcard only) are skipped.
    assert ("builtin.service_unavailable.v1", "retired-prod-svc") not in triggered
    assert ("builtin.service_unavailable.v1", "e2e-old-test-svc") not in triggered
    assert ("builtin.service_unavailable.v1", "e2e-named-test-svc") not in triggered

    # Active-incident guard, explicit-rule guard, 10m heartbeat-loss, and fresh test service all trigger.
    assert ("builtin.service_unavailable.v1", "stale-active-inc-svc") in triggered
    assert ("e2e.explicit.hb", "e2e-named-test-svc") in triggered
    assert ("builtin.service_unavailable.v1", "silent-10m-svc") in triggered
    assert ("builtin.service_unavailable.v1", "e2e-fresh-test-svc") in triggered






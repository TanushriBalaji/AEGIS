import pytest
from pydantic import ValidationError

from app.core.config import Settings


def _settings(**overrides: object) -> Settings:
    values: dict[str, object] = {
        "database_url": "sqlite+pysqlite:///:memory:",
        "jwt_secret_key": "test-only-jwt-secret-key-with-sufficient-length-32+",
        "rabbitmq_password": "test-password",
        "rabbitmq_url": "amqp://test:password@localhost/aegis_test",
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)  # type: ignore[arg-type]


def test_detection_setting_defaults_and_bounds() -> None:
    settings = _settings()

    assert settings.detection_eval_interval_seconds == 30
    assert settings.detection_window_grace_seconds == 30
    assert settings.detection_late_event_max_age_seconds == 86_400
    assert settings.detection_baseline_lookback_windows == 60
    assert settings.detection_min_baseline_windows == 10
    assert settings.detection_min_requests_per_window == 20
    assert settings.detection_max_linked_events_per_incident == 500
    assert settings.detection_max_incident_evidence_bytes == 32_768
    assert settings.detection_max_correlation_events == 2000
    assert settings.detection_reopen_window_seconds == 3600
    assert settings.detection_notify_interval_seconds == 300
    assert settings.detection_auto_downgrade_hold == 3
    assert settings.detection_heartbeat_stale_multiplier == 3.0
    assert settings.detection_exception_top_k == 20
    assert settings.detection_mutation_rate_limit_per_minute == 60
    # The incident stream intentionally shares the already-validated Phase 2 WS limits.
    assert settings.ws_max_connections == 100
    assert settings.ws_max_connections_per_user == 5
    assert settings.ws_client_queue_size == 100


def test_detection_settings_read_environment_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DETECTION_EVAL_INTERVAL_SECONDS", "45")
    monkeypatch.setenv("DETECTION_EXCEPTION_TOP_K", "25")

    settings = _settings()

    assert settings.detection_eval_interval_seconds == 45
    assert settings.detection_exception_top_k == 25


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("detection_eval_interval_seconds", 0),
        ("detection_max_linked_events_per_incident", 501),
        ("detection_max_incident_evidence_bytes", 32_769),
        ("detection_max_correlation_events", 2001),
        ("detection_heartbeat_stale_multiplier", 0.9),
        ("detection_exception_top_k", 101),
    ],
)
def test_detection_settings_reject_out_of_bounds_values(field: str, value: object) -> None:
    with pytest.raises(ValidationError):
        _settings(**{field: value})


def test_detection_minimum_history_cannot_exceed_lookback() -> None:
    with pytest.raises(ValidationError, match="cannot exceed"):
        _settings(
            detection_baseline_lookback_windows=20,
            detection_min_baseline_windows=21,
        )

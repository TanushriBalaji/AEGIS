"""Phase 5 Milestone 1 unit tests: remediation settings, signing key script, and Bandit import."""

from __future__ import annotations

from pathlib import Path

from pydantic import ValidationError
import pytest

from app.core.config import Settings
from app.scripts.generate_remediation_signing_key import (
    ENV_VAR_NAME,
    main as signing_key_main,
    write_signing_key,
)


def _base_settings_kwargs() -> dict[str, object]:
    return {
        "database_url": "sqlite+pysqlite:///:memory:",
        "jwt_secret_key": "a" * 32,
        "rabbitmq_password": "test-password",
        "rabbitmq_url": "amqp://user:pass@localhost:5672/aegis_test",
    }


def test_remediation_settings_defaults_are_non_secret_and_valid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("REMEDIATION_HANDOFF_SIGNING_KEY", raising=False)
    cfg = Settings(_env_file=None, **_base_settings_kwargs())
    assert cfg.remediation_max_files == 5
    assert cfg.remediation_max_changed_lines == 200
    assert cfg.remediation_max_patch_bytes == 65_536
    assert cfg.remediation_max_generation_attempts == 3
    assert cfg.remediation_max_llm_calls == 2
    assert cfg.remediation_max_prompt_tokens == 12_000
    assert cfg.remediation_max_output_tokens == 4_000
    assert cfg.remediation_wall_clock_timeout_seconds == 180
    assert cfg.remediation_max_graph_steps == 20
    assert cfg.remediation_rate_limit_per_minute == 10
    assert cfg.remediation_daily_cap_per_user == 25
    assert cfg.remediation_worker_concurrency == 2
    assert cfg.remediation_require_separate_reviewer is True
    assert cfg.remediation_handoff_signing_key is None
    assert ".py" in cfg.remediation_allowed_extensions_tuple
    assert ".github/" in cfg.remediation_forbidden_paths_tuple
    assert "auth" in cfg.remediation_sensitive_path_patterns_tuple
    assert "password" in cfg.remediation_sensitive_symbol_patterns_tuple


def test_remediation_signing_key_rejects_short_values_and_hides_repr() -> None:
    with pytest.raises(ValidationError, match="at least 32 bytes"):
        Settings(
            _env_file=None,
            remediation_handoff_signing_key="too-short-key",
            **_base_settings_kwargs(),
        )

    secret_val = "s" * 48
    cfg = Settings(
        _env_file=None,
        remediation_handoff_signing_key=secret_val,
        **_base_settings_kwargs(),
    )
    assert cfg.remediation_handoff_signing_key == secret_val
    assert secret_val not in repr(cfg)


def test_remediation_budget_bounds_reject_invalid_values() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, remediation_max_files=0, **_base_settings_kwargs())
    with pytest.raises(ValidationError):
        Settings(_env_file=None, remediation_max_changed_lines=-1, **_base_settings_kwargs())
    with pytest.raises(ValidationError):
        Settings(_env_file=None, remediation_daily_cap_per_user=0, **_base_settings_kwargs())
    with pytest.raises(ValidationError):
        Settings(_env_file=None, remediation_allowed_extensions="   ", **_base_settings_kwargs())


def test_signing_key_script_creates_without_printing_and_refuses_overwrite(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("APP_NAME=AEGIS\n", encoding="utf-8")

    rc = signing_key_main(["--env-file", str(env_file)])
    assert rc == 0
    captured = capsys.readouterr()

    lines = env_file.read_text(encoding="utf-8").splitlines()
    key_lines = [line for line in lines if line.startswith(f"{ENV_VAR_NAME}=")]
    assert len(key_lines) == 1
    first_key = key_lines[0].split("=", 1)[1].strip()
    assert len(first_key.encode("utf-8")) >= 32
    # Key value must never be printed to stdout or stderr
    assert first_key not in captured.out
    assert first_key not in captured.err

    # Second run without --rotate must fail and preserve the existing key
    rc2 = signing_key_main(["--env-file", str(env_file)])
    assert rc2 == 1
    captured2 = capsys.readouterr()
    assert "--rotate" in captured2.err
    assert first_key not in captured2.out
    assert first_key not in captured2.err
    lines_after_refusal = env_file.read_text(encoding="utf-8").splitlines()
    assert f"{ENV_VAR_NAME}={first_key}" in lines_after_refusal

    # Explicit --rotate replaces the key without printing either key
    rc3 = signing_key_main(["--env-file", str(env_file), "--rotate"])
    assert rc3 == 0
    captured3 = capsys.readouterr()
    lines_after_rotate = env_file.read_text(encoding="utf-8").splitlines()
    rotated_key = [line for line in lines_after_rotate if line.startswith(f"{ENV_VAR_NAME}=")][0].split("=", 1)[1].strip()
    assert len(rotated_key.encode("utf-8")) >= 32
    assert rotated_key != first_key
    assert first_key not in captured3.out
    assert rotated_key not in captured3.out
    assert rotated_key not in captured3.err


def test_signing_key_script_fills_blank_placeholder_without_rotate(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(f"APP_NAME=AEGIS\n{ENV_VAR_NAME}=\n", encoding="utf-8")

    action, byte_len = write_signing_key(env_path=env_file, rotate=False)
    assert action == "created"
    assert byte_len >= 32


def test_bandit_is_installed_and_importable() -> None:
    import bandit
    from bandit.core import config as b_config
    from bandit.core import manager as b_manager

    assert hasattr(bandit, "__version__")
    assert b_config.BanditConfig is not None
    assert b_manager.BanditManager is not None

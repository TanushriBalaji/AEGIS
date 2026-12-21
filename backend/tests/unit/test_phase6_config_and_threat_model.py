"""Milestone S1 unit tests: validated SANDBOX_/VALIDATION_ settings and Docker capability classification."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.core.config import Settings
from app.sandbox.capabilities import (
    ISOLATION_MODE_DOCKER_HARDENED_DEV,
    ISOLATION_MODE_GVISOR,
    SandboxIsolationError,
    classify_docker_capabilities,
)


def _base_settings_kwargs() -> dict:
    return {
        "database_url": "sqlite+pysqlite:///:memory:",
        "jwt_secret_key": "test-only-jwt-secret-key-with-sufficient-length-32+",
        "rabbitmq_password": "test_mq_password_placeholder",
        "rabbitmq_url": "amqp://test:test@localhost:5672/aegis_test",
    }


def test_sandbox_settings_defaults_and_profiles() -> None:
    cfg = Settings(**_base_settings_kwargs())
    assert cfg.sandbox_docker_proxy_url == "tcp://docker-socket-proxy:2375"
    assert cfg.aegis_sandbox_require_gvisor is False
    assert cfg.sandbox_default_profile == "python-demo-shop"
    assert "python-demo-shop" in cfg.sandbox_allowed_profiles_tuple
    assert cfg.sandbox_memory_mb == 512
    assert cfg.sandbox_tmpfs_tmp_mb + cfg.sandbox_workspace_mb + 128 <= cfg.sandbox_memory_mb
    assert cfg.sandbox_pids_limit == 128
    assert cfg.validation_daily_cap_per_user == 25


def test_sandbox_memory_budget_rejects_oversized_tmpfs() -> None:
    with pytest.raises(ValidationError, match="sandbox_memory_mb must exceed"):
        Settings(
            **_base_settings_kwargs(),
            sandbox_memory_mb=256,
            sandbox_tmpfs_tmp_mb=128,
            sandbox_workspace_mb=128,
        )


def test_sandbox_default_profile_must_be_allowed() -> None:
    with pytest.raises(ValidationError, match="sandbox_default_profile must be listed"):
        Settings(
            **_base_settings_kwargs(),
            sandbox_default_profile="unknown-profile",
            sandbox_allowed_profiles="python-demo-shop",
        )


def test_classify_docker_capabilities_dev_mode_without_gvisor() -> None:
    info = {
        "ServerVersion": "29.8.0",
        "OperatingSystem": "Docker Desktop",
        "Architecture": "x86_64",
        "Driver": "overlayfs",
        "CgroupVersion": "2",
        "Runtimes": {"runc": {}, "io.containerd.runc.v2": {}},
        "DefaultRuntime": "runc",
        "SecurityOptions": ["name=seccomp,profile=builtin", "name=cgroupns"],
        "MemoryLimit": True,
        "SwapLimit": True,
        "PidsLimit": True,
        "CpuCfsQuota": True,
    }
    caps = classify_docker_capabilities(info, require_gvisor=False)
    assert caps.isolation_mode == ISOLATION_MODE_DOCKER_HARDENED_DEV
    assert caps.development_only is True
    assert caps.gvisor_available is False
    assert caps.seccomp_available is True
    assert caps.apparmor_available is False


def test_classify_docker_capabilities_refuses_when_gvisor_required_and_absent() -> None:
    info = {"Runtimes": {"runc": {}}, "SecurityOptions": ["name=seccomp,profile=builtin"]}
    with pytest.raises(SandboxIsolationError, match="runsc"):
        classify_docker_capabilities(info, require_gvisor=True)


def test_classify_docker_capabilities_gvisor_present() -> None:
    info = {
        "Runtimes": {"runc": {}, "runsc": {}},
        "SecurityOptions": ["name=seccomp,profile=builtin", "name=apparmor"],
        "MemoryLimit": True,
        "SwapLimit": True,
        "PidsLimit": True,
        "CpuCfsQuota": True,
    }
    caps = classify_docker_capabilities(info, require_gvisor=True)
    assert caps.isolation_mode == ISOLATION_MODE_GVISOR
    assert caps.development_only is False
    assert caps.gvisor_available is True
    assert caps.apparmor_available is True


def test_only_container_runtime_imports_docker_sdk() -> None:
    """Static security invariant: ONLY backend/app/sandbox/container_runtime.py may import `docker`."""
    app_root = Path(__file__).resolve().parents[2] / "app"
    assert app_root.is_dir()

    importers: list[str] = []
    for py_file in sorted(app_root.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                if any(alias.name == "docker" or alias.name.startswith("docker.") for alias in node.names):
                    importers.append(py_file.relative_to(app_root).as_posix())
                    break
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if mod == "docker" or mod.startswith("docker."):
                    importers.append(py_file.relative_to(app_root).as_posix())
                    break

    assert importers == ["sandbox/container_runtime.py"]


def test_finding_normalizer_masks_runtime_built_secrets_before_security_findings(db_session) -> None:
    """No raw fake secret (runtime-built) may ever reach security_findings through the normalizer."""
    from app.models.validation import SecurityFinding
    from app.sandbox.findings import RawScannerFinding, normalize_finding

    fake_openai = "sk-" + "proj-FAKESECRET9876543210abcdefghijklmnopqrstuvwxyz"
    fake_github = "ghp_" + "FAKE0123456789abcdefghijklmnopqrstuvwxyz"
    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    fake_custom = "super-secret-custom-token-999999"

    raw_cases = [
        RawScannerFinding(
            scanner="gitleaks",
            rule_id="openai-api-key",
            file_path="app/config.py",
            severity="CRITICAL",
            description=f"Detected hardcoded key: {fake_openai}",
            scanner_version="8.24.2",
            start_line=12,
            raw_secret=fake_openai,
        ),
        RawScannerFinding(
            scanner="gitleaks",
            rule_id="github-pat",
            file_path="app/client.py",
            severity="HIGH",
            description=f"Leaked GitHub token {fake_github} in source",
            scanner_version="8.24.2",
            start_line=44,
        ),
        RawScannerFinding(
            scanner="trivy",
            rule_id="aws-access-key-id",
            file_path="app/s3.py",
            severity="HIGH",
            description=f"Found AWS key {fake_aws} in line",
            scanner_version="0.77.0",
            start_line=7,
        ),
        RawScannerFinding(
            scanner="gitleaks",
            rule_id="generic-api-key",
            file_path="app/auth.py",
            severity="HIGH",
            description=f"Secret matched: {fake_custom}",
            scanner_version="8.24.2",
            start_line=3,
            raw_secret=fake_custom,
        ),
    ]

    all_secrets = (fake_openai, fake_github, fake_aws, fake_custom)
    for raw in raw_cases:
        norm = normalize_finding(raw)
        row = SecurityFinding(
            validation_run_id=1,
            sandbox_execution_id=None,
            scanner=norm.scanner,
            rule_id=norm.rule_id,
            file_path=norm.file_path,
            start_line=norm.start_line,
            end_line=norm.end_line,
            severity=norm.severity,
            comparison_status=norm.comparison_status,
            description=norm.description,
            fingerprint=norm.fingerprint,
            scanner_version=norm.scanner_version,
        )
        db_session.add(row)
    db_session.flush()

    stored = db_session.query(SecurityFinding).all()
    assert len(stored) == 4
    for row in stored:
        combined = f"{row.rule_id} {row.file_path} {row.description} {row.fingerprint}"
        for secret in all_secrets:
            assert secret not in combined, f"Raw secret leaked into SecurityFinding: {row.rule_id}"
        assert "[REDACTED" in row.description

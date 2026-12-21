"""Sandbox execution profile definitions and fail-closed policy enforcement (D2, D4)."""

from __future__ import annotations

from dataclasses import dataclass

from app.core.config import Settings, get_settings
from app.sandbox.capabilities import DockerCapabilities, SandboxIsolationError


class SandboxPolicyError(ValueError):
    """Raised when a requested sandbox profile violates security or resource policy."""


@dataclass(frozen=True)
class SandboxProfile:
    name: str
    image_ref: str
    user_uid: int
    user_gid: int
    cpu_quota_cores: float
    memory_mb: int
    tmpfs_tmp_mb: int
    workspace_mb: int
    pids_limit: int
    ulimit_nofile: int
    ulimit_fsize_bytes: int
    timeout_seconds: int
    network_mode: str = "none"
    read_only_rootfs: bool = True
    privileged: bool = False
    cap_drop: tuple[str, ...] = ("ALL",)
    no_new_privileges: bool = True
    isolation_mode: str = "docker_hardened_dev"
    development_only: bool = True
    runtime: str | None = None


def _validate_platform_enforcement(
    capabilities: DockerCapabilities,
    *,
    require_gvisor: bool,
) -> None:
    """Fail closed if any required kernel isolation control is unavailable on this host."""
    if require_gvisor and not capabilities.gvisor_available:
        raise SandboxIsolationError(
            "AEGIS_SANDBOX_REQUIRE_GVISOR=true but 'runsc' runtime is unavailable."
        )
    missing: list[str] = []
    if not capabilities.seccomp_available:
        missing.append("seccomp")
    if not capabilities.memory_limit_supported:
        missing.append("cgroup memory limit")
    if not capabilities.pids_limit_supported:
        missing.append("cgroup pids limit")
    if not capabilities.cpu_quota_supported:
        missing.append("cgroup CPU quota")
    if missing:
        raise SandboxIsolationError(
            f"Refusing unsafe sandbox execution: host lacks required controls: {', '.join(missing)}"
        )


def resolve_sandbox_profile(
    profile_name: str,
    *,
    capabilities: DockerCapabilities,
    timeout_seconds: int | None = None,
    cfg: Settings | None = None,
) -> SandboxProfile:
    """Build an immutable, validated execution profile; fail closed on any policy violation."""
    resolved = cfg or get_settings()
    cleaned = (profile_name or "").strip()
    if cleaned not in resolved.sandbox_allowed_profiles_tuple:
        raise SandboxPolicyError(
            f"Sandbox profile '{cleaned}' is not in allowed profiles: {resolved.sandbox_allowed_profiles_tuple}"
        )

    _validate_platform_enforcement(
        capabilities,
        require_gvisor=resolved.aegis_sandbox_require_gvisor,
    )

    if resolved.sandbox_tmpfs_tmp_mb + resolved.sandbox_workspace_mb + 128 > resolved.sandbox_memory_mb:
        raise SandboxPolicyError(
            "Workspace + /tmp tmpfs limits exceed available container memory budget"
        )
    if resolved.sandbox_user_uid == 0 or resolved.sandbox_user_gid == 0:
        raise SandboxPolicyError("Sandbox must never run as root (UID/GID 0)")

    return SandboxProfile(
        name=cleaned,
        image_ref=resolved.sandbox_python_profile_image,
        user_uid=resolved.sandbox_user_uid,
        user_gid=resolved.sandbox_user_gid,
        cpu_quota_cores=resolved.sandbox_cpu_quota_cores,
        memory_mb=resolved.sandbox_memory_mb,
        tmpfs_tmp_mb=resolved.sandbox_tmpfs_tmp_mb,
        workspace_mb=resolved.sandbox_workspace_mb,
        pids_limit=resolved.sandbox_pids_limit,
        ulimit_nofile=resolved.sandbox_ulimit_nofile,
        ulimit_fsize_bytes=resolved.sandbox_ulimit_fsize_bytes,
        timeout_seconds=timeout_seconds or resolved.sandbox_regression_test_timeout_seconds,
        isolation_mode=capabilities.isolation_mode,
        development_only=capabilities.development_only,
        runtime="runsc" if capabilities.gvisor_available else None,
    )


def build_scanner_profile(
    *,
    capabilities: DockerCapabilities,
    cfg: Settings | None = None,
) -> SandboxProfile:
    """Build the locked-down offline scanner container profile (network_mode=none)."""
    resolved = cfg or get_settings()
    _validate_platform_enforcement(
        capabilities,
        require_gvisor=resolved.aegis_sandbox_require_gvisor,
    )
    return SandboxProfile(
        name="aegis-scanner-offline",
        image_ref=resolved.sandbox_scanner_image,
        user_uid=resolved.sandbox_user_uid,
        user_gid=resolved.sandbox_user_gid,
        cpu_quota_cores=resolved.sandbox_cpu_quota_cores,
        memory_mb=resolved.sandbox_scanner_memory_mb,
        tmpfs_tmp_mb=resolved.sandbox_tmpfs_tmp_mb,
        workspace_mb=resolved.sandbox_workspace_mb,
        pids_limit=resolved.sandbox_pids_limit,
        ulimit_nofile=max(resolved.sandbox_ulimit_nofile, 512),
        ulimit_fsize_bytes=resolved.sandbox_ulimit_fsize_bytes,
        timeout_seconds=resolved.sandbox_scanner_timeout_seconds,
        isolation_mode=capabilities.isolation_mode,
        development_only=capabilities.development_only,
        runtime="runsc" if capabilities.gvisor_available else None,
    )

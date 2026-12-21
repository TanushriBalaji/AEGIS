"""Docker daemon capability detection and isolation mode classification (D2)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


ISOLATION_MODE_GVISOR = "gvisor"
ISOLATION_MODE_DOCKER_HARDENED_DEV = "docker_hardened_dev"


class SandboxIsolationError(RuntimeError):
    """Raised when required isolation controls (e.g., gVisor) are unavailable."""


@dataclass(frozen=True)
class DockerCapabilities:
    server_version: str
    os_name: str
    architecture: str
    storage_driver: str
    cgroup_version: str
    available_runtimes: tuple[str, ...]
    default_runtime: str
    gvisor_available: bool
    seccomp_available: bool
    apparmor_available: bool
    memory_limit_supported: bool
    swap_limit_supported: bool
    pids_limit_supported: bool
    cpu_quota_supported: bool
    isolation_mode: str
    development_only: bool


def classify_docker_capabilities(
    info: dict[str, Any],
    *,
    require_gvisor: bool = False,
) -> DockerCapabilities:
    """Pure classifier over Docker `client.info()` payload."""
    runtimes_raw = info.get("Runtimes") or {}
    runtimes = tuple(sorted(str(k) for k in runtimes_raw.keys())) if isinstance(runtimes_raw, dict) else ()
    gvisor_available = "runsc" in runtimes

    sec_opts_raw = info.get("SecurityOptions") or []
    sec_opts = [str(opt).lower() for opt in sec_opts_raw] if isinstance(sec_opts_raw, list) else []
    seccomp_available = any("seccomp" in opt for opt in sec_opts)
    apparmor_available = any("apparmor" in opt for opt in sec_opts)

    if require_gvisor and not gvisor_available:
        raise SandboxIsolationError(
            "AEGIS_SANDBOX_REQUIRE_GVISOR=true but 'runsc' runtime is not available on this Docker host."
        )

    isolation_mode = ISOLATION_MODE_GVISOR if gvisor_available else ISOLATION_MODE_DOCKER_HARDENED_DEV
    development_only = not gvisor_available

    return DockerCapabilities(
        server_version=str(info.get("ServerVersion") or "unknown"),
        os_name=str(info.get("OperatingSystem") or "unknown"),
        architecture=str(info.get("Architecture") or "unknown"),
        storage_driver=str(info.get("Driver") or "unknown"),
        cgroup_version=str(info.get("CgroupVersion") or "unknown"),
        available_runtimes=runtimes,
        default_runtime=str(info.get("DefaultRuntime") or "runc"),
        gvisor_available=gvisor_available,
        seccomp_available=seccomp_available,
        apparmor_available=apparmor_available,
        memory_limit_supported=bool(info.get("MemoryLimit", False)),
        swap_limit_supported=bool(info.get("SwapLimit", False)),
        pids_limit_supported=bool(info.get("PidsLimit", False)),
        cpu_quota_supported=bool(info.get("CpuCfsQuota", False)),
        isolation_mode=isolation_mode,
        development_only=development_only,
    )

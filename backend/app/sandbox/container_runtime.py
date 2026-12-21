"""Single Docker SDK entrypoint and locked-down container runtime for Phase 6 (D1, D2, D3, D4).

SECURITY INVARIANTS:
1. This module is the ONLY file under ``backend/app/`` permitted to import the
   ``docker`` SDK (enforced by static AST unit test).
2. All sandbox container creation flows through ``_create_locked_container()``
   which builds a fixed, immutable HostConfig with zero host bind mounts,
   ``network_mode="none"``, ``read_only=True``, ``cap_drop=["ALL"]``,
   ``no-new-privileges:true``, non-root numeric UID:GID, cgroup memory/swap/
   PIDs/CPU limits, ulimits, and size-capped tmpfs for ``/tmp`` and ``/workspace``.
3. Immediately after creation (BEFORE ``start()``), ``verify_container_inspect()``
   inspects the created container and fails closed (destroying it and raising
   ``SandboxInspectError``) if any security property deviates from the profile.
4. Every ``put_archive`` and ``get_archive`` transfer passes through
   ``app.sandbox.tar_validator`` (enforced by static AST unit test).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
import time
from typing import Any
import uuid

import docker
from docker.errors import APIError, DockerException, NotFound
from docker.types import Ulimit
from requests.exceptions import ReadTimeout

from app.core.config import Settings, get_settings
from app.processing.redaction import build_default_redactor
from app.sandbox.capabilities import DockerCapabilities, classify_docker_capabilities
from app.sandbox.profiles import SandboxProfile
from app.sandbox.tar_validator import (
    TarSecurityError,
    build_safe_dir_tar_bytes,
    build_safe_tar_bytes,
    extract_safe_tar_to_dict,
)

logger = logging.getLogger(__name__)

SANDBOX_LABEL_KEY = "aegis.sandbox"
SANDBOX_LABEL_VALUE = "1"
SANDBOX_EXECUTION_ID_LABEL = "aegis.execution_id"
SANDBOX_EXPIRES_AT_LABEL = "aegis.expires_at"
SANDBOX_STAGE_LABEL = "aegis.stage"
SANDBOX_DB_SCOPE_LABEL = "aegis.db_scope"


def _db_scope_from_url(database_url: str | None) -> str:
    """Return a non-secret DB scope tag (database name only, e.g. 'aegis_db' or 'sqlite')."""
    raw = (database_url or "").strip()
    if not raw or raw.startswith("sqlite"):
        return "sqlite"
    tail = raw.rsplit("/", 1)[-1].split("?", 1)[0].strip()
    return tail[:64] or "default"

_CONTAINER_NAME_PREFIX = "aegis-sbx-"
_VOLUME_NAME_PREFIX = "aegis-sbx-vol-"


class SandboxInspectError(RuntimeError):
    """Raised when post-create container inspect detects any security profile deviation."""


class SandboxRuntimeError(RuntimeError):
    """Raised on Docker proxy or container runtime infrastructure failures."""


@dataclass(frozen=True)
class SandboxRunResult:
    execution_id: str
    container_id: str | None
    exit_code: int | None
    oom_killed: bool
    timed_out: bool
    duration_ms: float
    inspect_verified: bool
    inspect_snapshot: dict[str, Any]
    stdout_excerpt: str
    stderr_excerpt: str
    log_sha256: str
    log_truncated: bool
    extracted_files: dict[str, bytes]
    cleanup_succeeded: bool
    cleanup_attempts: int
    cleanup_error: str | None
    isolation_mode: str
    development_only_isolation: bool


def probe_docker_proxy(
    *,
    proxy_url: str | None = None,
    timeout_seconds: int | None = None,
    require_gvisor: bool | None = None,
) -> DockerCapabilities:
    """Connect to the internal docker-socket-proxy and classify host isolation capabilities."""
    cfg = get_settings()
    url = proxy_url or cfg.sandbox_docker_proxy_url
    timeout = timeout_seconds if timeout_seconds is not None else cfg.sandbox_docker_timeout_seconds
    req_gvisor = require_gvisor if require_gvisor is not None else cfg.aegis_sandbox_require_gvisor

    client = docker.DockerClient(base_url=url, timeout=timeout)
    try:
        info = client.info()
        return classify_docker_capabilities(info, require_gvisor=req_gvisor)
    finally:
        client.close()


def verify_container_inspect(
    inspect_data: Mapping[str, Any],
    profile: SandboxProfile,
) -> dict[str, Any]:
    """Pure fail-closed verifier over Docker ``container.attrs`` immediately after creation.

    Raises ``SandboxInspectError`` if any required isolation control deviates.
    Returns a bounded summary snapshot safe to persist in ``sandbox_executions``.
    """
    errors: list[str] = []
    config = inspect_data.get("Config") or {}
    host_cfg = inspect_data.get("HostConfig") or {}
    mounts = inspect_data.get("Mounts") or []

    expected_user = f"{profile.user_uid}:{profile.user_gid}"
    actual_user = str(config.get("User") or "")
    if actual_user != expected_user or profile.user_uid == 0 or profile.user_gid == 0:
        errors.append(f"User mismatch: expected '{expected_user}', got '{actual_user}'")

    if host_cfg.get("Privileged") is not False:
        errors.append(f"Privileged must be False (got {host_cfg.get('Privileged')!r})")

    if host_cfg.get("ReadonlyRootfs") is not True:
        errors.append(f"ReadonlyRootfs must be True (got {host_cfg.get('ReadonlyRootfs')!r})")

    if host_cfg.get("NetworkMode") != "none":
        errors.append(f"NetworkMode must be 'none' (got {host_cfg.get('NetworkMode')!r})")

    cap_drop = [str(c).upper() for c in (host_cfg.get("CapDrop") or [])]
    cap_add = list(host_cfg.get("CapAdd") or [])
    if "ALL" not in cap_drop:
        errors.append(f"CapDrop must include 'ALL' (got {cap_drop!r})")
    if cap_add:
        errors.append(f"CapAdd must be empty (got {cap_add!r})")

    sec_opts = [str(s) for s in (host_cfg.get("SecurityOpt") or [])]
    if not any("no-new-privileges" in s for s in sec_opts):
        errors.append(f"SecurityOpt must enforce no-new-privileges (got {sec_opts!r})")

    expected_mem = int(profile.memory_mb) * 1024 * 1024
    if host_cfg.get("Memory") != expected_mem:
        errors.append(f"Memory limit mismatch: expected {expected_mem}, got {host_cfg.get('Memory')!r}")
    if host_cfg.get("MemorySwap") != expected_mem:
        errors.append(f"MemorySwap must equal Memory (no swap): expected {expected_mem}, got {host_cfg.get('MemorySwap')!r}")

    if host_cfg.get("PidsLimit") != profile.pids_limit:
        errors.append(f"PidsLimit mismatch: expected {profile.pids_limit}, got {host_cfg.get('PidsLimit')!r}")

    expected_nano_cpus = int(profile.cpu_quota_cores * 1_000_000_000)
    if host_cfg.get("NanoCpus") != expected_nano_cpus:
        errors.append(f"NanoCpus mismatch: expected {expected_nano_cpus}, got {host_cfg.get('NanoCpus')!r}")

    if host_cfg.get("AutoRemove") is not False:
        errors.append("AutoRemove must be False (reconciler owns cleanup)")

    if host_cfg.get("Devices"):
        errors.append(f"Devices must be empty (got {host_cfg.get('Devices')!r})")

    if str(host_cfg.get("PidMode") or "") not in ("", "private"):
        errors.append(f"Host PID namespace forbidden (PidMode={host_cfg.get('PidMode')!r})")
    if str(host_cfg.get("IpcMode") or "") == "host":
        errors.append("Host IPC namespace forbidden")
    if str(host_cfg.get("UTSMode") or "") == "host":
        errors.append("Host UTS namespace forbidden")

    # Zero host bind mounts allowed anywhere
    for bind_spec in (host_cfg.get("Binds") or []):
        spec_str = str(bind_spec)
        if spec_str.startswith("/") or ":\\" in spec_str or ":/" in spec_str:
            # Named volumes look like "aegis-sbx-vol-...:/input:ro", never starting with "/" or drive
            if not spec_str.startswith(_VOLUME_NAME_PREFIX):
                errors.append(f"Host bind mount forbidden: {spec_str}")
    for m in mounts:
        if isinstance(m, Mapping) and str(m.get("Type") or "").lower() == "bind":
            errors.append(f"Bind mount detected in Mounts: {m.get('Destination')}")

    tmpfs_map = host_cfg.get("Tmpfs") or {}
    if "/tmp" not in tmpfs_map or "/workspace" not in tmpfs_map:
        errors.append(f"Both /tmp and /workspace must be size-capped tmpfs mounts (got {list(tmpfs_map.keys())!r})")
    else:
        if f"size={profile.workspace_mb}m" not in str(tmpfs_map["/workspace"]):
            errors.append(f"/workspace tmpfs missing size={profile.workspace_mb}m cap")
        if f"size={profile.tmpfs_tmp_mb}m" not in str(tmpfs_map["/tmp"]):
            errors.append(f"/tmp tmpfs missing size={profile.tmpfs_tmp_mb}m cap")

    labels = config.get("Labels") or {}
    if labels.get(SANDBOX_LABEL_KEY) != SANDBOX_LABEL_VALUE:
        errors.append("Missing required aegis.sandbox=1 label")
    if not labels.get(SANDBOX_EXECUTION_ID_LABEL) or not labels.get(SANDBOX_EXPIRES_AT_LABEL):
        errors.append("Missing required aegis.execution_id or aegis.expires_at label")

    if profile.runtime and str(host_cfg.get("Runtime") or "") != profile.runtime:
        errors.append(f"Runtime mismatch: expected {profile.runtime!r}, got {host_cfg.get('Runtime')!r}")

    if errors:
        raise SandboxInspectError("; ".join(errors))

    return {
        "user": actual_user,
        "privileged": host_cfg.get("Privileged"),
        "readonly_rootfs": host_cfg.get("ReadonlyRootfs"),
        "network_mode": host_cfg.get("NetworkMode"),
        "cap_drop": cap_drop,
        "security_opt": sec_opts,
        "memory_bytes": host_cfg.get("Memory"),
        "memory_swap_bytes": host_cfg.get("MemorySwap"),
        "pids_limit": host_cfg.get("PidsLimit"),
        "nano_cpus": host_cfg.get("NanoCpus"),
        "runtime": host_cfg.get("Runtime") or "runc",
        "tmpfs": dict(tmpfs_map),
        "isolation_mode": profile.isolation_mode,
        "development_only": profile.development_only,
    }


def _create_locked_container(
    client: docker.DockerClient,
    *,
    profile: SandboxProfile,
    execution_id: str,
    stage_name: str,
    command: Sequence[str],
    expires_at: datetime,
    volumes: Mapping[str, dict[str, str]] | None = None,
    environment: Mapping[str, str] | None = None,
    db_scope: str = "default",
) -> tuple[Any, dict[str, Any]]:
    """THE single sandbox container creation function with immediate fail-closed inspect."""
    mem_str = f"{profile.memory_mb}m"
    labels = {
        SANDBOX_LABEL_KEY: SANDBOX_LABEL_VALUE,
        SANDBOX_EXECUTION_ID_LABEL: execution_id,
        SANDBOX_EXPIRES_AT_LABEL: expires_at.astimezone(timezone.utc).isoformat(),
        SANDBOX_STAGE_LABEL: stage_name[:64],
        SANDBOX_DB_SCOPE_LABEL: db_scope[:64],
    }
    create_kwargs: dict[str, Any] = {
        "image": profile.image_ref,
        "name": f"{_CONTAINER_NAME_PREFIX}{execution_id}-{uuid.uuid4().hex[:6]}",
        "command": list(command),
        "user": f"{profile.user_uid}:{profile.user_gid}",
        "working_dir": "/workspace",
        "network_mode": "none",
        "read_only": True,
        "privileged": False,
        "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true"],
        "mem_limit": mem_str,
        "memswap_limit": mem_str,
        "pids_limit": profile.pids_limit,
        "nano_cpus": int(profile.cpu_quota_cores * 1_000_000_000),
        "ulimits": [
            Ulimit(name="nofile", soft=profile.ulimit_nofile, hard=profile.ulimit_nofile),
            Ulimit(name="fsize", soft=profile.ulimit_fsize_bytes, hard=profile.ulimit_fsize_bytes),
        ],
        "tmpfs": {
            "/tmp": (
                f"rw,noexec,nosuid,nodev,size={profile.tmpfs_tmp_mb}m,"
                f"uid={profile.user_uid},gid={profile.user_gid},mode=0755"
            ),
            "/workspace": (
                f"rw,nosuid,nodev,size={profile.workspace_mb}m,"
                f"uid={profile.user_uid},gid={profile.user_gid},mode=0755"
            ),
        },
        "auto_remove": False,
        "labels": labels,
        "environment": dict(environment or {}),
    }
    if volumes:
        create_kwargs["volumes"] = dict(volumes)
    if profile.runtime:
        create_kwargs["runtime"] = profile.runtime

    container = client.containers.create(**create_kwargs)
    try:
        container.reload()
        snapshot = verify_container_inspect(container.attrs, profile)
    except Exception:
        try:
            container.remove(force=True)
        except Exception:
            pass
        raise
    return container, snapshot


def _bounded_redacted_log(raw: bytes, max_bytes: int) -> tuple[str, bool]:
    truncated = len(raw) > max_bytes
    clipped = raw[:max_bytes]
    text = clipped.decode("utf-8", errors="replace")
    redacted = build_default_redactor(redact_pii=True).redact_text(text).value
    return redacted, truncated


def _read_bounded_archive_bytes(stream: Any, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    for chunk in stream:
        total += len(chunk)
        if total > max_bytes:
            raise TarSecurityError(f"Extracted container archive exceeds cap ({max_bytes} bytes)")
        chunks.append(chunk)
    return b"".join(chunks)


def _cleanup_resources(
    containers: Sequence[Any],
    volumes: Sequence[Any],
    *,
    retries: int = 3,
) -> tuple[bool, int, str | None]:
    attempts = 0
    last_error: str | None = None
    remaining_ctrs = [c for c in containers if c is not None]
    remaining_vols = [v for v in volumes if v is not None]

    for attempt in range(1, retries + 1):
        attempts = attempt
        next_ctrs: list[Any] = []
        for ctr in remaining_ctrs:
            try:
                ctr.remove(force=True)
            except NotFound:
                pass
            except Exception as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                next_ctrs.append(ctr)
        remaining_ctrs = next_ctrs

        next_vols: list[Any] = []
        for vol in remaining_vols:
            try:
                vol.remove(force=True)
            except NotFound:
                pass
            except Exception as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                next_vols.append(vol)
        remaining_vols = next_vols

        if not remaining_ctrs and not remaining_vols:
            return True, attempts, None
        time.sleep(0.2 * attempt)

    return False, attempts, last_error


class SandboxContainerRuntime:
    """Executes one isolated command inside a disposable, inspect-verified sandbox container."""

    def __init__(self, *, cfg: Settings | None = None) -> None:
        self._cfg = cfg or get_settings()

    def _client(self) -> docker.DockerClient:
        return docker.DockerClient(
            base_url=self._cfg.sandbox_docker_proxy_url,
            timeout=self._cfg.sandbox_docker_timeout_seconds,
        )

    def run_in_sandbox(
        self,
        *,
        profile: SandboxProfile,
        command: Sequence[str],
        execution_id: str | None = None,
        stage_name: str = "exec",
        input_files: Mapping[str, bytes] | None = None,
        extract_paths: Sequence[str] = (),
        environment: Mapping[str, str] | None = None,
        timeout_seconds: int | None = None,
        cancel_check: Any | None = None,
    ) -> SandboxRunResult:
        """Provision, verify, run, extract validated outputs, and deterministically destroy sandbox."""
        exec_id = execution_id or uuid.uuid4().hex[:12]
        effective_timeout = int(timeout_seconds or profile.timeout_seconds)
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(seconds=self._cfg.sandbox_max_execution_lifetime_seconds)

        client = self._client()
        in_vol = None
        out_vol = None
        stage_ctr = None
        sbx_ctr = None
        started = time.monotonic()

        try:
            db_scope = _db_scope_from_url(self._cfg.database_url)
            volumes: dict[str, dict[str, str]] = {}
            vol_labels = {
                SANDBOX_LABEL_KEY: SANDBOX_LABEL_VALUE,
                SANDBOX_EXECUTION_ID_LABEL: exec_id,
                SANDBOX_EXPIRES_AT_LABEL: expires_at.isoformat(),
                SANDBOX_DB_SCOPE_LABEL: db_scope,
            }

            need_input = bool(input_files)
            need_output = bool(extract_paths)

            if need_input or need_output:
                stage_vols: dict[str, dict[str, str]] = {}
                if need_input:
                    in_vol_name = f"{_VOLUME_NAME_PREFIX}in-{exec_id}-{uuid.uuid4().hex[:6]}"
                    in_vol = client.volumes.create(name=in_vol_name, labels=vol_labels)
                    stage_vols[in_vol_name] = {"bind": "/input", "mode": "rw"}
                    volumes[in_vol_name] = {"bind": "/input", "mode": "ro"}
                if need_output:
                    out_vol_name = f"{_VOLUME_NAME_PREFIX}out-{exec_id}-{uuid.uuid4().hex[:6]}"
                    out_vol = client.volumes.create(name=out_vol_name, labels=vol_labels)
                    stage_vols[out_vol_name] = {"bind": "/aegis-out", "mode": "rw"}
                    volumes[out_vol_name] = {"bind": "/aegis-out", "mode": "rw"}

                # Never-started staging container populates /input and initializes /aegis-out/artifacts
                stage_ctr, _ = _create_locked_container(
                    client,
                    profile=profile,
                    execution_id=exec_id,
                    stage_name="stage",
                    command=["true"],
                    expires_at=expires_at,
                    volumes=stage_vols,
                    db_scope=db_scope,
                )
                if need_input and input_files is not None:
                    safe_in_tar = build_safe_tar_bytes(
                        input_files,
                        max_bytes=self._cfg.sandbox_max_archive_bytes,
                        max_files=self._cfg.sandbox_max_archive_files,
                        uid=profile.user_uid,
                        gid=profile.user_gid,
                    )
                    stage_ctr.put_archive("/input", safe_in_tar)
                if need_output:
                    safe_out_dir_tar = build_safe_dir_tar_bytes(
                        "artifacts",
                        uid=profile.user_uid,
                        gid=profile.user_gid,
                        mode=0o755,
                    )
                    stage_ctr.put_archive("/aegis-out", safe_out_dir_tar)

                stage_ctr.remove(force=True)
                stage_ctr = None

            # Wrap command to copy /input (ro) into /workspace (size-capped tmpfs) if input was provided
            effective_cmd: list[str]
            if need_input:
                cmd_json = json.dumps(list(command))
                bootstrap = (
                    "import json, shutil, subprocess, sys; "
                    "shutil.copytree('/input', '/workspace', dirs_exist_ok=True); "
                    f"p = subprocess.run(json.loads({cmd_json!r}), cwd='/workspace'); "
                    "sys.exit(p.returncode)"
                )
                effective_cmd = ["python", "-c", bootstrap]
            else:
                effective_cmd = list(command)

            sbx_ctr, inspect_snapshot = _create_locked_container(
                client,
                profile=profile,
                execution_id=exec_id,
                stage_name=stage_name,
                command=effective_cmd,
                expires_at=expires_at,
                volumes=volumes or None,
                environment=environment,
                db_scope=db_scope,
            )
            container_id = sbx_ctr.id
            sbx_ctr.start()

            timed_out = False
            exit_code: int | None = None
            deadline = time.monotonic() + effective_timeout

            if cancel_check is None:
                try:
                    wait_res = sbx_ctr.wait(timeout=effective_timeout)
                    exit_code = int(wait_res.get("StatusCode", -1))
                except (ReadTimeout, TimeoutError, Exception) as exc:
                    if isinstance(exc, (ReadTimeout, TimeoutError)) or "timed out" in str(exc).lower():
                        timed_out = True
                        try:
                            sbx_ctr.kill()
                        except Exception:
                            pass
                        try:
                            wait_res = sbx_ctr.wait(timeout=5)
                            exit_code = int(wait_res.get("StatusCode", 137))
                        except Exception:
                            exit_code = 137
                    else:
                        raise
            else:
                # Poll in 0.5s slices so mid-test cancellation kills the container promptly
                while True:
                    if cancel_check():
                        try:
                            sbx_ctr.kill()
                        except Exception:
                            pass
                        exit_code = 137
                        break
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        timed_out = True
                        try:
                            sbx_ctr.kill()
                        except Exception:
                            pass
                        exit_code = 137
                        break
                    try:
                        wait_res = sbx_ctr.wait(timeout=min(0.5, remaining))
                        exit_code = int(wait_res.get("StatusCode", -1))
                        break
                    except (ReadTimeout, TimeoutError):
                        continue
                    except Exception as exc:
                        if "timed out" in str(exc).lower():
                            continue
                        raise

            sbx_ctr.reload()
            state = (sbx_ctr.attrs or {}).get("State") or {}
            oom_killed = bool(state.get("OOMKilled", False))

            raw_stdout = sbx_ctr.logs(stdout=True, stderr=False) or b""
            raw_stderr = sbx_ctr.logs(stdout=False, stderr=True) or b""
            log_sha = hashlib.sha256(raw_stdout + b"\n---STDERR---\n" + raw_stderr).hexdigest()
            max_log = self._cfg.sandbox_max_log_bytes
            stdout_excerpt, out_trunc = _bounded_redacted_log(raw_stdout, max_log)
            stderr_excerpt, err_trunc = _bounded_redacted_log(raw_stderr, max_log)

            extracted: dict[str, bytes] = {}
            for rel_out in extract_paths:
                cleaned = rel_out.strip().lstrip("/")
                if not cleaned or ".." in cleaned.split("/"):
                    raise TarSecurityError(f"Invalid extract path: {rel_out!r}")
                try:
                    stream, _ = sbx_ctr.get_archive(f"/aegis-out/artifacts/{cleaned}")
                    raw_tar = _read_bounded_archive_bytes(stream, self._cfg.sandbox_max_archive_bytes)
                    files_map = extract_safe_tar_to_dict(
                        raw_tar,
                        max_bytes=self._cfg.sandbox_max_archive_bytes,
                        max_files=self._cfg.sandbox_max_archive_files,
                    )
                    for fname, fbytes in files_map.items():
                        extracted[fname] = fbytes
                except NotFound:
                    continue

            duration_ms = round((time.monotonic() - started) * 1000.0, 2)
            cleanup_ok, cleanup_attempts, cleanup_err = _cleanup_resources(
                [stage_ctr, sbx_ctr],
                [in_vol, out_vol],
            )
            stage_ctr = sbx_ctr = in_vol = out_vol = None

            return SandboxRunResult(
                execution_id=exec_id,
                container_id=container_id,
                exit_code=exit_code,
                oom_killed=oom_killed,
                timed_out=timed_out,
                duration_ms=duration_ms,
                inspect_verified=True,
                inspect_snapshot=inspect_snapshot,
                stdout_excerpt=stdout_excerpt,
                stderr_excerpt=stderr_excerpt,
                log_sha256=log_sha,
                log_truncated=out_trunc or err_trunc,
                extracted_files=extracted,
                cleanup_succeeded=cleanup_ok,
                cleanup_attempts=cleanup_attempts,
                cleanup_error=cleanup_err,
                isolation_mode=profile.isolation_mode,
                development_only_isolation=profile.development_only,
            )
        except (SandboxInspectError, TarSecurityError):
            raise
        except (APIError, DockerException) as exc:
            raise SandboxRuntimeError(f"Docker sandbox runtime error: {type(exc).__name__}") from exc
        finally:
            _cleanup_resources([stage_ctr, sbx_ctr], [in_vol, out_vol])
            client.close()

    def list_aegis_sandbox_resources(self) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """List ONLY containers and volumes carrying the ``aegis.sandbox=1`` label."""
        client = self._client()
        try:
            ctrs = [
                {
                    "id": c.id,
                    "name": c.name,
                    "status": c.status,
                    "labels": dict((c.attrs.get("Config") or {}).get("Labels") or {}),
                }
                for c in client.containers.list(
                    all=True,
                    filters={"label": f"{SANDBOX_LABEL_KEY}={SANDBOX_LABEL_VALUE}"},
                )
            ]
            vols = [
                {
                    "name": v.name,
                    "labels": dict((v.attrs or {}).get("Labels") or {}),
                }
                for v in client.volumes.list(
                    filters={"label": f"{SANDBOX_LABEL_KEY}={SANDBOX_LABEL_VALUE}"},
                )
            ]
            return ctrs, vols
        finally:
            client.close()

    def force_remove_labelled_resource(self, *, container_id: str | None = None, volume_name: str | None = None) -> bool:
        """Remove ONLY a container/volume verified to carry ``aegis.sandbox=1``."""
        client = self._client()
        try:
            if container_id:
                try:
                    c = client.containers.get(container_id)
                    labels = (c.attrs.get("Config") or {}).get("Labels") or {}
                    if labels.get(SANDBOX_LABEL_KEY) != SANDBOX_LABEL_VALUE:
                        raise SandboxRuntimeError("Refusing to remove container without aegis.sandbox=1 label")
                    c.remove(force=True)
                except NotFound:
                    pass
            if volume_name:
                try:
                    v = client.volumes.get(volume_name)
                    labels = (v.attrs or {}).get("Labels") or {}
                    if labels.get(SANDBOX_LABEL_KEY) != SANDBOX_LABEL_VALUE:
                        raise SandboxRuntimeError("Refusing to remove volume without aegis.sandbox=1 label")
                    v.remove(force=True)
                except NotFound:
                    pass
            return True
        finally:
            client.close()

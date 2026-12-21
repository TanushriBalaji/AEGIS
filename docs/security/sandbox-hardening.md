# Phase 6 Sandbox Hardening & Platform Boundaries

This document specifies the enforced container isolation profile (`backend/app/sandbox/container_runtime.py` + `profiles.py`), what Docker Desktop (WSL2) **cannot** provide, and the compensating controls verified by real-container hostile tests (`backend/tests/integration/test_phase6_sandbox_isolation.py`).

## Enforced Container Profile (Verified Fail-Closed by Post-Create Inspect)

Every sandbox container (and its never-started `/input` staging helper) is created exclusively through `_create_locked_container()` and immediately verified by `verify_container_inspect()` before `start()`:

| Control | Enforced Value | Verification |
|---|---|---|
| User | Non-root numeric `65534:65534` (`nobody`) | Inspect `Config.User` (rejects `0` or root) |
| Privilege escalation | `Privileged=false`, `SecurityOpt=["no-new-privileges:true"]` | Inspect `HostConfig` |
| Linux capabilities | `CapDrop=["ALL"]`, `CapAdd=[]` | Inspect `HostConfig` + in-container `CapEff == 0x0` |
| Root filesystem | `ReadonlyRootfs=true` | Inspect `HostConfig` + write to `/etc` rejected |
| Writable mounts | Size-capped `tmpfs` `/tmp` (`64 MB`, `noexec,nosuid,nodev`) and `/workspace` (`128 MB`, `nosuid,nodev`), plus per-execution `/aegis-out` volume | Inspect `HostConfig.Tmpfs` & `Mounts` (zero `bind` mounts) |
| Network | `NetworkMode=none` | Inspect `HostConfig` + real probes (DNS, `1.1.1.1`, host gateway, `169.254.169.254`, Compose `db`/`rabbitmq`/`backend` by name & IP) |
| Namespaces & devices | No host PID/IPC/UTS/network namespaces; `Devices=[]` | Inspect `HostConfig` |
| Resource limits | `Memory == MemorySwap` (no swap), `PidsLimit=128`, `NanoCpus` quota, `ulimits` (`nofile=256`, `fsize=10 MB`) | Inspect `HostConfig` + fork bomb, OOM bomb, CPU loop, disk-fill tests |
| Cleanup & labels | `AutoRemove=false`; labels `aegis.sandbox=1`, `aegis.execution_id`, `aegis.expires_at`, `aegis.stage`, `aegis.db_scope` | Reconciler sweeps ONLY `aegis.sandbox=1` labelled resources |
| Tar archive safety | All `put_archive`/`get_archive` routed through `tar_validator.py` | Rejects absolute paths, `..`, symlinks/hardlinks outside root, devices, setuid/setgid, file-count & byte caps |
| Secret isolation | Zero AEGIS env vars, zero `.env` mounts, zero Docker socket | Verified inside sandbox via SHA-256 hash probe (`test_s9_aegis_secrets_and_signing_key_absent_from_sandbox`) |

## What Docker Desktop (WSL2) Cannot Provide

1. **No gVisor (`runsc`) kernel sandbox:**
   - Docker Desktop on Windows/WSL2 exposes only the standard `runc` OCI runtime. Containers share the WSL2 Linux kernel.
   - **Compensating control:** `capabilities.py` probes Docker runtimes at startup, records `isolation_mode="docker_hardened_dev"` and `development_only_isolation=true` on every run and report, caps outcomes at `VERIFIED_WITH_WARNINGS` (never plain `VERIFIED`), and requires `HUMAN_DEV_ISOLATION_ACK` in the Phase 7 handoff. Setting `AEGIS_SANDBOX_REQUIRE_GVISOR=true` causes the worker to fail closed and refuse execution.
2. **No AppArmor LSM profiles:**
   - The WSL2 kernel does not ship with AppArmor enabled (`apparmor` absent from `SecurityOptions`).
   - **Compensating control:** Default Docker seccomp profile, `cap_drop=ALL`, `no-new-privileges:true`, `ReadonlyRootfs=true`, non-root UID `65534`, and `network_mode=none`.
3. **Workspace disk cap enforced via `tmpfs` (RAM-backed):**
   - Docker overlay2/named volumes on WSL2 do not enforce per-volume `size=` quotas reliably without XFS `pquota`.
   - **Compensating control:** `/workspace` is a size-capped `tmpfs` (`sandbox_workspace_mb=128`), and `config.py` enforces `sandbox_tmpfs_tmp_mb + sandbox_workspace_mb + 128 <= sandbox_memory_mb` so tmpfs usage is strictly bounded inside the container's cgroup memory limit. Disk-fill containment is verified on a real container.
4. **`/workspace` is NOT mounted `noexec`:**
   - `/tmp` is mounted `noexec,nosuid,nodev`, while `/workspace` is mounted `rw,nosuid,nodev` (without `noexec`) so Python/pytest test runners and native extension wheels or repo-local scripts invoked by tests can execute inside `/workspace` while still constrained by non-root UID `65534`, `cap_drop=ALL`, `network_mode=none`, and `ReadonlyRootfs=true`.
5. **Docker Socket Proxy Caveats:**
   - Mounting `/var/run/docker.sock:ro` does **not** restrict write API calls over the Unix socket; `tecnativa/docker-socket-proxy:0.3.0` filters by HTTP endpoint only (`CONTAINERS`, `POST`, `VOLUMES`, `INFO`, `VERSION`, `PING`) and **cannot inspect request bodies**.
   - Therefore proxy access is treated as root-equivalent on the Docker VM; only `sandbox-worker` can reach the proxy on internal network `aegis_sandbox_control`, and all container creation is funneled through `_create_locked_container()` + post-create `verify_container_inspect()`.
6. **Sandbox Images Unsigned & Unscanned:**
   - Local pinned images (`aegis-sandbox-python-demo-shop:1.0.0`, `aegis-sandbox-scanner:1.0.0`) are built from pinned Dockerfiles under `infrastructure/sandbox/` but are not cryptographically signed (cosign) or scanned by an external registry pipeline.

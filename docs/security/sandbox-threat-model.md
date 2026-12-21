# AEGIS Phase 6: Sandbox Execution Threat Model

**Status:** Phase 6 Baseline (Milestone S1)  
**Scope:** Disposable container execution of untrusted AI-generated patches, regression tests, and repository test suites for Python repositories.

---

## 1. Security Objective

Phase 6 executes **untrusted, potentially hostile code** (LLM-generated patches, LLM-generated regression tests, and target repository source/tests) to determine whether a proposed remediation reproduces the original defect, fixes it without regressions, and introduces no new security vulnerabilities or secrets.

No generated or repository code is ever executed on the host, inside the FastAPI `backend` process, inside any worker holding AEGIS credentials, or with access to AEGIS secrets, databases, message queues, or external networks.

---

## 2. Assets to Protect

| Asset | Location | Impact if Compromised |
|---|---|---|
| Host OS & Docker daemon | Windows host / WSL2 VM / `/var/run/docker.sock` | Full host takeover, arbitrary container creation |
| AEGIS credentials & secrets | `.env`, `backend` / worker env vars (`DATABASE_URL`, `RABBITMQ_URL`, `JWT_SECRET_KEY`, `OPENAI_API_KEY`, `REMEDIATION_HANDOFF_SIGNING_KEY`) | Forged handoffs, DB exfiltration, unauthorized API/LLM access |
| AEGIS PostgreSQL (`aegis_db`), RabbitMQ, Qdrant | Compose internal network | Tampering with incidents/proposals/audit trails, DoS |
| Registered local repositories | Mounted read-only at `/repos` | Supply-chain corruption of source repositories |
| Phase 5/6/7 audit & validation integrity | Append-only DB tables, HMAC-signed handoffs | False `VERIFIED` decisions allowing unsafe patches downstream |
| Host compute resources | CPU, RAM, PIDs, disk I/O | Host starvation / denial of service |

---

## 3. Trust Boundaries

1. **Untrusted Input Boundary (Phase 5 -> Phase 6):**
   - Signed handoff manifest, unified diff, regression test code, and repository files are all treated as hostile until independently verified (`verify_handoff()` HMAC-SHA256, DB row cross-checks, base-commit verification, pure-Python patch application, and independent SHA-256 comparison).
   - Tampering or state mismatch blocks execution **before any container is created**.

2. **Control Plane vs. Execution Plane (`sandbox-worker` -> `docker-socket-proxy` -> Sandbox Container):**
   - `backend`, `worker`, `detection-worker`, `investigation-worker`, and `remediation-worker` have **zero access** to `/var/run/docker.sock` and are **not** connected to the internal `aegis_sandbox_control` network.
   - Only `docker-socket-proxy` mounts `/var/run/docker.sock:ro`, exposing a minimal endpoint allowlist on `aegis_sandbox_control` (`internal: true`, no published ports).
   - **Important socket-proxy caveats:**
     - **Proxy access is root-equivalent on the Docker VM:** any caller able to reach `POST /containers/create` through the proxy could theoretically request a privileged container if not constrained in code. Therefore, untrusted/generated code MUST NEVER run inside `sandbox-worker`.
     - **A `:ro` bind mount on `/var/run/docker.sock` does NOT restrict Docker API writes:** Unix domain socket `connect()` and HTTP `POST`/`DELETE` requests still succeed through a read-only mount; `:ro` only prevents unlinking or replacing the socket file path inside the proxy container.
     - **The HTTP socket proxy cannot validate JSON request bodies** (it filters only URL path prefixes and HTTP verbs). Because of this, **all** Docker SDK calls are isolated to one module (`backend/app/sandbox/container_runtime.py`, enforced by static AST test), all container creation flows through one function that builds a fixed immutable `HostConfig`, and immediately after creation `docker inspect` verifies every security property and fails closed (destroying the container and aborting) on any mismatch.
   - Only `sandbox-worker` connects to `aegis_sandbox_control`. It never executes generated code inside its own process.

3. **File Transfer Boundary (Tar Archive API, No Host Bind Mounts):**
   - Zero host bind mounts are passed to sandbox containers (prevents host path exposure and Windows/OneDrive mount escapes).
   - Source trees and test outputs move exclusively via Docker archive tar streams and ephemeral per-execution storage.
   - Every tar archive is validated in both directions (rejecting absolute paths, `..` traversal, symlinks/hardlinks escaping root, device/FIFO nodes, excessive file count, and byte limits).

4. **Network Isolation Boundary:**
   - Every execution and scanner container runs with `network_mode=none` (loopback only; zero outbound internet, zero DNS, zero host gateway, zero cloud metadata `169.254.169.254`, zero access to AEGIS Compose services).
   - Dependencies and scanner rules/databases are baked into pinned images at build time.
   - Profile D (integration testing with dependent services) is **not implemented** in Phase 6.

---

## 4. Attacker Capabilities (Assumed Hostile Patch / Test / Repo)

An attacker who controls or poisons the patch, regression test, or repository content is assumed able to attempt:
- **Code execution payloads** inside pytest tests, `conftest.py`, module imports, or patched functions.
- **Container escape / privilege escalation:** `setuid`, capability abuse, device node creation (`mknod`), filesystem remounting, `/proc` or `/sys` tampering, Docker socket probing.
- **Data exfiltration / SSRF:** DNS lookups, raw TCP/UDP sockets, HTTP requests to external hosts, `169.254.169.254`, host gateway, or `backend`/`db`/`rabbitmq`/`qdrant`/`docker-socket-proxy`.
- **Resource exhaustion (DoS):** fork bombs, memory allocation bombs, infinite CPU loops, disk-fill attacks, stdout/stderr log flooding.
- **Filesystem / archive attacks:** writing to read-only rootfs, symlink escapes inside workspace, zip-slip / tar-slip payloads in extracted JUnit/output archives, modifying `.git` hooks (mitigated by `git archive` stripping `.git`).
- **Verification bypass:** tampering with handoff JSON/hashes, forging JUnit XML output via stdout (mitigated by parsing JUnit XML from the extracted archive only), or crafting a test that passes on original code (`DEFECT_NOT_REPRODUCED`).

---

## 5. Defense-in-Depth Controls & Platform Status

### Enforced Controls (Verified on Docker Desktop WSL2, Engine 29.8.0, cgroup v2)

| Layer | Control | Enforcement Mechanism |
|---|---|---|
| User isolation | Non-root numeric UID:GID (`65534:65534` / dedicated unprivileged UID) | `HostConfig` + post-create inspect |
| Privilege restriction | `privileged=false`, `cap_drop=["ALL"]`, `security_opt=["no-new-privileges:true"]` | `HostConfig` + post-create inspect |
| Syscall filtering | Docker builtin `seccomp` profile | Active (`SecurityOptions: seccomp,profile=builtin`) |
| Root filesystem | `read_only=true` rootfs | `HostConfig` + post-create inspect |
| Writable storage & disk cap | Size-capped `tmpfs` mounts (`/tmp` with `noexec,nosuid,nodev` and `/workspace` with `nosuid,nodev,size=...`) | Enforced by kernel tmpfs limit; **tmpfs size is explicitly accounted for inside the container's cgroup memory budget**. Note: `/workspace` is intentionally NOT mounted `noexec` because target repositories, pytest entrypoints, or native extensions inside `/workspace` may require execution; `/tmp` remains `noexec,nosuid,nodev`, and `/workspace` retains `nosuid,nodev`, non-root UID, `cap_drop=ALL`, `no-new-privileges`, `seccomp`, and `network_mode=none`. |
| Network isolation | `network_mode="none"` | Enforced (verified `Errno 101: Network is unreachable`) |
| Namespace isolation | No host PID/IPC/network/UTS namespaces; `cgroupns=private`; no devices | `HostConfig` + post-create inspect |
| Resource limits | `mem_limit` + `memswap_limit` (equal, no swap), `pids_limit`, `nano_cpus`, `ulimits` (`nofile`, `fsize`) | cgroup v2 enforced (verified OOM exit 137, `Errno 11` on fork, `cpu.max`) |
| Timeouts & output caps | Wall-clock timeout per phase with `kill()` + bounded log/archive byte caps | `container_runtime.py` |
| Lifecycle & cleanup | `auto_remove=false`, labels `aegis.sandbox=1`, `aegis.execution_id`, `aegis.expires_at`; `finally` cleanup + periodic reconciler | Reconciler removes only AEGIS-labelled terminal/expired resources |

### Missing Defense-in-Depth Layers on This Platform (Explicitly Recorded)

1. **gVisor (`runsc`) kernel sandbox is ABSENT** on Docker Desktop (WSL2). Available runtimes are `runc`, `io.containerd.runc.v2`, and `nvidia`.
   - **Risk:** Sandbox processes share the WSL2 Linux kernel with other containers; a Linux kernel zero-day inside the allowed seccomp syscall set could break container isolation.
   - **Compensating Controls:**
     - Startup capability probe sets `isolation_mode=docker_hardened_dev` and marks every execution as **development-only**.
     - The deterministic decision engine **caps `docker_hardened_dev` outcomes at `VERIFIED_WITH_WARNINGS`** — never plain `VERIFIED` — and Phase 7 handoff requires explicit human acknowledgement of development-only isolation.
     - Setting `AEGIS_SANDBOX_REQUIRE_GVISOR=true` forces `sandbox-worker` to **refuse execution** when `runsc` is unavailable.
     - Production deployments executing hostile untrusted code MUST run on a Linux host with gVisor (`runsc`) or microVM isolation (Kata/Firecracker).

2. **AppArmor MAC is ABSENT** in the Docker Desktop WSL2 kernel (`6.18.33.2-microsoft-standard-WSL2`, `SecurityOptions` lists only `seccomp` and `cgroupns`).
   - **Risk:** Mandatory Access Control path-level confinement (AppArmor) is not enforced by the kernel.
   - **Compensating Controls:** `cap_drop=ALL`, `no-new-privileges`, builtin `seccomp`, read-only rootfs, non-root numeric UID, `network_mode=none`, zero host bind mounts, and no devices.

3. **OverlayFS per-volume disk quota (`--storage-opt size=`) is unavailable** on Docker Desktop without XFS `pquota`.
   - **Compensating Control:** Writable `/workspace` and `/tmp` are backed by size-bounded `tmpfs` mounts whose combined size is budgeted inside `mem_limit`. If a profile cannot enforce its workspace disk cap, the runtime refuses to start the profile.

---

## 6. Test Signal Integrity (Repositories Without Baseline Tests)

Some target repositories (such as the `.fixtures/demo-shop` fixture, which contains `app/` and `README.md` with no `tests/` directory) have zero pre-existing tests.
- When the baseline full-suite run collects zero tests (pytest exit code `5` / `tests_collected == 0`), Phase 6 classifies the full-suite stage as **`NO_BASELINE_TESTS`** — **never** as a passing suite.
- The validation report explicitly records that zero pre-existing tests were found and that the generated regression test (failing on original code as `EXPECTED_FAILURE` and passing on patched code) is the **only** behavioral test signal.

---

## 7. Scanner Database Freshness Rule & Refresh Procedure

Because scanner containers run with `network_mode=none`, vulnerability databases (Trivy DB) and vendored Semgrep rules are baked into `aegis-sandbox-scanner:1.0.0` at image build time and recorded in `/opt/aegis-scanners/manifest.json` (`built_at_utc`, `trivy_db_metadata.UpdatedAt`, `trivy_db_sha256`, `semgrep_rules_sha256`).

- **Freshness thresholds (evaluated deterministically against the injected Clock):**
  - **Age <= 7 days:** Fresh; no freshness warning.
  - **7 days < Age <= 30 days:** Records a `SCANNER_DB_STALE` warning in the validation report (preventing plain `VERIFIED`; best outcome is `VERIFIED_WITH_WARNINGS`).
  - **Age > 30 days (or missing/unparseable timestamp):** Fails the scanner freshness check with **`ENVIRONMENT_FAILURE`** (never treats an unacceptably stale DB as clean).
- **Refresh procedure:**
  1. Rebuild the scanner image with no cache: `docker build --no-cache -t aegis-sandbox-scanner:1.0.0 infrastructure/sandbox/scanner`
  2. Verify the updated `UpdatedAt` timestamp and SHA-256 hashes: `docker run --rm --network=none --read-only --user 65534:65534 --cap-drop=ALL aegis-sandbox-scanner:1.0.0 cat /opt/aegis-scanners/manifest.json`
  3. Restart `sandbox-worker` if image metadata is cached: `docker compose restart sandbox-worker`

---

## 8. Residual Risks & Out-of-Scope Items

- **Kernel vulnerabilities:** Without gVisor/microVM, a kernel exploit reachable via default seccomp remains a residual risk (hence the mandatory `docker_hardened_dev` warning and refusal flag).
- **Unsigned & unscanned sandbox images:** The locally built `aegis-sandbox-python-demo-shop:1.0.0` and `aegis-sandbox-scanner:1.0.0` images are pinned by base-image digest and package versions, but are **not** cryptographically signed (e.g., Cosign/Sigstore) or vulnerability-scanned as part of the build pipeline.
- **Scanner DB freshness & offline scope:** Offline executed scanners are Semgrep (vendored Python rules), Gitleaks (`--no-git`), and Trivy (`fs --scanners vuln,misconfig --offline-scan`). `pip-audit` is **not run** under `network_mode=none` (recorded as `"not run (requires network)"` in every validation report so it never appears as passed); Python dependency CVE coverage comes exclusively from Trivy's vendored offline vulnerability database, governed by the freshness rule in Section 7.
- **No dynamic web/DAST or image-build scanning:** OWASP ZAP and container image builds are out of scope.
- **Python only:** Non-Python repositories are rejected at profile selection.
- **Validation never authorizes merge/deploy:** Even `VERIFIED` / `VERIFIED_WITH_WARNINGS` produces only a signed read-only Phase 7 handoff.

---

## 9. Standard Regression Command (Sandbox Suite)

Real-container isolation and execution tests must run inside `sandbox-worker` (the only service with proxy access):

```powershell
docker compose exec -T sandbox-worker pytest -m sandbox -v
```

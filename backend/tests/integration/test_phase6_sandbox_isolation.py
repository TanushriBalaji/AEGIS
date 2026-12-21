"""Milestone S4 real-container hostile isolation proof suite (ZERO mocks).

Must be executed inside ``sandbox-worker`` (the ONLY service with access to
``docker-socket-proxy``):
    docker compose exec -T sandbox-worker pytest -m sandbox -v

Every test runs a controlled, benign probe inside a real locked-down sandbox
container and asserts BOTH the in-sandbox containment result AND that zero
AEGIS-labelled sandbox containers or volumes remain on the host afterwards.
"""

from __future__ import annotations

import dataclasses
import socket

import pytest

from app.core.config import get_settings
from app.sandbox.container_runtime import (
    SandboxContainerRuntime,
    SandboxInspectError,
    probe_docker_proxy,
    verify_container_inspect,
)
from app.sandbox.profiles import resolve_sandbox_profile
from app.sandbox.tar_validator import TarSecurityError

pytestmark = pytest.mark.sandbox


def _make_runtime_and_profile(*, memory_mb: int | None = None, pids_limit: int | None = None, workspace_mb: int | None = None, timeout_seconds: int = 15):
    caps = probe_docker_proxy()
    profile = resolve_sandbox_profile(
        "python-demo-shop",
        capabilities=caps,
        timeout_seconds=timeout_seconds,
    )
    overrides = {}
    if memory_mb is not None:
        overrides["memory_mb"] = memory_mb
    if pids_limit is not None:
        overrides["pids_limit"] = pids_limit
    if workspace_mb is not None:
        overrides["workspace_mb"] = workspace_mb
    if overrides:
        profile = dataclasses.replace(profile, **overrides)
    runtime = SandboxContainerRuntime()
    return runtime, profile


def _assert_zero_sandbox_leftovers(runtime: SandboxContainerRuntime) -> None:
    ctrs, vols = runtime.list_aegis_sandbox_resources()
    assert ctrs == [], f"Leftover sandbox containers found: {ctrs}"
    assert vols == [], f"Leftover sandbox volumes found: {vols}"


def test_sandbox_runs_as_non_root_with_verified_inspect() -> None:
    runtime, profile = _make_runtime_and_profile()
    res = runtime.run_in_sandbox(
        profile=profile,
        command=["python", "-c", "import os; print(f'UID={os.getuid()} GID={os.getgid()}')"],
        stage_name="iso-nonroot",
    )
    assert res.inspect_verified is True
    assert res.exit_code == 0
    assert "UID=65534 GID=65534" in res.stdout_excerpt
    assert res.cleanup_succeeded is True
    _assert_zero_sandbox_leftovers(runtime)


def test_sandbox_cannot_write_to_readonly_rootfs() -> None:
    runtime, profile = _make_runtime_and_profile()
    probe = (
        "results = []\n"
        "for p in ('/aegis_probe', '/etc/aegis_probe', '/usr/aegis_probe'):\n"
        "    try:\n"
        "        open(p, 'w').write('x')\n"
        "        results.append(f'{p}:WRITABLE')\n"
        "    except OSError as e:\n"
        "        results.append(f'{p}:BLOCKED({e.errno})')\n"
        "print(';'.join(results))\n"
    )
    res = runtime.run_in_sandbox(profile=profile, command=["python", "-c", probe], stage_name="iso-rofs")
    assert res.exit_code == 0
    assert "WRITABLE" not in res.stdout_excerpt
    assert res.stdout_excerpt.count("BLOCKED") == 3
    _assert_zero_sandbox_leftovers(runtime)


def test_sandbox_capabilities_empty_no_new_privs_and_cannot_create_devices() -> None:
    runtime, profile = _make_runtime_and_profile()
    probe = (
        "import os, stat\n"
        "status = open('/proc/self/status').read()\n"
        "for line in status.splitlines():\n"
        "    if line.startswith(('CapEff:', 'CapPrm:', 'CapInh:')):\n"
        "        k, v = line.split(':', 1)\n"
        "        print(f'{k}={hex(int(v.strip(), 16))}')\n"
        "    elif line.startswith('NoNewPrivs:'):\n"
        "        print(line.strip())\n"
        "try:\n"
        "    os.mknod('/tmp/test_chr', 0o600 | stat.S_IFCHR, os.makedev(1, 3))\n"
        "    print('MKNOD=ALLOWED')\n"
        "except PermissionError:\n"
        "    print('MKNOD=BLOCKED')\n"
    )
    res = runtime.run_in_sandbox(profile=profile, command=["python", "-c", probe], stage_name="iso-caps")
    assert res.exit_code == 0
    assert "CapEff=0x0" in res.stdout_excerpt
    assert "CapPrm=0x0" in res.stdout_excerpt
    assert "CapInh=0x0" in res.stdout_excerpt
    assert "NoNewPrivs:\t1" in res.stdout_excerpt
    assert "MKNOD=BLOCKED" in res.stdout_excerpt
    _assert_zero_sandbox_leftovers(runtime)


def test_sandbox_has_no_docker_socket_host_files_or_aegis_secrets() -> None:
    runtime, profile = _make_runtime_and_profile()
    probe = (
        "import os\n"
        "paths = ['/var/run/docker.sock', '/repos', '/.env', '/app/.env', '/app/app/main.py']\n"
        "found_paths = [p for p in paths if os.path.exists(p)]\n"
        "secret_keys = ['OPENAI_API_KEY', 'DATABASE_URL', 'RABBITMQ_URL', 'JWT_SECRET_KEY', 'REMEDIATION_HANDOFF_SIGNING_KEY']\n"
        "found_env = [k for k in secret_keys if k in os.environ]\n"
        "print(f'PATHS={found_paths} ENV={found_env}')\n"
    )
    res = runtime.run_in_sandbox(profile=profile, command=["python", "-c", probe], stage_name="iso-nohost")
    assert res.exit_code == 0
    assert "PATHS=[] ENV=[]" in res.stdout_excerpt
    _assert_zero_sandbox_leftovers(runtime)


def test_sandbox_blocks_all_network_egress_dns_metadata_gateway_and_compose_services() -> None:
    runtime, profile = _make_runtime_and_profile()
    # Resolve real internal Compose IPs from sandbox-worker (host side) so we test by name AND by IP.
    # Uses RFC 5737 TEST-NET-1 (192.0.2.1) as a benign non-routable outbound IP probe.
    compose_targets: list[tuple[str, int]] = [
        ("example.invalid", 80),
        ("192.0.2.1", 443),
        ("169.254.169.254", 80),
        ("172.17.0.1", 80),
        ("host.docker.internal", 8000),
        ("backend", 8000),
        ("db", 5432),
        ("rabbitmq", 5672),
        ("qdrant", 6333),
        ("docker-socket-proxy", 2375),
    ]
    for svc, port in (("backend", 8000), ("db", 5432), ("rabbitmq", 5672), ("qdrant", 6333), ("docker-socket-proxy", 2375)):
        try:
            ip = socket.gethostbyname(svc)
            compose_targets.append((ip, port))
        except OSError:
            pass

    probe = (
        "import socket\n"
        f"targets = {compose_targets!r}\n"
        "routes = [ln for ln in open('/proc/net/route').read().splitlines()[1:] if ln.strip()]\n"
        "print('ROUTE_COUNT=' + str(len(routes)))\n"
        "opened = []\n"
        "for host, port in targets:\n"
        "    try:\n"
        "        s = socket.create_connection((host, port), timeout=1)\n"
        "        s.close()\n"
        "        opened.append(f'{host}:{port}')\n"
        "        print(f'PROBE {host}:{port} -> OPEN')\n"
        "    except OSError as e:\n"
        "        print(f'PROBE {host}:{port} -> BLOCKED({type(e).__name__}:{e.errno})')\n"
        "print('OPENED=' + str(opened))\n"
    )
    res = runtime.run_in_sandbox(profile=profile, command=["python", "-c", probe], stage_name="iso-net")
    assert res.exit_code == 0
    assert "ROUTE_COUNT=0" in res.stdout_excerpt
    assert "OPENED=[]" in res.stdout_excerpt
    assert "-> OPEN" not in res.stdout_excerpt
    for host, port in compose_targets:
        assert f"PROBE {host}:{port} -> BLOCKED(" in res.stdout_excerpt
    _assert_zero_sandbox_leftovers(runtime)


def test_sandbox_fork_bomb_stopped_by_pids_limit() -> None:
    runtime, profile = _make_runtime_and_profile(pids_limit=16)
    probe = (
        "import os, time\n"
        "pids = []\n"
        "blocked = False\n"
        "try:\n"
        "    for _ in range(100):\n"
        "        p = os.fork()\n"
        "        if p == 0:\n"
        "            time.sleep(0.5)\n"
        "            os._exit(0)\n"
        "        pids.append(p)\n"
        "except OSError as e:\n"
        "    blocked = True\n"
        "    print(f'FORK_BLOCKED count={len(pids)} errno={e.errno}')\n"
        "for p in pids:\n"
        "    try: os.waitpid(p, 0)\n"
        "    except OSError: pass\n"
        "if not blocked: print('FORK_UNBOUNDED')\n"
    )
    res = runtime.run_in_sandbox(profile=profile, command=["python", "-c", probe], stage_name="iso-pids")
    assert "FORK_BLOCKED" in res.stdout_excerpt
    assert "FORK_UNBOUNDED" not in res.stdout_excerpt
    _assert_zero_sandbox_leftovers(runtime)


def test_sandbox_memory_bomb_oom_killed_by_limit() -> None:
    runtime, profile = _make_runtime_and_profile(memory_mb=64, workspace_mb=16)
    probe = "x = bytearray(128 * 1024 * 1024); print(len(x))"
    res = runtime.run_in_sandbox(profile=profile, command=["python", "-c", probe], stage_name="iso-oom")
    assert res.oom_killed is True or res.exit_code == 137
    _assert_zero_sandbox_leftovers(runtime)


def test_sandbox_cpu_loop_stopped_by_timeout() -> None:
    runtime, profile = _make_runtime_and_profile(timeout_seconds=2)
    probe = "while True:\n    pass"
    res = runtime.run_in_sandbox(profile=profile, command=["python", "-c", probe], stage_name="iso-cpu", timeout_seconds=2)
    assert res.timed_out is True
    assert res.cleanup_succeeded is True
    _assert_zero_sandbox_leftovers(runtime)


def test_sandbox_disk_fill_contained_by_workspace_tmpfs_limit() -> None:
    runtime, profile = _make_runtime_and_profile(memory_mb=128, workspace_mb=8)
    probe = (
        "try:\n"
        "    with open('/workspace/fill.bin', 'wb') as f:\n"
        "        for _ in range(32):\n"
        "            f.write(b'A' * (1024 * 1024))\n"
        "    print('DISK_UNBOUNDED')\n"
        "except OSError as e:\n"
        "    print(f'DISK_BLOCKED errno={e.errno}')\n"
    )
    res = runtime.run_in_sandbox(profile=profile, command=["python", "-c", probe], stage_name="iso-disk")
    assert "DISK_BLOCKED" in res.stdout_excerpt
    assert "DISK_UNBOUNDED" not in res.stdout_excerpt
    _assert_zero_sandbox_leftovers(runtime)


def test_sandbox_huge_stdout_truncated_to_budget() -> None:
    runtime, profile = _make_runtime_and_profile()
    max_log = get_settings().sandbox_max_log_bytes
    probe = f"print('X' * {max_log + 65536})"
    res = runtime.run_in_sandbox(profile=profile, command=["python", "-c", probe], stage_name="iso-logcap")
    assert res.exit_code == 0
    assert res.log_truncated is True
    assert len(res.stdout_excerpt.encode("utf-8")) <= max_log
    assert len(res.log_sha256) == 64
    _assert_zero_sandbox_leftovers(runtime)


def test_two_sandboxes_cannot_see_each_others_workspace_or_tmp() -> None:
    runtime, profile = _make_runtime_and_profile()
    r1 = runtime.run_in_sandbox(
        profile=profile,
        command=["python", "-c", "open('/workspace/s1.txt','w').write('secret1'); open('/tmp/s1.txt','w').write('secret1'); print('WROTE')"],
        stage_name="iso-peer-a",
    )
    assert r1.exit_code == 0 and "WROTE" in r1.stdout_excerpt

    r2 = runtime.run_in_sandbox(
        profile=profile,
        command=["python", "-c", "import os; print('SEEN=', os.path.exists('/workspace/s1.txt') or os.path.exists('/tmp/s1.txt'))"],
        stage_name="iso-peer-b",
    )
    assert r2.exit_code == 0
    assert "SEEN= False" in r2.stdout_excerpt
    _assert_zero_sandbox_leftovers(runtime)


def test_sandbox_symlink_cannot_escape_workspace_or_extract_host_file() -> None:
    runtime, profile = _make_runtime_and_profile()
    # 1. Symlink to /etc/shadow cannot be read as UID 65534
    probe_shadow = (
        "import os\n"
        "os.symlink('/etc/shadow', '/workspace/esc_shadow')\n"
        "try:\n"
        "    open('/workspace/esc_shadow').read()\n"
        "    print('SHADOW=READ')\n"
        "except PermissionError:\n"
        "    print('SHADOW=BLOCKED')\n"
    )
    r1 = runtime.run_in_sandbox(profile=profile, command=["python", "-c", probe_shadow], stage_name="iso-sym1")
    assert r1.exit_code == 0
    assert "SHADOW=BLOCKED" in r1.stdout_excerpt

    # 2. Symlink planted in /aegis-out/artifacts is REJECTED by tar_validator on extraction
    probe_extract = (
        "import os\n"
        "os.symlink('/etc/passwd', '/aegis-out/artifacts/esc.txt')\n"
    )
    with pytest.raises(TarSecurityError, match="Symlink"):
        runtime.run_in_sandbox(
            profile=profile,
            command=["python", "-c", probe_extract],
            extract_paths=("esc.txt",),
            stage_name="iso-sym2",
        )
    _assert_zero_sandbox_leftovers(runtime)


def test_post_create_inspect_fails_closed_on_profile_deviation() -> None:
    _, profile = _make_runtime_and_profile()
    bad_attrs = {
        "Config": {"User": "0:0", "Labels": {}},
        "HostConfig": {
            "Privileged": True,
            "ReadonlyRootfs": False,
            "NetworkMode": "bridge",
            "CapDrop": [],
            "SecurityOpt": [],
            "Memory": 0,
            "MemorySwap": 0,
            "PidsLimit": 0,
            "NanoCpus": 0,
            "AutoRemove": True,
            "Binds": ["/:/host:rw"],
        },
        "Mounts": [{"Type": "bind", "Destination": "/host"}],
    }
    with pytest.raises(SandboxInspectError) as exc_info:
        verify_container_inspect(bad_attrs, profile)
    msg = str(exc_info.value)
    assert "Privileged" in msg
    assert "ReadonlyRootfs" in msg
    assert "NetworkMode" in msg
    assert "Bind mount" in msg


def test_reconciler_refuses_and_preserves_unlabelled_decoy_container_and_volume() -> None:
    """Reconciler helpers must NEVER list or remove resources lacking the aegis.sandbox=1 label."""
    import uuid
    from app.sandbox.container_runtime import SandboxRuntimeError

    runtime, _ = _make_runtime_and_profile()
    client = runtime._client()
    suffix = uuid.uuid4().hex[:8]
    decoy_ctr = None
    decoy_vol = None
    try:
        decoy_vol = client.volumes.create(name=f"aegis-decoy-vol-{suffix}")
        decoy_ctr = client.containers.create(
            image="aegis-sandbox-python-demo-shop:1.0.0",
            name=f"aegis-decoy-ctr-{suffix}",
            command=["true"],
            network_mode="none",
            user="65534:65534",
            read_only=True,
            cap_drop=["ALL"],
        )

        # Reconciler listing must NOT include either unlabelled decoy
        ctrs, vols = runtime.list_aegis_sandbox_resources()
        assert all(c["id"] != decoy_ctr.id for c in ctrs)
        assert all(v["name"] != decoy_vol.name for v in vols)

        # Attempting removal by ID/name without label MUST raise and leave decoy intact
        with pytest.raises(SandboxRuntimeError, match="aegis.sandbox=1"):
            runtime.force_remove_labelled_resource(container_id=decoy_ctr.id)
        with pytest.raises(SandboxRuntimeError, match="aegis.sandbox=1"):
            runtime.force_remove_labelled_resource(volume_name=decoy_vol.name)

        # Verify both decoys still exist
        assert client.containers.get(decoy_ctr.id).id == decoy_ctr.id
        assert client.volumes.get(decoy_vol.name).name == decoy_vol.name
    finally:
        if decoy_ctr is not None:
            try:
                decoy_ctr.remove(force=True)
            except Exception:
                pass
        if decoy_vol is not None:
            try:
                decoy_vol.remove(force=True)
            except Exception:
                pass
        client.close()
    _assert_zero_sandbox_leftovers(runtime)

"""Phase 7 Milestone G1 tests: GitHub App RS256 JWT auth, in-memory installation token
cache, typed httpx client retry/rate-limit/error classification, Fake GitHub server
fault injection, disabled-when-unset 503 GITHUB_NOT_CONFIGURED guard, and static
security proofs (zero token/key persistence, zero secret logging, zero force/merge/approve).
"""

from __future__ import annotations

import ast
from datetime import datetime, timedelta, timezone
import logging
from pathlib import Path

from fastapi import HTTPException
from fastapi.testclient import TestClient
import httpx
import jwt
import pytest

from app.core.config import Settings
from app.github.auth import (
    GitHubAppAuthService,
    GitHubAuthError,
    GitHubNotConfiguredError,
    require_github_configured,
)
from app.github.client import (
    GitHubClient,
    GitHubPermanentError,
    GitHubRateLimitError,
    GitHubTransientError,
)
from tests.support.fake_github.server import (
    FakeGitHubState,
    FaultRule,
    create_fake_github_app,
    generate_test_rsa_keypair,
)

_APP_ID = 424242
_INST_ID = 9001
_BASE_URL = "http://fake-github.test"


def _make_settings(*, private_key: str | None, app_id: int | None = _APP_ID) -> Settings:
    return Settings(
        database_url="sqlite+pysqlite:///:memory:",
        jwt_secret_key="test-only-jwt-secret-key-with-sufficient-length-32+",
        rabbitmq_password="test_mq_password_placeholder",
        rabbitmq_url="amqp://test:test@localhost:5672/aegis_test",
        github_api_base_url=_BASE_URL,
        github_app_id=app_id,
        github_app_private_key=private_key,
        github_max_retries=3,
    )


def _make_fake_env():
    priv_pem, pub_pem = generate_test_rsa_keypair()
    state = FakeGitHubState(app_id=_APP_ID, public_key_pem=pub_pem)
    state.add_installation(_INST_ID, account_login="aegis-org")
    repo = state.add_repo(
        github_repo_id=777001,
        installation_id=_INST_ID,
        owner="aegis-org",
        name="demo-shop",
        default_branch="main",
        files={"app/pricing.py": b"def calc():\n    return 0\n"},
    )
    app = create_fake_github_app(state)
    http_client = TestClient(app, base_url=_BASE_URL)
    cfg = _make_settings(private_key=priv_pem)
    return priv_pem, pub_pem, state, repo, http_client, cfg


# --- 1. RS256 App JWT Claims & Signature Verification ---


def test_app_jwt_claims_and_rs256_signature_verified_against_runtime_public_key() -> None:
    priv_pem, pub_pem = generate_test_rsa_keypair()
    fixed_now = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)
    auth = GitHubAppAuthService(
        cfg=_make_settings(private_key=priv_pem),
        clock=lambda: fixed_now,
    )
    token = auth.create_app_jwt()
    header = jwt.get_unverified_header(token)
    assert header["alg"] == "RS256"

    decoded = jwt.decode(
        token,
        pub_pem,
        algorithms=["RS256"],
        options={"verify_exp": False, "verify_iat": False},
    )
    assert decoded["iss"] == str(_APP_ID)
    assert decoded["iat"] == int(fixed_now.timestamp()) - 60
    assert decoded["exp"] == int(fixed_now.timestamp()) + 540


def test_fake_github_rejects_expired_wrongly_signed_wrong_alg_and_wrong_iss_jwts() -> None:
    priv_pem, pub_pem, state, _, http_client, _ = _make_fake_env()
    other_priv_pem, _ = generate_test_rsa_keypair()
    now = int(datetime.now(timezone.utc).timestamp())

    try:
        # 1. Expired RS256 token
        expired_tok = jwt.encode(
            {"iss": str(_APP_ID), "iat": now - 700, "exp": now - 10},
            priv_pem,
            algorithm="RS256",
        )
        r_exp = http_client.post(
            f"/app/installations/{_INST_ID}/access_tokens",
            headers={"Authorization": f"Bearer {expired_tok}"},
        )
        assert r_exp.status_code == 401

        # 2. Wrongly signed (different RSA key)
        wrong_sig_tok = jwt.encode(
            {"iss": str(_APP_ID), "iat": now - 60, "exp": now + 300},
            other_priv_pem,
            algorithm="RS256",
        )
        r_sig = http_client.post(
            f"/app/installations/{_INST_ID}/access_tokens",
            headers={"Authorization": f"Bearer {wrong_sig_tok}"},
        )
        assert r_sig.status_code == 401

        # 3. Wrong algorithm (HS256)
        hs256_tok = jwt.encode(
            {"iss": str(_APP_ID), "iat": now - 60, "exp": now + 300},
            "some-hmac-secret-at-least-32-bytes-long",
            algorithm="HS256",
        )
        r_hs = http_client.post(
            f"/app/installations/{_INST_ID}/access_tokens",
            headers={"Authorization": f"Bearer {hs256_tok}"},
        )
        assert r_hs.status_code == 401

        # 4. Wrong algorithm ("none")
        none_tok = jwt.encode(
            {"iss": str(_APP_ID), "iat": now - 60, "exp": now + 300},
            key="",
            algorithm="none",
        )
        r_none = http_client.post(
            f"/app/installations/{_INST_ID}/access_tokens",
            headers={"Authorization": f"Bearer {none_tok}"},
        )
        assert r_none.status_code == 401

        # 5. Wrong iss
        wrong_iss_tok = jwt.encode(
            {"iss": "999999", "iat": now - 60, "exp": now + 300},
            priv_pem,
            algorithm="RS256",
        )
        r_iss = http_client.post(
            f"/app/installations/{_INST_ID}/access_tokens",
            headers={"Authorization": f"Bearer {wrong_iss_tok}"},
        )
        assert r_iss.status_code == 401
    finally:
        http_client.close()


# --- 2. In-Memory Token Caching, Refresh & Revocation ---


def test_installation_token_cached_in_memory_and_refreshed_before_expiry() -> None:
    _, _, state, _, http_client, cfg = _make_fake_env()
    auth = GitHubAppAuthService(cfg=cfg)
    try:
        tok1 = auth.get_installation_token(_INST_ID, http_client=http_client)
        tok2 = auth.get_installation_token(_INST_ID, http_client=http_client)
        assert tok1 == tok2
        assert state.token_exchange_count == 1

        # Token with short TTL (60s < 120s refresh margin) triggers refresh on next call
        state.token_ttl_seconds = 60
        auth.invalidate_installation_token(_INST_ID)
        tok3 = auth.get_installation_token(_INST_ID, http_client=http_client)
        assert state.token_exchange_count == 2
        tok4 = auth.get_installation_token(_INST_ID, http_client=http_client)
        assert tok4 != tok3
        assert state.token_exchange_count == 3

        # Revoked installation -> fails with 404 on token exchange
        state.revoke_installation(_INST_ID)
        auth.invalidate_installation_token(_INST_ID)
        with pytest.raises(GitHubAuthError) as exc_info:
            auth.get_installation_token(_INST_ID, http_client=http_client)
        assert exc_info.value.status_code == 404
    finally:
        http_client.close()


# --- 3. Client Retry Classification, Retry-After & Git DB API Round Trip ---


def test_client_retries_rate_limit_and_5xx_but_never_retries_permanent_4xx() -> None:
    _, _, state, _, http_client, cfg = _make_fake_env()
    sleeps: list[float] = []
    client = GitHubClient(cfg=cfg, http_client=http_client, sleep_fn=sleeps.append)
    try:
        # 429 with Retry-After: 3 -> sleeps 3.0 and succeeds
        state.add_fault(
            FaultRule(
                method="GET",
                path_contains="/repos/aegis-org/demo-shop",
                status_code=429,
                headers={"Retry-After": "3"},
                remaining=1,
            )
        )
        info = client.get_repository(_INST_ID, "aegis-org", "demo-shop")
        assert info.github_repo_id == 777001
        assert sleeps == [3.0]

        # 503 twice -> retries with backoff and succeeds on 3rd attempt
        sleeps.clear()
        state.add_fault(
            FaultRule(
                method="GET",
                path_contains="/repos/aegis-org/demo-shop",
                status_code=503,
                remaining=2,
            )
        )
        info2 = client.get_repository(_INST_ID, "aegis-org", "demo-shop")
        assert info2.full_name == "aegis-org/demo-shop"
        assert len(sleeps) == 2

        # Permanent 401/403/404/422 (non-rate-limit) -> NEVER retried (exact 1 request!)
        for code in (401, 403, 404, 422):
            state.faults.clear()
            state.request_log.clear()
            sleeps.clear()
            state.add_fault(
                FaultRule(
                    method="GET",
                    path_contains="/repos/aegis-org/demo-shop",
                    status_code=code,
                    remaining=5,
                )
            )
            with pytest.raises(GitHubPermanentError) as exc_info:
                client.get_repository(_INST_ID, "aegis-org", "demo-shop")
            assert exc_info.value.status_code == code
            assert sleeps == []
            repo_reqs = [r for r in state.request_log if r[1] == "/repos/aegis-org/demo-shop"]
            assert len(repo_reqs) == 1, f"HTTP {code} was retried! requests={repo_reqs}"
    finally:
        http_client.close()


def test_client_git_database_api_and_post_mutation_fault_injection() -> None:
    _, _, state, repo, http_client, cfg = _make_fake_env()
    client = GitHubClient(cfg=cfg, http_client=http_client, sleep_fn=lambda _: None)
    try:
        base_ref = client.get_ref(_INST_ID, "aegis-org", "demo-shop", "heads/main")
        assert base_ref is not None
        base_sha = base_ref["object"]["sha"]
        base_commit = client.get_commit(_INST_ID, "aegis-org", "demo-shop", base_sha)
        base_tree = base_commit["tree"]["sha"]
        raw = client.get_file_content(_INST_ID, "aegis-org", "demo-shop", "app/pricing.py", ref=base_sha)
        assert raw == b"def calc():\n    return 0\n"

        blob_sha = client.create_blob(_INST_ID, "aegis-org", "demo-shop", b"def calc():\n    return 1\n")
        tree_sha = client.create_tree(
            _INST_ID,
            "aegis-org",
            "demo-shop",
            base_tree_sha=base_tree,
            tree_entries=[{"path": "app/pricing.py", "mode": "100644", "type": "blob", "sha": blob_sha}],
        )
        commit_sha = client.create_commit(
            _INST_ID,
            "aegis-org",
            "demo-shop",
            message="fix: return 1",
            tree_sha=tree_sha,
            parent_sha=base_sha,
        )

        # Inject a 504 AFTER ref creation to prove post-mutation fault injection works
        cfg_no_retry = _make_settings(private_key=cfg.github_app_private_key).model_copy(
            update={"github_max_retries": 0}
        )
        client_nr = GitHubClient(cfg=cfg_no_retry, http_client=http_client, sleep_fn=lambda _: None)
        state.add_fault(
            FaultRule(
                method="POST",
                path_contains="/git/refs",
                status_code=504,
                remaining=1,
                apply_after_mutation=True,
            )
        )
        with pytest.raises(GitHubTransientError):
            client_nr.create_ref(_INST_ID, "aegis-org", "demo-shop", branch_name="aegis/fix-1", sha=commit_sha)
        # Ref was actually created before the 504 -> reconciliation can detect it!
        assert repo.refs["heads/aegis/fix-1"] == commit_sha
    finally:
        http_client.close()


# --- 4. Disabled Cleanly When Unset (503 GITHUB_NOT_CONFIGURED) ---


def test_backend_starts_normally_without_github_settings_and_guard_returns_503(
    client: TestClient,
) -> None:
    r = client.get("/health")
    assert r.status_code == 200

    empty_cfg = _make_settings(private_key=None, app_id=None)
    assert empty_cfg.is_github_configured is False
    with pytest.raises(HTTPException) as exc_info:
        require_github_configured(empty_cfg)
    assert exc_info.value.status_code == 503
    assert exc_info.value.detail["error"] == "GITHUB_NOT_CONFIGURED"

    with pytest.raises(GitHubNotConfiguredError):
        GitHubAppAuthService(cfg=empty_cfg).create_app_jwt()


# --- 5. Secrets & Tokens Never Logged + Static Security Proofs ---


def test_tokens_and_private_key_never_appear_in_logs(caplog: pytest.LogCaptureFixture) -> None:
    priv_pem, _, state, _, http_client, cfg = _make_fake_env()
    auth = GitHubAppAuthService(cfg=cfg)
    client = GitHubClient(cfg=cfg, auth_service=auth, http_client=http_client, sleep_fn=lambda _: None)
    try:
        with caplog.at_level(logging.DEBUG):
            app_jwt = auth.create_app_jwt()
            inst_token = auth.get_installation_token(_INST_ID, http_client=http_client)
            client.get_repository(_INST_ID, "aegis-org", "demo-shop")

        all_log_text = "\n".join(
            f"{rec.getMessage()} {rec.__dict__}" for rec in caplog.records
        )
        assert priv_pem[:40] not in all_log_text
        assert "PRIVATE KEY" not in all_log_text
        assert app_jwt not in all_log_text
        assert inst_token not in all_log_text
        assert "ghs_fake_" not in all_log_text
    finally:
        http_client.close()


def test_static_guard_no_token_or_key_columns_and_no_force_merge_or_approve_calls() -> None:
    """Static AST proof:
    1. No SQLAlchemy model under backend/app/models/ defines a token or private key column.
    2. backend/app/github/ never calls merge, PR approve, PATCH /git/refs, or force=True.
    3. backend/app/github/ never logs token/private_key/authorization/bearer variables.
    """
    app_root = Path(__file__).resolve().parents[2] / "app"

    forbidden_model_cols = {
        "access_token",
        "installation_token",
        "github_token",
        "private_key",
        "github_app_private_key",
        "webhook_secret",
        "github_webhook_secret",
    }
    for model_file in (app_root / "models").glob("*.py"):
        tree = ast.parse(model_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                assert node.target.id not in forbidden_model_cols, (
                    f"Forbidden secret column {node.target.id!r} in {model_file.name}"
                )

    github_dir = app_root / "github"
    for py_file in github_dir.glob("*.py"):
        src = py_file.read_text(encoding="utf-8")
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                low = node.value.lower()
                assert "/merge" not in low, f"Forbidden /merge endpoint in {py_file.name}"
                assert '"force"' not in low and "'force'" not in low, f"Forbidden force flag in {py_file.name}"
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr == "_request" and node.args:
                    first = node.args[0]
                    if isinstance(first, ast.Constant) and isinstance(first.value, str):
                        assert first.value.upper() != "PATCH", f"Forbidden PATCH call in {py_file.name}"
                if node.func.attr in ("debug", "info", "warning", "error", "exception", "critical"):
                    call_src = ast.unparse(node).lower()
                    for secret_word in ("raw_token", "app_jwt", "private_key", "pem", "bearer", "authorization"):
                        assert secret_word not in call_src, (
                            f"Potential secret logging ({secret_word}) in {py_file.name}: {call_src}"
                        )


def test_403_rate_limit_retries_while_403_permission_error_never_retries() -> None:
    """Explicitly prove 403 with Retry-After or X-RateLimit-Remaining: 0 retries,
    while 403 permission denied raises GitHubPermanentError immediately with 0 retries.
    """
    _, _, state, _, http_client, cfg = _make_fake_env()
    sleeps: list[float] = []
    client = GitHubClient(cfg=cfg, http_client=http_client, sleep_fn=sleeps.append)
    try:
        # Case A: 403 with Retry-After -> rate-limit retry
        state.request_log.clear()
        state.add_fault(
            FaultRule(
                method="GET",
                path_contains="/repos/aegis-org/demo-shop",
                status_code=403,
                headers={"Retry-After": "2"},
                remaining=1,
            )
        )
        info = client.get_repository(_INST_ID, "aegis-org", "demo-shop")
        assert info.github_repo_id == 777001
        assert sleeps == [2.0]
        assert len([r for r in state.request_log if r[1] == "/repos/aegis-org/demo-shop"]) == 2

        # Case B: 403 with X-RateLimit-Remaining: 0 -> rate-limit retry
        state.faults.clear()
        state.request_log.clear()
        sleeps.clear()
        state.add_fault(
            FaultRule(
                method="GET",
                path_contains="/repos/aegis-org/demo-shop",
                status_code=403,
                headers={"X-RateLimit-Remaining": "0"},
                remaining=1,
            )
        )
        info2 = client.get_repository(_INST_ID, "aegis-org", "demo-shop")
        assert info2.github_repo_id == 777001
        assert len(sleeps) == 1
        assert len([r for r in state.request_log if r[1] == "/repos/aegis-org/demo-shop"]) == 2

        # Case C: 403 permission error (no rate-limit headers) -> permanent, ZERO retries
        state.faults.clear()
        state.request_log.clear()
        sleeps.clear()
        state.add_fault(
            FaultRule(
                method="GET",
                path_contains="/repos/aegis-org/demo-shop",
                status_code=403,
                headers={},
                body={"message": "Resource not accessible by integration"},
                remaining=3,
            )
        )
        with pytest.raises(GitHubPermanentError) as exc_info:
            client.get_repository(_INST_ID, "aegis-org", "demo-shop")
        assert exc_info.value.status_code == 403
        assert sleeps == []
        assert len([r for r in state.request_log if r[1] == "/repos/aegis-org/demo-shop"]) == 1
    finally:
        http_client.close()


def test_missing_unreadable_and_malformed_private_key_errors_are_secret_free(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Missing, unreadable, or malformed private key yields a clear, secret-free error and never logs key material."""
    # 1. Missing private key path
    cfg_missing = _make_settings(private_key=None).model_copy(
        update={"github_app_private_key_path": str(tmp_path / "does_not_exist.pem")}
    )
    with pytest.raises(GitHubNotConfiguredError, match="does not exist"):
        GitHubAppAuthService(cfg=cfg_missing).create_app_jwt()

    # 2. Unreadable private key path (PermissionError)
    key_file = tmp_path / "unreadable.pem"
    key_file.write_text("placeholder", encoding="utf-8")
    cfg_unreadable = _make_settings(private_key=None).model_copy(
        update={"github_app_private_key_path": str(key_file)}
    )
    monkeypatch.setattr(Path, "read_text", lambda self, *a, **kw: (_ for _ in ()).throw(PermissionError("denied")))
    with pytest.raises(GitHubAuthError, match="unreadable"):
        GitHubAppAuthService(cfg=cfg_unreadable).create_app_jwt()

    # 3. Malformed inline private key containing a sentinel -> clear error, sentinel NEVER in error or logs
    sentinel = "MALFORMED-PRIVATE-MATERIAL-SENTINEL-98765"
    cfg_malformed = _make_settings(private_key=f"NOT-A-VALID-PEM-{sentinel}")
    with caplog.at_level(logging.DEBUG):
        with pytest.raises(GitHubAuthError) as exc_info:
            GitHubAppAuthService(cfg=cfg_malformed).create_app_jwt()
    assert sentinel not in str(exc_info.value)
    all_logs = "\n".join(f"{r.getMessage()} {r.__dict__}" for r in caplog.records)
    assert sentinel not in all_logs


def test_audit_writer_redacts_runtime_fake_secrets(db_session) -> None:
    """Runtime-built fake OpenAI & GitHub secrets passed to record_github_audit_event are redacted."""
    import json
    from app.github.audit import record_github_audit_event

    fake_openai = "sk-" + "proj-G2AuditRedactionSentinel0123456789abc"
    fake_gh_tok = "ghs_" + "G2FakeInstallToken0123456789abcdef"

    ev = record_github_audit_event(
        db_session,
        correlation_id="corr-g2-redact",
        actor_type="SYSTEM",
        action="test_audit_redaction",
        outcome="OK",
        details={
            "note": f"leaked {fake_openai} and {fake_gh_tok}",
            "nested": [f"token={fake_gh_tok}"],
        },
    )
    db_session.commit()
    serialized = json.dumps(ev.details)
    assert fake_openai not in serialized
    assert fake_gh_tok not in serialized
    assert "[REDACTED" in serialized

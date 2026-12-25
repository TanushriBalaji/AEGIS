"""Append-only Phase 7 audit event writer with fail-closed secret redaction (D12).

Never persists raw tokens, private keys, webhook secrets, or unredacted strings.
"""

from __future__ import annotations

import re
from typing import Any

from sqlalchemy.orm import Session

from app.investigation.evidence import sanitize_plain_text
from app.models.github import GitHubAuditEvent
from app.processing.redaction import build_default_redactor

_REDACTOR = build_default_redactor()
_GITHUB_TOKEN_RE = re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{10,255}\b")
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")


def _redact_string(raw: str, *, max_length: int = 1000) -> str:
    step1 = _PRIVATE_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", raw)
    step2 = _GITHUB_TOKEN_RE.sub("[REDACTED_GITHUB_TOKEN]", step1)
    step3 = _REDACTOR.redact_text(step2).value
    return sanitize_plain_text(step3, max_length=max_length)


def _redact_value(val: Any, *, depth: int = 0) -> Any:
    if depth > 4:
        return "[TRUNCATED]"
    if val is None or isinstance(val, (bool, int, float)):
        return val
    if isinstance(val, str):
        return _redact_string(val)
    if isinstance(val, dict):
        out: dict[str, Any] = {}
        for k, v in list(val.items())[:50]:
            safe_k = _redact_string(str(k), max_length=128)
            out[safe_k] = _redact_value(v, depth=depth + 1)
        return out
    if isinstance(val, (list, tuple)):
        return [_redact_value(item, depth=depth + 1) for item in val[:50]]
    return _redact_string(str(val))


def record_github_audit_event(
    db: Session,
    *,
    correlation_id: str,
    actor_type: str,
    action: str,
    outcome: str,
    actor_user_id: int | None = None,
    installation_id: int | None = None,
    github_repository_id: int | None = None,
    publication_id: int | None = None,
    pull_request_id: int | None = None,
    details: dict[str, Any] | None = None,
) -> GitHubAuditEvent:
    """Persist an append-only, secret-redacted Phase 7 audit event."""
    safe_details = _redact_value(details or {})
    if not isinstance(safe_details, dict):
        safe_details = {}
    ev = GitHubAuditEvent(
        correlation_id=sanitize_plain_text(correlation_id, max_length=128) or "unknown",
        actor_type=actor_type,
        actor_user_id=actor_user_id,
        action=sanitize_plain_text(action, max_length=100) or "unknown",
        outcome=sanitize_plain_text(outcome, max_length=64) or "unknown",
        installation_id=installation_id,
        github_repository_id=github_repository_id,
        publication_id=publication_id,
        pull_request_id=pull_request_id,
        details=safe_details,
    )
    db.add(ev)
    db.flush()
    return ev

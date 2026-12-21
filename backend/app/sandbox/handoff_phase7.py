"""Signed, read-only Phase 7 handoff manifest builder and pure HMAC-SHA256 verifier (S8).

Validation NEVER authorizes merge, push, or deployment. Phase 7 must verify the
HMAC-SHA256 signature, ``payload_sha256``, ``report_sha256``, and
``validated_patch_sha256``, and require explicit human approval (including
``HUMAN_DEV_ISOLATION_ACK`` whenever ``development_only_isolation`` is True).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
from typing import Any

from app.core.config import get_settings
from app.models.validation import ValidationOutcome

PHASE7_HANDOFF_VERSION = "phase7-handoff-v1"
PHASE7_SIGNATURE_ALGORITHM = "HMAC-SHA256"
PHASE7_AUTHORIZATION_STATEMENT = (
    "READ-ONLY PHASE 7 HANDOFF. Validation NEVER authorizes merge, branch creation, "
    "PR creation, or deployment without explicit human approval."
)


class Phase7HandoffSigningError(RuntimeError):
    """Raised when REMEDIATION_HANDOFF_SIGNING_KEY is missing or shorter than 32 bytes."""


@dataclass(frozen=True)
class Phase7HandoffVerificationResult:
    valid: bool
    errors: tuple[str, ...] = ()


def _canonical_json_bytes(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _compute_hmac_sha256(payload_bytes: bytes, signing_key: str) -> str:
    key_bytes = signing_key.encode("utf-8")
    if len(key_bytes) < 32:
        raise Phase7HandoffSigningError("REMEDIATION_HANDOFF_SIGNING_KEY must be at least 32 bytes")
    return hmac.new(key_bytes, payload_bytes, hashlib.sha256).hexdigest()


def build_phase7_signed_handoff(
    *,
    validation_run_id: int,
    proposal_id: int,
    patch_version_id: int,
    incident_id: int,
    investigation_id: int,
    repository_id: int | None,
    base_commit_hash: str,
    outcome: ValidationOutcome,
    isolation_mode: str,
    development_only_isolation: bool,
    validated_patch_sha256: str,
    checkout_manifest_sha256: str | None,
    report_sha256: str,
    findings_summary: Mapping[str, Any],
    warnings: Sequence[str],
    executed_scanners: Sequence[str],
    skipped_scanners: Mapping[str, str],
    signing_key: str | None = None,
    generated_at: datetime | None = None,
) -> dict[str, Any]:
    """Build and HMAC-SHA256 sign a read-only Phase 7 handoff manifest."""
    if outcome not in (ValidationOutcome.VERIFIED, ValidationOutcome.VERIFIED_WITH_WARNINGS):
        raise ValueError(f"Phase 7 handoff is only issued for VERIFIED/VERIFIED_WITH_WARNINGS (got {outcome.value})")

    resolved_key = signing_key if signing_key is not None else (get_settings().remediation_handoff_signing_key or "")
    if len(resolved_key.encode("utf-8")) < 32:
        raise Phase7HandoffSigningError("REMEDIATION_HANDOFF_SIGNING_KEY is not configured or shorter than 32 bytes")

    ts = (generated_at or datetime.now(timezone.utc)).isoformat()
    requires_dev_ack = bool(development_only_isolation or isolation_mode != "gvisor")
    required_approvals = ["HUMAN_PR_APPROVAL"]
    if requires_dev_ack:
        required_approvals.insert(0, "HUMAN_DEV_ISOLATION_ACK")

    payload: dict[str, Any] = {
        "manifest_version": PHASE7_HANDOFF_VERSION,
        "generated_at": ts,
        "read_only": True,
        "authorizes_merge_or_deploy": False,
        "authorization_statement": PHASE7_AUTHORIZATION_STATEMENT,
        "validation_run_id": int(validation_run_id),
        "proposal_id": int(proposal_id),
        "patch_version_id": int(patch_version_id),
        "incident_id": int(incident_id),
        "investigation_id": int(investigation_id),
        "repository_id": int(repository_id) if repository_id is not None else None,
        "base_commit_hash": str(base_commit_hash),
        "outcome": outcome.value,
        "isolation_mode": str(isolation_mode),
        "development_only_isolation": bool(development_only_isolation),
        "phase7_requires_dev_isolation_ack": requires_dev_ack,
        "validated_patch_sha256": str(validated_patch_sha256),
        "checkout_manifest_sha256": str(checkout_manifest_sha256) if checkout_manifest_sha256 else None,
        "report_sha256": str(report_sha256),
        "findings_summary": dict(findings_summary),
        "warnings": list(warnings),
        "executed_scanners": list(executed_scanners),
        "skipped_scanners": dict(skipped_scanners),
        "required_approvals": required_approvals,
    }

    payload_bytes = _canonical_json_bytes(payload)
    payload_sha256 = hashlib.sha256(payload_bytes).hexdigest()
    signature = _compute_hmac_sha256(payload_bytes, resolved_key)

    return {
        "payload": payload,
        "payload_sha256": payload_sha256,
        "signature_algorithm": PHASE7_SIGNATURE_ALGORITHM,
        "hmac_sha256": signature,
    }


def verify_phase7_handoff(
    manifest: Mapping[str, Any],
    *,
    signing_key: str,
) -> Phase7HandoffVerificationResult:
    """Pure verifier for a signed Phase 7 handoff manifest (detects tampering with any field)."""
    errors: list[str] = []
    if not isinstance(manifest, Mapping):
        return Phase7HandoffVerificationResult(valid=False, errors=("Manifest must be a mapping",))
    if len(signing_key.encode("utf-8")) < 32:
        return Phase7HandoffVerificationResult(valid=False, errors=("Signing key must be at least 32 bytes",))

    payload = manifest.get("payload")
    if not isinstance(payload, Mapping):
        return Phase7HandoffVerificationResult(valid=False, errors=("Manifest missing 'payload'",))

    if manifest.get("signature_algorithm") != PHASE7_SIGNATURE_ALGORITHM:
        errors.append(f"Unsupported signature_algorithm: {manifest.get('signature_algorithm')}")

    payload_bytes = _canonical_json_bytes(payload)
    computed_sha = hashlib.sha256(payload_bytes).hexdigest()
    if not hmac.compare_digest(computed_sha, str(manifest.get("payload_sha256") or "")):
        errors.append("payload_sha256 mismatch")

    expected_sig = _compute_hmac_sha256(payload_bytes, signing_key)
    if not hmac.compare_digest(expected_sig, str(manifest.get("hmac_sha256") or "")):
        errors.append("HMAC-SHA256 signature verification failed")

    if payload.get("manifest_version") != PHASE7_HANDOFF_VERSION:
        errors.append("Unsupported manifest_version")
    if payload.get("read_only") is not True:
        errors.append("read_only must be True")
    if payload.get("authorizes_merge_or_deploy") is not False:
        errors.append("authorizes_merge_or_deploy must be False")
    if payload.get("outcome") not in (ValidationOutcome.VERIFIED.value, ValidationOutcome.VERIFIED_WITH_WARNINGS.value):
        errors.append("Outcome is not eligible for Phase 7 handoff")
    if payload.get("development_only_isolation") is True:
        if payload.get("outcome") == ValidationOutcome.VERIFIED.value:
            errors.append("development_only_isolation cannot have plain VERIFIED outcome")
        if "HUMAN_DEV_ISOLATION_ACK" not in (payload.get("required_approvals") or []):
            errors.append("development_only_isolation requires HUMAN_DEV_ISOLATION_ACK")
    for hash_field in ("validated_patch_sha256", "report_sha256"):
        val = payload.get(hash_field)
        if not isinstance(val, str) or len(val) != 64:
            errors.append(f"{hash_field} must be a 64-char SHA-256 hex digest")

    return Phase7HandoffVerificationResult(valid=len(errors) == 0, errors=tuple(errors))

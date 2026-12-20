"""D11 HMAC-SHA256 signed Phase 6 handoff manifest builder and pure verifier.

SHA-256 hashes alone provide integrity, not authenticity. Every Phase 6 handoff
manifest is signed with HMAC-SHA256 using ``REMEDIATION_HANDOFF_SIGNING_KEY``
(>= 32 bytes). Phase 6 must verify the HMAC signature, every artifact SHA-256
hash, and the repository base commit before using the package.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
from typing import Any

from app.core.config import get_settings

HANDOFF_MANIFEST_VERSION = "phase6-handoff-v1"
HANDOFF_SIGNATURE_ALGORITHM = "HMAC-SHA256"
NO_EXECUTION_STATEMENT = (
    "NO CODE OR TESTS HAVE BEEN EXECUTED IN PHASE 5. "
    "Phase 6 must verify this HMAC-SHA256 signature, every artifact SHA-256 hash, "
    "and the repository base commit before applying or executing anything in an isolated sandbox."
)


class HandoffSigningError(RuntimeError):
    """Raised when REMEDIATION_HANDOFF_SIGNING_KEY is missing or too short."""


@dataclass(frozen=True)
class HandoffVerificationResult:
    valid: bool
    errors: tuple[str, ...] = ()


def _canonical_json_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _compute_hmac_sha256(payload_bytes: bytes, signing_key: str) -> str:
    key_bytes = signing_key.encode("utf-8")
    if len(key_bytes) < 32:
        raise HandoffSigningError("REMEDIATION_HANDOFF_SIGNING_KEY must be at least 32 bytes")
    return hmac.new(key_bytes, payload_bytes, hashlib.sha256).hexdigest()


def build_signed_handoff(
    *,
    proposal_id: int,
    patch_version_id: int,
    version_number: int,
    incident_id: int,
    investigation_id: int,
    hypothesis_id: int | None,
    repository_id: int | None,
    base_commit_hash: str,
    unified_diff: str,
    diff_sha256: str,
    patched_file_hashes: dict[str, str],
    regression_tests: Sequence[dict[str, Any]],
    plan: dict[str, Any],
    risk_assessment: dict[str, Any],
    validation_results: Sequence[dict[str, Any]],
    scan_findings: Sequence[dict[str, Any]],
    uncertainties: Sequence[str],
    expected_behavior: str,
    proposal_status: str,
    signing_key: str | None = None,
    generated_at: datetime | None = None,
) -> dict[str, Any]:
    """Build and HMAC-SHA256 sign a read-only Phase 6 handoff manifest."""
    resolved_key = signing_key if signing_key is not None else (get_settings().remediation_handoff_signing_key or "")
    if len(resolved_key.encode("utf-8")) < 32:
        raise HandoffSigningError("REMEDIATION_HANDOFF_SIGNING_KEY is not configured or shorter than 32 bytes")

    ts = (generated_at or datetime.now(timezone.utc)).isoformat()

    artifact_hashes: dict[str, str] = {"patch.diff": diff_sha256}
    for path, h in sorted(patched_file_hashes.items()):
        artifact_hashes[path] = h

    serialized_tests: list[dict[str, Any]] = []
    for t in regression_tests:
        code = str(t.get("code", ""))
        t_sha = str(t.get("sha256") or hashlib.sha256(code.encode("utf-8")).hexdigest())
        t_path = str(t.get("file_path", ""))
        if t_path:
            artifact_hashes[t_path] = t_sha
        serialized_tests.append(
            {
                "test_id": str(t.get("test_id", "")),
                "file_path": t_path,
                "framework": str(t.get("framework", "pytest")),
                "defect_description": str(t.get("defect_description", "")),
                "expected_result": str(t.get("expected_result", "")),
                "why_reproduces": str(t.get("why_reproduces", "")),
                "code": code,
                "fixtures": list(t.get("fixtures", [])),
                "dependencies": list(t.get("dependencies", [])),
                "requires_phase6_verification": True,
                "structural_valid": bool(t.get("structural_valid", False)),
                "sha256": t_sha,
            }
        )

    payload: dict[str, Any] = {
        "manifest_version": HANDOFF_MANIFEST_VERSION,
        "generated_at": ts,
        "read_only": True,
        "code_executed_in_phase5": False,
        "execution_statement": NO_EXECUTION_STATEMENT,
        "proposal_id": int(proposal_id),
        "patch_version_id": int(patch_version_id),
        "version_number": int(version_number),
        "proposal_status": str(proposal_status),
        "incident_id": int(incident_id),
        "investigation_id": int(investigation_id),
        "hypothesis_id": int(hypothesis_id) if hypothesis_id is not None else None,
        "repository_id": int(repository_id) if repository_id is not None else None,
        "base_commit_hash": str(base_commit_hash),
        "unified_diff": str(unified_diff),
        "diff_sha256": str(diff_sha256),
        "artifact_hashes": artifact_hashes,
        "regression_tests": serialized_tests,
        "plan": dict(plan),
        "risk_assessment": dict(risk_assessment),
        "validation_results": [dict(v) for v in validation_results],
        "scan_findings": [dict(f) for f in scan_findings],
        "uncertainties": list(uncertainties),
        "expected_behavior": str(expected_behavior),
        "required_sandbox_resources": {
            "network": "disabled",
            "filesystem": "isolated_ephemeral_copy",
            "runtime": "python3.12",
            "test_framework": "pytest",
        },
        "expected_validation_criteria": [
            "Verify HMAC-SHA256 signature and payload_sha256 before unpacking.",
            "Verify repository HEAD/commit matches base_commit_hash and all cited files match.",
            "Apply unified_diff cleanly inside an isolated ephemeral sandbox.",
            "Run regression tests before and after patch inside the sandbox.",
            "Run existing repository test suite inside the sandbox with zero regressions.",
        ],
    }

    payload_bytes = _canonical_json_bytes(payload)
    payload_sha256 = hashlib.sha256(payload_bytes).hexdigest()
    signature = _compute_hmac_sha256(payload_bytes, resolved_key)

    return {
        "payload": payload,
        "payload_sha256": payload_sha256,
        "signature_algorithm": HANDOFF_SIGNATURE_ALGORITHM,
        "hmac_sha256": signature,
    }


def verify_handoff(
    manifest: dict[str, Any],
    *,
    signing_key: str,
) -> HandoffVerificationResult:
    """Pure verifier for a signed Phase 6 handoff manifest (detects tampering with any field)."""
    errors: list[str] = []

    if not isinstance(manifest, dict):
        return HandoffVerificationResult(valid=False, errors=("Manifest must be a dict",))

    if len(signing_key.encode("utf-8")) < 32:
        return HandoffVerificationResult(valid=False, errors=("Signing key must be at least 32 bytes",))

    payload = manifest.get("payload")
    if not isinstance(payload, dict):
        return HandoffVerificationResult(valid=False, errors=("Manifest missing 'payload' object",))

    if manifest.get("signature_algorithm") != HANDOFF_SIGNATURE_ALGORITHM:
        errors.append(f"Unsupported signature_algorithm: {manifest.get('signature_algorithm')}")

    payload_bytes = _canonical_json_bytes(payload)
    computed_payload_sha = hashlib.sha256(payload_bytes).hexdigest()
    claimed_payload_sha = str(manifest.get("payload_sha256", ""))
    if not hmac.compare_digest(computed_payload_sha, claimed_payload_sha):
        errors.append("payload_sha256 mismatch (payload was modified)")

    expected_sig = _compute_hmac_sha256(payload_bytes, signing_key)
    claimed_sig = str(manifest.get("hmac_sha256", ""))
    if not hmac.compare_digest(expected_sig, claimed_sig):
        errors.append("HMAC-SHA256 signature verification failed")

    # Verify internal integrity hashes
    unified_diff = payload.get("unified_diff")
    diff_sha = payload.get("diff_sha256")
    if not isinstance(unified_diff, str) or not isinstance(diff_sha, str):
        errors.append("Missing unified_diff or diff_sha256")
    else:
        actual_diff_sha = hashlib.sha256(unified_diff.encode("utf-8")).hexdigest()
        if not hmac.compare_digest(actual_diff_sha, diff_sha):
            errors.append("diff_sha256 does not match unified_diff content")

    artifact_hashes = payload.get("artifact_hashes")
    if not isinstance(artifact_hashes, dict):
        errors.append("Missing artifact_hashes map")
    else:
        if isinstance(diff_sha, str) and artifact_hashes.get("patch.diff") != diff_sha:
            errors.append("artifact_hashes['patch.diff'] does not match diff_sha256")

        tests = payload.get("regression_tests", [])
        if isinstance(tests, list):
            for t in tests:
                if not isinstance(t, dict):
                    errors.append("Malformed regression_test entry")
                    continue
                t_code = str(t.get("code", ""))
                t_sha = str(t.get("sha256", ""))
                actual_t_sha = hashlib.sha256(t_code.encode("utf-8")).hexdigest()
                if not hmac.compare_digest(actual_t_sha, t_sha):
                    errors.append(f"Regression test '{t.get('test_id')}' sha256 mismatch")
                t_path = str(t.get("file_path", ""))
                if t_path and artifact_hashes.get(t_path) != t_sha:
                    errors.append(f"artifact_hashes['{t_path}'] does not match test sha256")

    if payload.get("code_executed_in_phase5") is not False:
        errors.append("code_executed_in_phase5 must be False")
    if "NO CODE OR TESTS HAVE BEEN EXECUTED" not in str(payload.get("execution_statement", "")):
        errors.append("execution_statement must explicitly state that no code has been executed")

    return HandoffVerificationResult(valid=len(errors) == 0, errors=tuple(errors))

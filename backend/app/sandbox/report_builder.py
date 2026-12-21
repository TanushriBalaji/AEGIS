"""Bounded Phase 6 validation report builder with canonical SHA-256 hashing (D11)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
from typing import Any

from app.models.validation import MAX_VALIDATION_REPORT_JSON_BYTES, ValidationOutcome
from app.sandbox.decision_engine import DecisionResult
from app.sandbox.findings import NormalizedSecurityFinding

VALIDATION_REPORT_VERSION = "phase6-report-v1"


@dataclass(frozen=True)
class BuiltValidationReport:
    payload: dict[str, Any]
    report_sha256: str
    byte_size: int


def _canonical_json_bytes(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def build_validation_report(
    *,
    validation_run_id: int,
    proposal_id: int,
    patch_version_id: int,
    incident_id: int,
    investigation_id: int,
    repository_name: str | None,
    base_commit_hash: str | None,
    profile_name: str,
    isolation_mode: str,
    development_only_isolation: bool,
    decision: DecisionResult,
    test_summaries: Sequence[Mapping[str, Any]],
    findings: Sequence[NormalizedSecurityFinding],
    scanner_manifest: Mapping[str, Any],
    checkout_manifest_sha256: str | None,
    patched_diff_sha256: str | None,
    generated_at: datetime,
    max_bytes: int = MAX_VALIDATION_REPORT_JSON_BYTES,
) -> BuiltValidationReport:
    """Build a bounded, deterministic JSON validation report and compute its SHA-256 hash."""
    ts = (
        generated_at.astimezone(timezone.utc)
        if generated_at.tzinfo
        else generated_at.replace(tzinfo=timezone.utc)
    ).isoformat()

    serialized_findings = [
        {
            "scanner": f.scanner,
            "rule_id": f.rule_id,
            "file_path": f.file_path,
            "start_line": f.start_line,
            "end_line": f.end_line,
            "severity": f.severity.value,
            "comparison_status": f.comparison_status.value,
            "description": f.description[:500],
            "fingerprint": f.fingerprint,
            "scanner_version": f.scanner_version,
        }
        for f in findings[:100]
    ]

    payload: dict[str, Any] = {
        "report_version": VALIDATION_REPORT_VERSION,
        "generated_at": ts,
        "validation_run_id": int(validation_run_id),
        "proposal_id": int(proposal_id),
        "patch_version_id": int(patch_version_id),
        "incident_id": int(incident_id),
        "investigation_id": int(investigation_id),
        "repository_name": repository_name,
        "base_commit_hash": base_commit_hash,
        "profile_name": profile_name,
        "isolation_mode": isolation_mode,
        "development_only_isolation": bool(development_only_isolation),
        "phase7_requires_dev_isolation_ack": bool(decision.phase7_requires_dev_isolation_ack),
        "outcome": decision.outcome.value,
        "reasons": list(decision.reasons[:20]),
        "warnings": list(decision.warnings[:20]),
        "scanner_freshness_note": decision.scanner_freshness_note,
        "checkout_manifest_sha256": checkout_manifest_sha256,
        "patched_diff_sha256": patched_diff_sha256,
        "test_summaries": [dict(s) for s in test_summaries[:10]],
        "security_findings_total": len(findings),
        "security_findings_truncated": len(findings) > 100,
        "security_findings": serialized_findings,
        "executed_scanners": list(
            scanner_manifest.get("executed_scanners") or ["semgrep", "gitleaks", "trivy"]
        ),
        "skipped_scanners": dict(
            scanner_manifest.get("skipped_scanners")
            or {
                "pip-audit": "not run (requires network); dependency CVE coverage comes only from Trivy's vendored offline database"
            }
        ),
        "scanner_manifest": dict(scanner_manifest),
        "authorization_statement": (
            "Validation never authorizes merge, push, or deployment. "
            "Human approval is required before any downstream Phase 7 action."
        ),
    }

    raw = _canonical_json_bytes(payload)
    if len(raw) > max_bytes:
        # Trim findings list deterministically to stay within the PostgreSQL byte cap
        while len(raw) > max_bytes and payload["security_findings"]:
            payload["security_findings"].pop()
            payload["security_findings_truncated"] = True
            raw = _canonical_json_bytes(payload)

    if len(raw) > max_bytes:
        raise ValueError(f"Validation report ({len(raw)} bytes) exceeds cap ({max_bytes} bytes)")

    return BuiltValidationReport(
        payload=payload,
        report_sha256=hashlib.sha256(raw).hexdigest(),
        byte_size=len(raw),
    )


def verify_report_hash(payload: Mapping[str, Any], expected_sha256: str) -> bool:
    """Pure verifier confirming report payload matches its recorded SHA-256."""
    actual = hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()
    return hmac.compare_digest(actual, str(expected_sha256 or ""))

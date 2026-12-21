"""Pure security finding normalizer, secret masker, and baseline-vs-patched comparator (D8).

Every raw finding description is passed through the Phase 2 redactor plus
explicit secret-value masking before normalization or persistence so raw secret
values never reach ``security_findings`` or validation reports.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import hashlib
import re

from app.investigation.evidence import sanitize_plain_text
from app.models.validation import FindingComparisonStatus, FindingSeverity
from app.processing.redaction import build_default_redactor

_SEVERITY_MAP: dict[str, FindingSeverity] = {
    "CRITICAL": FindingSeverity.CRITICAL,
    "ERROR": FindingSeverity.HIGH,
    "HIGH": FindingSeverity.HIGH,
    "WARNING": FindingSeverity.MEDIUM,
    "MEDIUM": FindingSeverity.MEDIUM,
    "LOW": FindingSeverity.LOW,
    "INFO": FindingSeverity.INFO,
    "NOTE": FindingSeverity.INFO,
}

# Defense-in-depth extra secret patterns on top of the Phase 2 redactor
_EXTRA_SECRET_RE = re.compile(
    r"(?:"
    r"ghp_[A-Za-z0-9]{20,}"
    r"|gho_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|sk_live_[A-Za-z0-9]{16,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"
    r")"
)


@dataclass(frozen=True)
class RawScannerFinding:
    scanner: str
    rule_id: str
    file_path: str
    severity: str
    description: str
    scanner_version: str
    start_line: int | None = None
    end_line: int | None = None
    raw_secret: str | None = None


@dataclass(frozen=True)
class NormalizedSecurityFinding:
    scanner: str
    rule_id: str
    file_path: str
    start_line: int | None
    end_line: int | None
    severity: FindingSeverity
    description: str
    fingerprint: str
    scanner_version: str
    comparison_status: FindingComparisonStatus = FindingComparisonStatus.NEW


def mask_finding_text(text: str, *, raw_secret: str | None = None, max_length: int = 2000) -> str:
    """Redact and mask any secret material so raw credentials never reach storage."""
    cleaned = str(text or "")
    if raw_secret:
        cleaned = cleaned.replace(raw_secret, "[REDACTED_SECRET]")
    redactor = build_default_redactor(redact_pii=True)
    cleaned = redactor.redact_text(cleaned).value
    cleaned = _EXTRA_SECRET_RE.sub("[REDACTED_SECRET]", cleaned)
    return sanitize_plain_text(cleaned, max_length=max_length)


def normalize_severity(raw_severity: str) -> FindingSeverity:
    key = str(raw_severity or "MEDIUM").strip().upper()
    return _SEVERITY_MAP.get(key, FindingSeverity.MEDIUM)


def compute_finding_fingerprint(
    *,
    scanner: str,
    rule_id: str,
    file_path: str,
    start_line: int | None,
    masked_description: str,
) -> str:
    """Deterministic SHA-256 fingerprint computed ONLY from masked fields (never raw secrets)."""
    canonical = f"{scanner.lower()}|{rule_id}|{file_path}|{start_line or 0}|{masked_description}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def normalize_finding(raw: RawScannerFinding) -> NormalizedSecurityFinding:
    """Normalize and mask a single scanner finding into a storage-safe record."""
    scanner = sanitize_plain_text(raw.scanner, max_length=64).lower() or "unknown"
    rule_id = mask_finding_text(raw.rule_id, raw_secret=raw.raw_secret, max_length=255) or "unknown-rule"
    file_path = mask_finding_text(
        raw.file_path.replace("\\", "/"),
        raw_secret=raw.raw_secret,
        max_length=512,
    ) or "unknown"
    description = mask_finding_text(raw.description, raw_secret=raw.raw_secret, max_length=2000)
    severity = normalize_severity(raw.severity)
    scanner_version = sanitize_plain_text(raw.scanner_version, max_length=64) or "unknown"
    start_line = raw.start_line if (raw.start_line is not None and raw.start_line >= 1) else None
    end_line = raw.end_line if (raw.end_line is not None and raw.end_line >= 1) else start_line

    fp = compute_finding_fingerprint(
        scanner=scanner,
        rule_id=rule_id,
        file_path=file_path,
        start_line=start_line,
        masked_description=description,
    )
    return NormalizedSecurityFinding(
        scanner=scanner,
        rule_id=rule_id,
        file_path=file_path,
        start_line=start_line,
        end_line=end_line,
        severity=severity,
        description=description,
        fingerprint=fp,
        scanner_version=scanner_version,
    )


def compare_findings(
    baseline: Sequence[NormalizedSecurityFinding],
    patched: Sequence[NormalizedSecurityFinding],
) -> list[NormalizedSecurityFinding]:
    """Compare baseline vs patched normalized findings into NEW, EXISTING, and RESOLVED."""
    base_by_fp = {f.fingerprint: f for f in baseline}
    patched_by_fp = {f.fingerprint: f for f in patched}

    results: list[NormalizedSecurityFinding] = []
    for fp, finding in sorted(patched_by_fp.items()):
        status = (
            FindingComparisonStatus.EXISTING
            if fp in base_by_fp
            else FindingComparisonStatus.NEW
        )
        results.append(
            NormalizedSecurityFinding(
                scanner=finding.scanner,
                rule_id=finding.rule_id,
                file_path=finding.file_path,
                start_line=finding.start_line,
                end_line=finding.end_line,
                severity=finding.severity,
                description=finding.description,
                fingerprint=finding.fingerprint,
                scanner_version=finding.scanner_version,
                comparison_status=status,
            )
        )
    for fp, finding in sorted(base_by_fp.items()):
        if fp not in patched_by_fp:
            results.append(
                NormalizedSecurityFinding(
                    scanner=finding.scanner,
                    rule_id=finding.rule_id,
                    file_path=finding.file_path,
                    start_line=finding.start_line,
                    end_line=finding.end_line,
                    severity=finding.severity,
                    description=finding.description,
                    fingerprint=finding.fingerprint,
                    scanner_version=finding.scanner_version,
                    comparison_status=FindingComparisonStatus.RESOLVED,
                )
            )
    return results

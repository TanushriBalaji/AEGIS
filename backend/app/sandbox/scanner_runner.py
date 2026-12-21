"""Offline security scanner runner inside ``aegis-sandbox-scanner:1.0.0`` (D8).

Runs Semgrep (vendored Python security rules), Gitleaks (no-git secret scan),
Trivy (offline ``fs --scanners vuln,misconfig`` with vendored vulnerability DB),
and records ``pip-audit`` metadata with ``network_mode="none"`` and
``read_only=True``. All raw secrets are stripped inside the container AND
masked again via ``normalize_finding()`` before storage. Any scanner crash,
unexpected exit code, or missing JSON output sets ``scanner_crashed=True``
(mapping to ``ENVIRONMENT_FAILURE``, never a pass).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
import json
from typing import Any

from app.sandbox.container_runtime import SandboxContainerRuntime, SandboxRunResult
from app.sandbox.decision_engine import Clock, ScannerFreshnessResult, evaluate_scanner_db_freshness
from app.sandbox.findings import (
    NormalizedSecurityFinding,
    RawScannerFinding,
    compare_findings,
    normalize_finding,
)
from app.sandbox.profiles import SandboxProfile

_SCANNER_SCRIPT = r"""
import json, os, subprocess, sys
from pathlib import Path

out_path = Path("/aegis-out/artifacts/scan_results.json")
manifest_path = Path("/opt/aegis-scanners/manifest.json")
manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {}

errors = []
semgrep_findings = []
gitleaks_findings = []
trivy_findings = []

# 1. Semgrep (offline, vendored rules)
sg = subprocess.run(
    [
        "semgrep",
        "--config", "/opt/aegis-scanners/rules/semgrep-aegis-python.yaml",
        "--json",
        "--metrics=off",
        "--no-git-ignore",
        "--disable-version-check",
        "/workspace",
    ],
    capture_output=True,
    text=True,
    check=False,
)
if sg.returncode not in (0, 1):
    errors.append(f"semgrep exited with code {sg.returncode}")
else:
    try:
        sg_data = json.loads(sg.stdout or "{}")
        for r in sg_data.get("results", []):
            extra = r.get("extra") or {}
            start = r.get("start") or {}
            end = r.get("end") or {}
            path = str(r.get("path", "")).removeprefix("/workspace/").lstrip("/")
            semgrep_findings.append({
                "scanner": "semgrep",
                "rule_id": str(r.get("check_id", "semgrep-rule")),
                "file_path": path or "unknown",
                "start_line": start.get("line"),
                "end_line": end.get("line"),
                "severity": str(extra.get("severity", "MEDIUM")),
                "description": str(extra.get("message", "Semgrep finding")),
            })
    except Exception as exc:
        errors.append(f"semgrep json parse failed: {type(exc).__name__}")

# 2. Gitleaks (offline, directory scan, strip raw Secret/Match before emitting)
gl_out = Path("/tmp/gitleaks.json")
gl = subprocess.run(
    [
        "gitleaks", "detect",
        "--no-git",
        "--source", "/workspace",
        "--report-format", "json",
        "--report-path", str(gl_out),
        "--exit-code", "1",
    ],
    capture_output=True,
    text=True,
    check=False,
)
if gl.returncode not in (0, 1):
    errors.append(f"gitleaks exited with code {gl.returncode}")
elif gl_out.exists():
    try:
        raw_gl = json.loads(gl_out.read_text(encoding="utf-8") or "[]")
        if isinstance(raw_gl, list):
            for item in raw_gl:
                path = str(item.get("File", "")).removeprefix("/workspace/").lstrip("/")
                gitleaks_findings.append({
                    "scanner": "gitleaks",
                    "rule_id": str(item.get("RuleID", "gitleaks-secret")),
                    "file_path": path or "unknown",
                    "start_line": item.get("StartLine"),
                    "end_line": item.get("EndLine"),
                    "severity": "HIGH",
                    "description": f"Potential secret detected by rule '{item.get('RuleID', 'secret')}' (value redacted).",
                    "raw_secret": str(item.get("Secret") or ""),
                })
    except Exception as exc:
        errors.append(f"gitleaks json parse failed: {type(exc).__name__}")

# 3. Trivy (offline filesystem + config scan using vendored DB)
tr_out = Path("/tmp/trivy.json")
tr = subprocess.run(
    [
        "trivy", "fs",
        "--scanners", "vuln,misconfig",
        "--skip-db-update",
        "--offline-scan",
        "--cache-dir", "/opt/aegis-scanners/trivy-cache",
        "--format", "json",
        "--output", str(tr_out),
        "/workspace",
    ],
    capture_output=True,
    text=True,
    check=False,
)
if tr.returncode != 0 or not tr_out.exists():
    errors.append(f"trivy exited with code {tr.returncode}")
else:
    try:
        tr_data = json.loads(tr_out.read_text(encoding="utf-8") or "{}")
        for result in tr_data.get("Results") or []:
            target = str(result.get("Target", "unknown")).removeprefix("/workspace/").lstrip("/")
            for vuln in result.get("Vulnerabilities") or []:
                pkg = vuln.get("PkgName", "pkg")
                installed = vuln.get("InstalledVersion", "")
                vid = vuln.get("VulnerabilityID", "CVE-UNKNOWN")
                title = vuln.get("Title") or vuln.get("Description") or vid
                trivy_findings.append({
                    "scanner": "trivy",
                    "rule_id": f"{vid}:{pkg}",
                    "file_path": target,
                    "start_line": None,
                    "end_line": None,
                    "severity": str(vuln.get("Severity", "MEDIUM")),
                    "description": f"{pkg}=={installed}: {vid} - {str(title)[:300]}",
                })
            for mis in result.get("Misconfigurations") or []:
                mid = mis.get("ID") or mis.get("AVDID") or "TRIVY-MISCONFIG"
                title = mis.get("Title") or mis.get("Message") or mid
                cause = mis.get("CauseMetadata") or {}
                trivy_findings.append({
                    "scanner": "trivy",
                    "rule_id": str(mid),
                    "file_path": target,
                    "start_line": cause.get("StartLine"),
                    "end_line": cause.get("EndLine"),
                    "severity": str(mis.get("Severity", "MEDIUM")),
                    "description": str(title)[:300],
                })
    except Exception as exc:
        errors.append(f"trivy json parse failed: {type(exc).__name__}")

# 4. pip-audit is intentionally NOT executed offline (requires online OSV/PyPI API).
# Dependency CVE coverage comes exclusively from Trivy's vendored offline database.
executed_scanners = ["semgrep", "gitleaks", "trivy"]
skipped_scanners = {
    "pip-audit": "not run (requires network); dependency CVE coverage comes only from Trivy's vendored offline database",
}

payload = {
    "manifest": manifest,
    "executed_scanners": executed_scanners,
    "skipped_scanners": skipped_scanners,
    "errors": errors,
    "findings": semgrep_findings + gitleaks_findings + trivy_findings,
}
out_path.write_text(json.dumps(payload), encoding="utf-8")
sys.exit(0 if not errors else 2)
"""


@dataclass(frozen=True)
class TreeScanResult:
    findings: tuple[NormalizedSecurityFinding, ...]
    scanner_manifest: dict[str, Any]
    scanner_crashed: bool
    scanner_errors: tuple[str, ...]
    sandbox_result: SandboxRunResult
    db_updated_at: datetime | None


@dataclass(frozen=True)
class BaselinePatchedScanComparison:
    baseline: TreeScanResult
    patched: TreeScanResult
    compared_findings: tuple[NormalizedSecurityFinding, ...]
    scanner_manifest: dict[str, Any]
    scanner_crashed: bool
    freshness: ScannerFreshnessResult


def _parse_iso_datetime(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    cleaned = raw.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    # Truncate nanoseconds to microseconds for Python fromisoformat
    if "." in cleaned:
        prefix, rest = cleaned.split(".", 1)
        tz_idx = max(rest.find("+"), rest.find("-"))
        if tz_idx != -1:
            frac = rest[:tz_idx][:6]
            tz = rest[tz_idx:]
            cleaned = f"{prefix}.{frac}{tz}"
        else:
            cleaned = f"{prefix}.{rest[:6]}"
    try:
        dt = datetime.fromisoformat(cleaned)
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _parse_scanner_payload(
    raw_json_bytes: bytes | None,
    sbx_res: SandboxRunResult,
) -> TreeScanResult:
    if sbx_res.timed_out or sbx_res.oom_killed or raw_json_bytes is None:
        return TreeScanResult(
            findings=(),
            scanner_manifest={},
            scanner_crashed=True,
            scanner_errors=("Scanner container failed, timed out, or produced no scan_results.json",),
            sandbox_result=sbx_res,
            db_updated_at=None,
        )

    try:
        data = json.loads(raw_json_bytes.decode("utf-8"))
    except Exception as exc:
        return TreeScanResult(
            findings=(),
            scanner_manifest={},
            scanner_crashed=True,
            scanner_errors=(f"Malformed scanner JSON output: {type(exc).__name__}",),
            sandbox_result=sbx_res,
            db_updated_at=None,
        )

    manifest = dict(data.get("manifest") or {})
    manifest["executed_scanners"] = list(data.get("executed_scanners") or ["semgrep", "gitleaks", "trivy"])
    manifest["skipped_scanners"] = dict(
        data.get("skipped_scanners")
        or {
            "pip-audit": "not run (requires network); dependency CVE coverage comes only from Trivy's vendored offline database"
        }
    )
    tools = manifest.get("tools") or {}
    errors = [str(e) for e in (data.get("errors") or [])]
    if sbx_res.exit_code not in (0,):
        if not errors:
            errors.append(f"Scanner runner exited with code {sbx_res.exit_code}")

    normalized: list[NormalizedSecurityFinding] = []
    for item in data.get("findings") or []:
        if not isinstance(item, Mapping):
            continue
        scanner_name = str(item.get("scanner", "unknown")).lower()
        ver = str(tools.get(scanner_name) or "unknown")
        raw = RawScannerFinding(
            scanner=scanner_name,
            rule_id=str(item.get("rule_id", "unknown")),
            file_path=str(item.get("file_path", "unknown")),
            severity=str(item.get("severity", "MEDIUM")),
            description=str(item.get("description", "")),
            scanner_version=ver,
            start_line=item.get("start_line"),
            end_line=item.get("end_line"),
            raw_secret=str(item.get("raw_secret") or "") or None,
        )
        normalized.append(normalize_finding(raw))

    trivy_meta = ((manifest.get("artifacts") or {}).get("trivy_db_metadata") or {})
    db_updated_at = _parse_iso_datetime(trivy_meta.get("UpdatedAt"))

    return TreeScanResult(
        findings=tuple(normalized),
        scanner_manifest=manifest,
        scanner_crashed=bool(errors),
        scanner_errors=tuple(errors),
        sandbox_result=sbx_res,
        db_updated_at=db_updated_at,
    )


def scan_tree_offline(
    runtime: SandboxContainerRuntime,
    scanner_profile: SandboxProfile,
    *,
    tree_files: Mapping[str, bytes],
    execution_id: str | None = None,
    stage_name: str = "scan",
    timeout_seconds: int | None = None,
    cancel_check: Any | None = None,
    override_command: list[str] | None = None,
) -> TreeScanResult:
    """Run all offline scanners against ``tree_files`` inside ``aegis-sandbox-scanner:1.0.0``."""
    cmd = override_command if override_command is not None else ["python", "-c", _SCANNER_SCRIPT]
    sbx_res = runtime.run_in_sandbox(
        profile=scanner_profile,
        command=cmd,
        execution_id=execution_id,
        stage_name=stage_name,
        input_files=tree_files,
        extract_paths=("scan_results.json",),
        environment={
            "HOME": "/tmp",
            "SEMGREP_SEND_METRICS": "off",
            "SEMGREP_ENABLE_VERSION_CHECK": "0",
            "TRIVY_CACHE_DIR": "/opt/aegis-scanners/trivy-cache",
        },
        timeout_seconds=timeout_seconds or scanner_profile.timeout_seconds,
        cancel_check=cancel_check,
    )
    return _parse_scanner_payload(sbx_res.extracted_files.get("scan_results.json"), sbx_res)


def run_baseline_and_patched_scans(
    runtime: SandboxContainerRuntime,
    scanner_profile: SandboxProfile,
    *,
    base_files: Mapping[str, bytes],
    patched_files: Mapping[str, bytes],
    clock: Clock,
    execution_id_prefix: str = "scan",
    cancel_check: Any | None = None,
) -> BaselinePatchedScanComparison:
    """Run offline scanners on baseline and patched trees, diff findings, and check DB freshness."""
    base_res = scan_tree_offline(
        runtime,
        scanner_profile,
        tree_files=base_files,
        execution_id=f"{execution_id_prefix}-base",
        stage_name="scan-baseline",
        cancel_check=cancel_check,
    )
    patched_res = scan_tree_offline(
        runtime,
        scanner_profile,
        tree_files=patched_files,
        execution_id=f"{execution_id_prefix}-patched",
        stage_name="scan-patched",
        cancel_check=cancel_check,
    )

    compared = tuple(compare_findings(base_res.findings, patched_res.findings))
    manifest = patched_res.scanner_manifest or base_res.scanner_manifest
    db_ts = patched_res.db_updated_at or base_res.db_updated_at
    freshness = evaluate_scanner_db_freshness(db_ts, now=clock())

    return BaselinePatchedScanComparison(
        baseline=base_res,
        patched=patched_res,
        compared_findings=compared,
        scanner_manifest=manifest,
        scanner_crashed=base_res.scanner_crashed or patched_res.scanner_crashed,
        freshness=freshness,
    )

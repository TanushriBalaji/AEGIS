"""Fixed-template, sanitized, redacted, markdown-escaped Pull Request body builder (D9).

Security invariants:
- Generated deterministically from database records, NEVER from an LLM.
- Every untrusted text field is redacted (private keys, GitHub tokens, Phase 2
  RegexRedactor), control-char stripped, length-capped, HTML-escaped, and
  neutralized against @mentions, #123 issue auto-references, and user-controlled
  markdown/URL links.
- Always includes provenance hashes, the development-only isolation notice
  when applicable, and the mandatory notice that nothing is merged or deployed.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import re

from app.investigation.evidence import sanitize_plain_text
from app.processing.redaction import build_default_redactor

_REDACTOR = build_default_redactor()
_GITHUB_TOKEN_RE = re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{10,255}\b")
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")
_MD_LINK_RE = re.compile(r"\[([^\]]*)\]\(([^)]*)\)")
_URL_RE = re.compile(r"(?:https?|ftp|javascript|data):[^\s)\]>\"']+", re.IGNORECASE)
_MENTION_RE = re.compile(r"(?<![A-Za-z0-9_])@([A-Za-z0-9][A-Za-z0-9-]{0,38})")
_ISSUE_REF_RE = re.compile(r"(?<![A-Za-z0-9_])#(\d+)")

_MAX_PR_BODY_CHARS = 32_768


@dataclass(frozen=True)
class PrBodyInput:
    publication_key: str
    incident_id: int
    incident_title: str
    primary_service: str
    investigation_id: int
    root_cause_summary: str
    proposal_id: int
    patch_version_id: int
    patch_version_number: int
    remediation_summary: str
    risk_level: str
    changed_files: Sequence[str]
    validation_run_id: int
    validation_outcome: str
    isolation_mode: str
    development_only_isolation: bool
    validation_warnings: Sequence[str]
    base_branch: str
    base_commit_sha: str
    published_commit_sha: str
    patch_sha256: str
    report_sha256: str
    approver_email: str | None = None


def sanitize_pr_text(raw: str, *, max_length: int = 1200) -> str:
    """Redact secrets, strip control chars, escape HTML/markdown, neutralize mentions/issues/links."""
    text = str(raw or "")
    text = _PRIVATE_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    text = _GITHUB_TOKEN_RE.sub("[REDACTED_GITHUB_TOKEN]", text)
    text = _REDACTOR.redact_text(text).value
    text = sanitize_plain_text(text, max_length=max_length)

    # Neutralize markdown links and raw URLs so untrusted text cannot inject clickable links
    text = _MD_LINK_RE.sub(lambda m: f"{m.group(1)} [link-removed]", text)
    text = _URL_RE.sub("[url-removed]", text)

    # Escape HTML angle brackets so no raw HTML can render
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    # Neutralize @mentions and #123 auto-references so GitHub never pings people or links issues
    text = _MENTION_RE.sub(r"at-\1", text)
    text = _ISSUE_REF_RE.sub(r"ref-\1", text)

    # Escape backticks to prevent breaking out of inline formatting
    text = text.replace("`", "'")
    return text[:max_length]


def build_pr_body(data: PrBodyInput) -> str:
    """Build a deterministic, safe Pull Request body from verified database facts."""
    inc_title = sanitize_pr_text(data.incident_title, max_length=300)
    service = sanitize_pr_text(data.primary_service, max_length=120)
    rc_summary = sanitize_pr_text(data.root_cause_summary, max_length=1500)
    rem_summary = sanitize_pr_text(data.remediation_summary, max_length=1500)
    risk = sanitize_pr_text(data.risk_level, max_length=32)
    outcome = sanitize_pr_text(data.validation_outcome, max_length=64)
    iso_mode = sanitize_pr_text(data.isolation_mode, max_length=64)

    safe_files = [sanitize_pr_text(f, max_length=256) for f in list(data.changed_files)[:50]]
    files_md = "\n".join(f"- `{f}`" for f in safe_files) if safe_files else "- (none)"

    safe_warnings = [sanitize_pr_text(w, max_length=300) for w in list(data.validation_warnings)[:20]]
    warnings_md = (
        "\n".join(f"- {w}" for w in safe_warnings)
        if safe_warnings
        else "- None"
    )

    dev_iso_block = ""
    if data.development_only_isolation:
        dev_iso_block = (
            "\n> **Development-Only Isolation Notice:** Sandbox validation ran under "
            f"`{iso_mode}` without gVisor kernel isolation. An administrator explicitly "
            "recorded `HUMAN_DEV_ISOLATION_ACK` before authorizing this Pull Request.\n"
        )

    body = f"""## AEGIS Guarded Remediation Pull Request

> **Mandatory Notice:** This Pull Request was opened by AEGIS for **human review only**. AEGIS **never** merges, approves, or deploys Pull Requests and never modifies branch protection rules.

### Incident & Root Cause
- **Incident ID:** {int(data.incident_id)}
- **Service:** {service}
- **Title:** {inc_title}
- **Investigation ID:** {int(data.investigation_id)}
- **Root Cause Summary:** {rc_summary}

### Remediation Summary
- **Proposal ID:** {int(data.proposal_id)} (Patch Version {int(data.patch_version_number)}, ID {int(data.patch_version_id)})
- **Risk Level:** {risk}
- **Summary:** {rem_summary}
- **Changed Files:**
{files_md}

### Validation Summary (Phase 6)
- **Validation Run ID:** {int(data.validation_run_id)}
- **Outcome:** {outcome}
- **Isolation Mode:** {iso_mode}
- **Development-Only Isolation:** {"Yes" if data.development_only_isolation else "No"}
{dev_iso_block}
**Warnings:**
{warnings_md}

### Provenance & Integrity Hashes
| Field | Value |
|---|---|
| Publication Key | `{sanitize_pr_text(data.publication_key, max_length=64)}` |
| Base Branch | `{sanitize_pr_text(data.base_branch, max_length=128)}` |
| Base Commit SHA | `{sanitize_pr_text(data.base_commit_sha, max_length=40)}` |
| Published Commit SHA | `{sanitize_pr_text(data.published_commit_sha, max_length=40)}` |
| Patch Diff SHA-256 | `{sanitize_pr_text(data.patch_sha256, max_length=64)}` |
| Validation Report SHA-256 | `{sanitize_pr_text(data.report_sha256, max_length=64)}` |

### Human Review Checklist
- [ ] Verify the diff matches the incident root cause and introduces no unintended side effects.
- [ ] Review all Phase 6 validation warnings and offline security scan findings.
- [ ] Confirm external CI checks pass before any human merge decision.
"""
    return body[:_MAX_PR_BODY_CHARS]

"""Pure sensitive-area and forbidden-path policy table and matcher (D3/D5/D7)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from app.core.config import get_settings


@dataclass(frozen=True)
class PolicyConfig:
    """Immutable snapshot of path/symbol policy rules for pure evaluation."""

    allowed_extensions: tuple[str, ...]
    forbidden_paths: tuple[str, ...]
    sensitive_path_patterns: tuple[str, ...]
    sensitive_symbol_patterns: tuple[str, ...]

    @classmethod
    def from_settings(cls) -> PolicyConfig:
        cfg = get_settings()
        return cls(
            allowed_extensions=cfg.remediation_allowed_extensions_tuple,
            forbidden_paths=cfg.remediation_forbidden_paths_tuple,
            sensitive_path_patterns=cfg.remediation_sensitive_path_patterns_tuple,
            sensitive_symbol_patterns=cfg.remediation_sensitive_symbol_patterns_tuple,
        )


@dataclass(frozen=True)
class SensitiveAreaMatch:
    """Single policy match explaining why a path or symbol is sensitive or forbidden."""

    kind: str  # "forbidden_path" | "sensitive_path" | "sensitive_symbol"
    target: str
    pattern: str
    reason: str


@dataclass(frozen=True)
class SensitiveAreaEvaluation:
    """Result of evaluating candidate files and symbols against the security policy."""

    is_restricted: bool
    has_forbidden_paths: bool
    matched_forbidden_paths: tuple[str, ...]
    matched_sensitive_paths: tuple[str, ...]
    matched_sensitive_symbols: tuple[str, ...]
    matches: tuple[SensitiveAreaMatch, ...]

    @property
    def summary_reason(self) -> str:
        if not self.matches:
            return "No forbidden or security-sensitive areas matched."
        parts = [f"{m.kind}:{m.target} (matched '{m.pattern}')" for m in self.matches[:5]]
        extra = f" (+{len(self.matches) - 5} more)" if len(self.matches) > 5 else ""
        return "Security policy matched: " + "; ".join(parts) + extra


def _normalize_posix(path: str) -> str:
    norm = path.strip().replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def is_forbidden_path(path: str, policy: PolicyConfig) -> str | None:
    """Return the matched forbidden pattern if path is in a forbidden location, else None."""
    norm = _normalize_posix(path)
    norm_lower = norm.lower()
    basename_lower = norm_lower.rsplit("/", 1)[-1]
    segments_lower = [seg for seg in norm_lower.split("/") if seg]

    for raw_pattern in policy.forbidden_paths:
        pat = raw_pattern.strip().replace("\\", "/")
        if not pat:
            continue
        pat_lower = pat.lower()
        if pat_lower.endswith("/"):
            # Directory prefix or path segment match (e.g., ".github/", "migrations/", "secrets/")
            dir_name = pat_lower.rstrip("/")
            if norm_lower.startswith(pat_lower) or f"/{pat_lower}" in norm_lower or dir_name in segments_lower[:-1]:
                return raw_pattern
        elif pat_lower.startswith("."):
            # Extension or dotfile match (e.g., ".env", ".pem", ".key", ".tf")
            if (
                basename_lower == pat_lower
                or basename_lower.startswith(f"{pat_lower}.")
                or basename_lower.endswith(pat_lower)
            ):
                return raw_pattern
        else:
            # Exact filename or prefix match (e.g., "Dockerfile", "docker-compose", "requirements-")
            if (
                basename_lower == pat_lower
                or basename_lower.startswith(pat_lower)
                or norm_lower == pat_lower
            ):
                return raw_pattern
    return None


def match_sensitive_path(path: str, policy: PolicyConfig) -> str | None:
    """Return the matched sensitive pattern if path touches a security-sensitive area, else None."""
    norm_lower = _normalize_posix(path).lower()
    tokens = [
        tok
        for seg in norm_lower.split("/")
        for tok in seg.replace("-", "_").replace(".", "_").split("_")
        if tok
    ]

    for raw_pattern in policy.sensitive_path_patterns:
        pat = raw_pattern.strip().lower()
        if not pat:
            continue
        if pat in tokens:
            return raw_pattern
        if len(pat) >= 4 and any(tok.startswith(pat) for tok in tokens):
            return raw_pattern
    return None


def match_sensitive_symbol(symbol: str, policy: PolicyConfig) -> str | None:
    """Return the matched sensitive pattern if symbol touches a security-sensitive operation, else None."""
    sym_lower = symbol.strip().lower()
    if not sym_lower:
        return None
    for raw_pattern in policy.sensitive_symbol_patterns:
        pat = raw_pattern.strip().lower()
        if not pat:
            continue
        if pat in sym_lower:
            return raw_pattern
    return None


def evaluate_sensitive_areas(
    *,
    paths: Sequence[str],
    symbols: Sequence[str] = (),
    policy: PolicyConfig | None = None,
) -> SensitiveAreaEvaluation:
    """Pure evaluation of paths and symbols against forbidden and sensitive-area policies."""
    active_policy = policy or PolicyConfig.from_settings()
    matches: list[SensitiveAreaMatch] = []
    forbidden_paths: list[str] = []
    sensitive_paths: list[str] = []
    sensitive_symbols: list[str] = []

    for path in sorted({_normalize_posix(p) for p in paths if p and p.strip()}):
        forb = is_forbidden_path(path, active_policy)
        if forb is not None:
            forbidden_paths.append(path)
            matches.append(
                SensitiveAreaMatch(
                    kind="forbidden_path",
                    target=path,
                    pattern=forb,
                    reason=f"Path '{path}' matches forbidden pattern '{forb}'",
                )
            )
        sens = match_sensitive_path(path, active_policy)
        if sens is not None:
            sensitive_paths.append(path)
            matches.append(
                SensitiveAreaMatch(
                    kind="sensitive_path",
                    target=path,
                    pattern=sens,
                    reason=f"Path '{path}' matches security-sensitive pattern '{sens}'",
                )
            )

    for sym in sorted({s.strip() for s in symbols if s and s.strip()}):
        sens_sym = match_sensitive_symbol(sym, active_policy)
        if sens_sym is not None:
            sensitive_symbols.append(sym)
            matches.append(
                SensitiveAreaMatch(
                    kind="sensitive_symbol",
                    target=sym,
                    pattern=sens_sym,
                    reason=f"Symbol '{sym}' matches security-sensitive pattern '{sens_sym}'",
                )
            )

    is_restricted = bool(forbidden_paths or sensitive_paths or sensitive_symbols)
    return SensitiveAreaEvaluation(
        is_restricted=is_restricted,
        has_forbidden_paths=bool(forbidden_paths),
        matched_forbidden_paths=tuple(forbidden_paths),
        matched_sensitive_paths=tuple(sensitive_paths),
        matched_sensitive_symbols=tuple(sensitive_symbols),
        matches=tuple(matches),
    )

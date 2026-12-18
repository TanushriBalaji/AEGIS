from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
import re
from typing import Any, Literal, Protocol

from app.core.config import get_settings


class RedactionError(Exception):
    """Raised when redaction fails; pipeline must fail closed."""


@dataclass(frozen=True)
class RedactionResult:
    value: Any
    findings: dict[str, int] = field(default_factory=dict)

    @property
    def redaction_applied(self) -> bool:
        return any(count > 0 for count in self.findings.values())


class Redactor(Protocol):
    def redact_text(self, text: str) -> RedactionResult: ...

    def redact_value(self, value: Any, *, max_depth: int = 10) -> RedactionResult: ...


@dataclass
class RedactionRule:
    name: str
    pattern: re.Pattern[str]
    replacement: str | Callable[[re.Match[str]], tuple[str, bool]]
    category: Literal["secret", "pii"] = "secret"
    enabled: bool = True


_SENSITIVE_KEY_EXACT = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "apikey",
        "authorization",
        "proxyauthorization",
        "cookie",
        "setcookie",
        "privatekey",
        "clientsecret",
        "credentials",
        "credential",
        "accesstoken",
        "refreshtoken",
        "authtoken",
        "jwtsecret",
        "sessiontoken",
        "xapikey",
    }
)

_SENSITIVE_KEY_SUBSTRINGS = (
    "password",
    "passwd",
    "secret",
    "apikey",
    "privatekey",
    "authorization",
    "cookie",
    "credential",
    "token",
)

_KEY_NORMALIZE_RE = re.compile(r"[^a-z0-9]+")


def is_sensitive_key(key: str) -> bool:
    normalized = _KEY_NORMALIZE_RE.sub("", key.lower())
    if not normalized:
        return False
    if normalized in _SENSITIVE_KEY_EXACT:
        return True
    if normalized == "tokentype":
        return False
    return any(sub in normalized for sub in _SENSITIVE_KEY_SUBSTRINGS)


def _luhn_is_valid(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _credit_card_replacer(match: re.Match[str]) -> tuple[str, bool]:
    raw = match.group(0)
    digits = re.sub(r"[^0-9]", "", raw)
    if _luhn_is_valid(digits):
        return "[REDACTED_CARD]", True
    return raw, False


def build_default_rules() -> list[RedactionRule]:
    """Build linear-time-safe regex rules for secrets and PII."""
    return [
        RedactionRule(
            name="pem_private_key",
            pattern=re.compile(
                r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----[\s\S]{0,16384}?-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----"
            ),
            replacement="[REDACTED_PRIVATE_KEY]",
            category="secret",
        ),
        RedactionRule(
            name="connection_url_credentials",
            pattern=re.compile(
                r"(?i)\b([a-z][a-z0-9+.-]{0,30}://)([^/\s:@]{1,128}:[^/\s@]{1,256})@"
            ),
            replacement=r"\1[REDACTED]@",
            category="secret",
        ),
        RedactionRule(
            name="authorization_header",
            pattern=re.compile(
                r'(?i)((?:["\']|\b)(?:authorization|proxy-authorization)["\']?\s*[:=]\s*["\']?(?:(?:Bearer|Basic|Token)\s+)?)(?!\[REDACTED)([^"\'\r\n,;}{\s]{4,2048})(["\']?)'
            ),
            replacement=r"\1[REDACTED]\3",
            category="secret",
        ),
        RedactionRule(
            name="bearer_token",
            pattern=re.compile(
                r"(?i)\b(Bearer|Basic)\s+(?!\[REDACTED)([A-Za-z0-9._~+/=-]{6,2048})"
            ),
            replacement=r"\1 [REDACTED]",
            category="secret",
        ),
        RedactionRule(
            name="jwt_token",
            pattern=re.compile(
                r"\beyJ[A-Za-z0-9_-]{4,512}\.[A-Za-z0-9_-]{4,512}\.[A-Za-z0-9_-]{4,512}\b"
            ),
            replacement="[REDACTED_JWT]",
            category="secret",
        ),
        RedactionRule(
            name="aws_access_key",
            pattern=re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b"),
            replacement="[REDACTED_AWS_KEY]",
            category="secret",
        ),
        RedactionRule(
            name="github_token",
            pattern=re.compile(
                r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{20,255})\b"
            ),
            replacement="[REDACTED_GITHUB_TOKEN]",
            category="secret",
        ),
        RedactionRule(
            name="slack_token",
            pattern=re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,255}\b"),
            replacement="[REDACTED_SLACK_TOKEN]",
            category="secret",
        ),
        RedactionRule(
            name="stripe_key",
            pattern=re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,255}\b"),
            replacement="[REDACTED_STRIPE_KEY]",
            category="secret",
        ),
        RedactionRule(
            name="openai_api_key",
            pattern=re.compile(
                r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,255}+(?![A-Za-z0-9_-])"
            ),
            replacement="[REDACTED_OPENAI_KEY]",
            category="secret",
        ),
        RedactionRule(
            name="aegis_ingest_key",
            pattern=re.compile(r"\baegis_ing_[A-Za-z0-9_-]{6,32}_[A-Za-z0-9_-]{12,256}\b"),
            replacement="[REDACTED_AEGIS_KEY]",
            category="secret",
        ),
        RedactionRule(
            name="quoted_secret_kv",
            pattern=re.compile(
                r'(?i)((?:["\']|\b)(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret|jwt[_-]?secret|session[_-]?token|token|cookie|set-cookie|credentials?)["\']?\s*[:=]\s*["\'])(?!\[REDACTED)([^"\'\r\n]{1,512})(["\'])'
            ),
            replacement=r"\1[REDACTED]\3",
            category="secret",
        ),
        RedactionRule(
            name="unquoted_secret_kv",
            pattern=re.compile(
                r'(?i)\b((?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret|jwt[_-]?secret|session[_-]?token|token|cookie|set-cookie|credentials?)\s*[:=]\s*)(?!\[REDACTED)([^\s,;}\])"\']{1,512})'
            ),
            replacement=r"\1[REDACTED]",
            category="secret",
        ),
        RedactionRule(
            name="pii_email",
            pattern=re.compile(
                r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b"
            ),
            replacement="[REDACTED_EMAIL]",
            category="pii",
        ),
        RedactionRule(
            name="pii_ssn",
            pattern=re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
            replacement="[REDACTED_SSN]",
            category="pii",
        ),
        RedactionRule(
            name="pii_credit_card",
            pattern=re.compile(r"(?<![\d-])\d(?:[ -]?\d){12,18}(?![\d-])"),
            replacement=_credit_card_replacer,
            category="pii",
        ),
        RedactionRule(
            name="pii_phone",
            pattern=re.compile(
                r"(?<!\d)(?:\+?1[-.\s]?\(?\d{3}\)?|\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}(?!\d)"
            ),
            replacement="[REDACTED_PHONE]",
            category="pii",
        ),
    ]


def merge_findings(target: dict[str, int], source: dict[str, int]) -> None:
    for rule_name, count in source.items():
        if count > 0:
            target[rule_name] = target.get(rule_name, 0) + count


class RegexRedactor:
    def __init__(
        self,
        *,
        rules: Sequence[RedactionRule] | None = None,
        redact_pii: bool | None = None,
    ) -> None:
        cfg = get_settings()
        self._redact_pii = cfg.redact_pii if redact_pii is None else redact_pii
        self._rules: dict[str, RedactionRule] = {
            rule.name: rule for rule in (rules if rules is not None else build_default_rules())
        }

    def set_rule_enabled(self, rule_name: str, enabled: bool) -> None:
        if rule_name not in self._rules:
            raise KeyError(f"Unknown redaction rule: {rule_name}")
        self._rules[rule_name].enabled = enabled

    def active_rules(self) -> list[RedactionRule]:
        return [
            rule
            for rule in self._rules.values()
            if rule.enabled and (rule.category != "pii" or self._redact_pii)
        ]

    def redact_text(self, text: str) -> RedactionResult:
        if not isinstance(text, str):
            raise RedactionError("redact_text requires a string input")
        if not text:
            return RedactionResult(value=text, findings={})

        findings: dict[str, int] = {}
        current = text

        for rule in self.active_rules():
            if callable(rule.replacement):
                hits = 0

                def _apply(match: re.Match[str], _fn: Callable[[re.Match[str]], tuple[str, bool]] = rule.replacement) -> str:
                    nonlocal hits
                    replaced, matched = _fn(match)
                    if matched:
                        hits += 1
                    return replaced

                current = rule.pattern.sub(_apply, current)
                if hits > 0:
                    findings[rule.name] = findings.get(rule.name, 0) + hits
            else:
                current, count = rule.pattern.subn(rule.replacement, current)
                if count > 0:
                    findings[rule.name] = findings.get(rule.name, 0) + count

        return RedactionResult(value=current, findings=findings)

    def redact_value(self, value: Any, *, max_depth: int = 10) -> RedactionResult:
        findings: dict[str, int] = {}
        sanitized = self._redact_recursive(value, depth=1, max_depth=max_depth, findings=findings)
        return RedactionResult(value=sanitized, findings=findings)

    def _redact_recursive(
        self,
        value: Any,
        *,
        depth: int,
        max_depth: int,
        findings: dict[str, int],
    ) -> Any:
        if value is None or isinstance(value, (bool, int, float)):
            return value
        if isinstance(value, str):
            result = self.redact_text(value)
            merge_findings(findings, result.findings)
            return result.value
        if depth > max_depth:
            raise RedactionError(f"Redaction depth exceeded maximum of {max_depth}")
        if isinstance(value, dict):
            sanitized_dict: dict[str, Any] = {}
            for raw_key, item in value.items():
                key = str(raw_key)
                if is_sensitive_key(key):
                    if item is not None:
                        findings["sensitive_key"] = findings.get("sensitive_key", 0) + 1
                        sanitized_dict[key] = "[REDACTED]"
                    else:
                        sanitized_dict[key] = None
                else:
                    key_res = self.redact_text(key)
                    merge_findings(findings, key_res.findings)
                    sanitized_dict[key_res.value] = self._redact_recursive(
                        item,
                        depth=depth + 1,
                        max_depth=max_depth,
                        findings=findings,
                    )
            return sanitized_dict
        if isinstance(value, list):
            return [
                self._redact_recursive(item, depth=depth + 1, max_depth=max_depth, findings=findings)
                for item in value
            ]
        if isinstance(value, tuple):
            return [
                self._redact_recursive(item, depth=depth + 1, max_depth=max_depth, findings=findings)
                for item in value
            ]
        # Fallback for unexpected non-primitive types: stringify and redact
        text_res = self.redact_text(str(value))
        merge_findings(findings, text_res.findings)
        return text_res.value


class CompositeRedactor:
    def __init__(self, redactors: Sequence[Redactor]) -> None:
        if not redactors:
            raise ValueError("CompositeRedactor requires at least one redactor")
        self._redactors = list(redactors)

    def redact_text(self, text: str) -> RedactionResult:
        findings: dict[str, int] = {}
        current = text
        for redactor in self._redactors:
            res = redactor.redact_text(current)
            current = res.value
            merge_findings(findings, res.findings)
        return RedactionResult(value=current, findings=findings)

    def redact_value(self, value: Any, *, max_depth: int = 10) -> RedactionResult:
        findings: dict[str, int] = {}
        current = value
        for redactor in self._redactors:
            res = redactor.redact_value(current, max_depth=max_depth)
            current = res.value
            merge_findings(findings, res.findings)
        return RedactionResult(value=current, findings=findings)


def build_default_redactor(*, redact_pii: bool | None = None) -> CompositeRedactor:
    return CompositeRedactor([RegexRedactor(redact_pii=redact_pii)])

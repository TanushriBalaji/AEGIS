from datetime import datetime, timezone
import json
import logging
import re
import sys
from typing import Any
from urllib.parse import unquote

_SENSITIVE_QUERY_PARAM_NAMES = frozenset(
    {
        "token",
        "access_token",
        "jwt",
        "api_key",
        "apikey",
        "key",
        "auth",
        "authorization",
        "secret",
        "password",
        "sig",
        "signature",
    }
)

_QUERY_IN_TEXT_RE = re.compile(r"\?([^\s\"'<>]+)")
_QUERY_SPLIT_RE = re.compile(r"([&;])")
_URL_CREDENTIALS_RE = re.compile(
    r"(?i)\b([a-z][a-z0-9+.-]{0,30}://)([^/\s:@]{1,128}:(?!\[REDACTED\])[^/\s@]{1,256})@"
)

_LOG_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\baegis_ing_[A-Za-z0-9_-]{6,32}_[A-Za-z0-9_-]{12,256}\b"), "[REDACTED_AEGIS_KEY]"),
    (
        re.compile(
            r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,255}+(?![A-Za-z0-9_-])"
        ),
        "[REDACTED_OPENAI_KEY]",
    ),
    (
        re.compile(
            r"(?i)\b(authorization|proxy-authorization|x-api-key|password|passwd|secret|client_secret|api_key)\s*[:=]\s*(?!\[REDACTED[^\]]*\])(?:(?:Bearer|Basic)\s+)?[^\s,;}\]\"']+"
        ),
        r"\1=[REDACTED]",
    ),
    (re.compile(r"(?i)\b(Bearer|Basic)\s+(?!\[REDACTED\])[A-Za-z0-9._~+/=-]{6,2048}"), r"\1 [REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{4,512}\.[A-Za-z0-9_-]{4,512}\.[A-Za-z0-9_-]{4,512}\b"), "[REDACTED_JWT]"),
    (_URL_CREDENTIALS_RE, r"\1[REDACTED]@"),
)

_SENSITIVE_KEY_EXACT = frozenset(
    {
        "authorization",
        "proxyauthorization",
        "xapikey",
        "apikey",
        "password",
        "passwd",
        "pwd",
        "requestbody",
        "rawbody",
        "token",
        "secret",
        "clientsecret",
        "privatekey",
        "cookie",
        "setcookie",
        "credentials",
        "credential",
        "accesstoken",
        "refreshtoken",
        "authtoken",
        "idtoken",
        "sessiontoken",
        "jwtsecret",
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
    "requestbody",
    "rawbody",
)

_SAFE_LOG_KEY_EXACT = frozenset({"tokentype"})
_KEY_NORMALIZE_RE = re.compile(r"[^a-z0-9]+")

_STANDARD_LOG_ATTRS = frozenset(
    {
        "name",
        "msg",
        "args",
        "levelname",
        "levelno",
        "pathname",
        "filename",
        "module",
        "exc_info",
        "exc_text",
        "stack_info",
        "lineno",
        "funcName",
        "created",
        "msecs",
        "relativeCreated",
        "thread",
        "threadName",
        "processName",
        "process",
        "taskName",
        "message",
    }
)


def redact_query_string_params(query: str) -> str:
    """Redact sensitive query parameter values while preserving parameter names, separators, and order."""
    if not query or "=" not in query:
        return query
    parts = _QUERY_SPLIT_RE.split(query)
    changed = False
    out: list[str] = []
    for part in parts:
        if part in ("&", ";"):
            out.append(part)
            continue
        name, sep, _ = part.partition("=")
        if sep:
            decoded_name = unquote(name[:256]).strip().lower()
            if decoded_name in _SENSITIVE_QUERY_PARAM_NAMES:
                out.append(f"{name}=[REDACTED]")
                changed = True
                continue
        out.append(part)
    return "".join(out) if changed else query


def scrub_query_strings_in_text(text: str) -> str:
    if "?" not in text:
        return text
    return _QUERY_IN_TEXT_RE.sub(
        lambda m: f"?{redact_query_string_params(m.group(1))}",
        text,
    )


def sanitize_url_string(url: str) -> str:
    """Redact credentials and sensitive query parameters from a URL or path target."""
    if not url:
        return url
    cleaned = _URL_CREDENTIALS_RE.sub(r"\1[REDACTED]@", url)
    url_part, frag_sep, fragment = cleaned.partition("#")
    base_part, q_sep, query_part = url_part.partition("?")
    if q_sep:
        url_part = f"{base_part}?{redact_query_string_params(query_part)}"
    return f"{url_part}{frag_sep}{fragment}" if frag_sep else url_part


def scrub_log_text(text: str) -> str:
    cleaned = scrub_query_strings_in_text(text)
    for pattern, repl in _LOG_SECRET_PATTERNS:
        cleaned = pattern.sub(repl, cleaned)
    return cleaned


def is_sensitive_log_key(key: str) -> bool:
    normalized = _KEY_NORMALIZE_RE.sub("", key.lower())
    if not normalized or normalized in _SAFE_LOG_KEY_EXACT:
        return False
    if normalized in _SENSITIVE_KEY_EXACT:
        return True
    return any(sub in normalized for sub in _SENSITIVE_KEY_SUBSTRINGS)


def _sanitize_recursive(
    value: Any,
    *,
    depth: int,
    max_depth: int,
    active_ids: set[int],
) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return scrub_log_text(value)
    if depth >= max_depth:
        return "[TRUNCATED]"

    if isinstance(value, dict):
        obj_id = id(value)
        if obj_id in active_ids:
            return "[CYCLE]"
        active_ids.add(obj_id)
        try:
            sanitized_dict: dict[Any, Any] = {}
            for k, v in value.items():
                clean_k = scrub_log_text(k) if isinstance(k, str) else k
                if isinstance(k, str) and is_sensitive_log_key(k):
                    sanitized_dict[clean_k] = "[REDACTED]"
                else:
                    sanitized_dict[clean_k] = _sanitize_recursive(
                        v,
                        depth=depth + 1,
                        max_depth=max_depth,
                        active_ids=active_ids,
                    )
            return sanitized_dict
        finally:
            active_ids.discard(obj_id)

    if isinstance(value, list):
        obj_id = id(value)
        if obj_id in active_ids:
            return "[CYCLE]"
        active_ids.add(obj_id)
        try:
            return [
                _sanitize_recursive(
                    item,
                    depth=depth + 1,
                    max_depth=max_depth,
                    active_ids=active_ids,
                )
                for item in value
            ]
        finally:
            active_ids.discard(obj_id)

    if isinstance(value, tuple):
        return tuple(
            _sanitize_recursive(
                item,
                depth=depth + 1,
                max_depth=max_depth,
                active_ids=active_ids,
            )
            for item in value
        )

    return value


def sanitize_log_value(value: Any, *, max_depth: int = 16) -> Any:
    """Recursively sanitize nested dicts, lists, tuples, and strings for safe logging."""
    return _sanitize_recursive(
        value,
        depth=0,
        max_depth=max_depth,
        active_ids=set(),
    )


class SecretHygieneFilter(logging.Filter):
    """Ensure API keys, Authorization headers, JWTs, and request bodies never appear in logs."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = scrub_log_text(record.msg)
        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(sanitize_log_value(arg) for arg in record.args)
            elif isinstance(record.args, dict):
                record.args = sanitize_log_value(record.args)
        for key in list(record.__dict__.keys()):
            if key in _STANDARD_LOG_ATTRS or key.startswith("_"):
                continue
            if is_sensitive_log_key(key):
                record.__dict__[key] = "[REDACTED]"
            else:
                record.__dict__[key] = sanitize_log_value(record.__dict__[key])
        return True


class JsonLogFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        if isinstance(record.msg, str) and record.args:
            try:
                formatted_message = scrub_log_text(record.msg) % sanitize_log_value(record.args)
            except Exception:
                formatted_message = record.getMessage()
        else:
            formatted_message = record.getMessage()

        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": scrub_log_text(formatted_message),
        }
        for key, value in record.__dict__.items():
            if key in _STANDARD_LOG_ATTRS or key.startswith("_"):
                continue
            if is_sensitive_log_key(key):
                payload[key] = "[REDACTED]"
            else:
                payload[key] = sanitize_log_value(value)
        if record.exc_info and record.exc_info[0] is not None:
            payload["exception_type"] = record.exc_info[0].__name__
        return json.dumps(
            payload,
            default=lambda obj: scrub_log_text(str(obj)),
            ensure_ascii=False,
        )


def configure_logging(*, level: int = logging.INFO) -> None:
    root = logging.getLogger()
    root.setLevel(level)

    hygiene_filter = SecretHygieneFilter()
    formatter = JsonLogFormatter()

    if not any(getattr(h, "_aegis_json_handler", False) for h in root.handlers):
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(formatter)
        handler.addFilter(hygiene_filter)
        handler._aegis_json_handler = True  # type: ignore[attr-defined]
        root.handlers = [handler]

    audit_logger = logging.getLogger("aegis.audit")
    audit_logger.setLevel(logging.INFO)
    audit_logger.propagate = True
    if not any(isinstance(f, SecretHygieneFilter) for f in audit_logger.filters):
        audit_logger.addFilter(hygiene_filter)

    for logger_name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        uv_logger = logging.getLogger(logger_name)
        if not any(isinstance(f, SecretHygieneFilter) for f in uv_logger.filters):
            uv_logger.addFilter(hygiene_filter)
        for uv_handler in uv_logger.handlers:
            if not any(isinstance(f, SecretHygieneFilter) for f in uv_handler.filters):
                uv_handler.addFilter(hygiene_filter)

    # Silence noisy per-frame AMQP wire-protocol DEBUG logs even when DEBUG=true.
    for noisy_logger_name in ("aio_pika", "aiormq", "pamqp"):
        logging.getLogger(noisy_logger_name).setLevel(logging.WARNING)

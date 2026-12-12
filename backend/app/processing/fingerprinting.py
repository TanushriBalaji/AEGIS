import hashlib
import json
from pathlib import PurePosixPath, PureWindowsPath
import re

FINGERPRINT_VERSION = "v1"

_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_ISO_TS_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"
)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_REQ_ID_RE = re.compile(
    r"(?i)\b(?:req(?:uest)?|corr(?:elation)?|trace|span)[_-]?id\s*[:=]\s*[A-Za-z0-9._-]{1,128}"
)
_HEX_PREFIXED_RE = re.compile(r"\b0x[0-9a-fA-F]+\b")
_LONG_HEX_RE = re.compile(r"\b[0-9a-fA-F]{16,}\b")
_NUMBER_RE = re.compile(r"\b\d+(?:\.\d+)?\b")
_WHITESPACE_RE = re.compile(r"\s+")

_PY_FRAME_RE = re.compile(r'File "([^"]+)", line \d+, in ([^\r\n]+)')
_GENERIC_FRAME_RE = re.compile(r"\bat\s+([A-Za-z0-9_.$<>]+)\(([^():]+)(?::\d+)?\)")


def normalize_message_template(redacted_message: str) -> str:
    text = _UUID_RE.sub("<UUID>", redacted_message)
    text = _ISO_TS_RE.sub("<TIMESTAMP>", text)
    text = _IPV4_RE.sub("<IP>", text)
    text = _REQ_ID_RE.sub("<ID>", text)
    text = _HEX_PREFIXED_RE.sub("<HEX>", text)
    text = _LONG_HEX_RE.sub("<HEX>", text)
    text = _NUMBER_RE.sub("<NUM>", text)
    text = _WHITESPACE_RE.sub(" ", text).strip().lower()
    return text


def _basename(path_str: str) -> str:
    if "\\" in path_str:
        return PureWindowsPath(path_str).name
    return PurePosixPath(path_str).name


def extract_stack_frames(redacted_stack_trace: str | None, *, top_n: int = 5) -> list[str]:
    if not redacted_stack_trace:
        return []

    py_frames = [
        f"{_basename(file_path)}:{func.strip()}"
        for file_path, func in _PY_FRAME_RE.findall(redacted_stack_trace)
    ]
    if py_frames:
        return py_frames[-top_n:]

    generic_frames = [
        f"{_basename(file_name)}:{symbol.strip()}"
        for symbol, file_name in _GENERIC_FRAME_RE.findall(redacted_stack_trace)
    ]
    if generic_frames:
        return generic_frames[:top_n]

    return []


def compute_fingerprint(
    *,
    service_name: str,
    event_type: str,
    exception_type: str | None,
    redacted_message: str,
    redacted_stack_trace: str | None,
    top_n_frames: int = 5,
) -> tuple[str, str | None]:
    """Compute a deterministic SHA-256 fingerprint and optional grouping key from redacted fields."""
    message_template = normalize_message_template(redacted_message)
    frames = extract_stack_frames(redacted_stack_trace, top_n=top_n_frames)

    canonical_components = [
        FINGERPRINT_VERSION,
        service_name.lower(),
        event_type.lower(),
        (exception_type or "").strip(),
        message_template,
        frames,
    ]
    payload = json.dumps(canonical_components, separators=(",", ":"), ensure_ascii=False)
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()

    grouping_key: str | None = None
    if exception_type:
        grouping_key = f"{service_name.lower()}:{exception_type.strip()}"
    elif event_type and event_type.lower() != "log":
        grouping_key = f"{service_name.lower()}:{event_type.lower()}"

    return digest, grouping_key

"""Fingerprint and shared-stack-frame matching without retaining raw frames."""

from hashlib import sha256
import re


def normalize_fingerprint(value: str | None) -> str | None:
    if not isinstance(value, str):
        return None
    normalized = value.strip().lower()
    return normalized[:128] if normalized and len(normalized) <= 128 else None


def stack_frame_hashes(frames: tuple[str, ...] | list[str]) -> frozenset[str]:
    hashes: set[str] = set()
    for frame in frames[:64]:
        if not isinstance(frame, str):
            continue
        normalized = re.sub(r"\s+", " ", frame.strip())[:512]
        if normalized:
            hashes.add(sha256(normalized.encode("utf-8", "replace")).hexdigest())
    return frozenset(hashes)


def shared_fingerprint(left: str | None, right: str | None) -> bool:
    first = normalize_fingerprint(left)
    return first is not None and first == normalize_fingerprint(right)

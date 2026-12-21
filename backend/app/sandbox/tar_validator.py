"""Pure tar-stream validator and builder for Docker archive API transfers (D3).

No host bind mounts are ever used. All files moving into or out of a sandbox
container via tar streams are validated to reject path traversal, absolute
paths, drive letters, symlinks/hardlinks, device/FIFO nodes, setuid/setgid
bits, excessive file counts, and oversized archives.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import io
import re
import tarfile

_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")


class TarSecurityError(ValueError):
    """Raised when a tar archive violates D3 transfer security constraints."""


@dataclass(frozen=True)
class TarValidationSummary:
    file_count: int
    total_uncompressed_bytes: int
    archive_bytes: int
    member_paths: tuple[str, ...]


def validate_tar_member_path(raw_name: str) -> str:
    """Validate and normalize a relative POSIX member path inside a tar archive."""
    if not isinstance(raw_name, str) or "\x00" in raw_name:
        raise TarSecurityError("Tar member name must be a NUL-free string")
    cleaned = raw_name.replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.rstrip("/")
    if not cleaned or cleaned == ".":
        return ""
    if cleaned.startswith("/") or _WINDOWS_DRIVE_RE.match(cleaned):
        raise TarSecurityError(f"Absolute or drive-letter tar path is forbidden: '{raw_name}'")
    parts = cleaned.split("/")
    if any(part in ("..", "") for part in parts):
        raise TarSecurityError(f"Path traversal in tar member is forbidden: '{raw_name}'")
    return cleaned


def validate_tar_bytes(
    raw_bytes: bytes,
    *,
    max_bytes: int = 52_428_800,
    max_files: int = 5000,
) -> TarValidationSummary:
    """Validate an untrusted tar archive in memory without writing to disk."""
    if len(raw_bytes) > max_bytes:
        raise TarSecurityError(
            f"Tar archive size ({len(raw_bytes)} bytes) exceeds cap ({max_bytes} bytes)"
        )

    member_paths: list[str] = []
    total_uncompressed = 0
    file_count = 0

    try:
        with tarfile.open(fileobj=io.BytesIO(raw_bytes), mode="r:*") as tf:
            for member in tf.getmembers():
                # Reject all symlinks, hardlinks, devices, FIFOs, and special nodes
                if member.issym() or member.islnk():
                    raise TarSecurityError(
                        f"Symlink/hardlink member '{member.name}' is forbidden in sandbox archives"
                    )
                if member.isdev() or member.ischr() or member.isblk() or member.isfifo():
                    raise TarSecurityError(
                        f"Device/FIFO member '{member.name}' is forbidden in sandbox archives"
                    )
                if not (member.isfile() or member.isdir()):
                    raise TarSecurityError(
                        f"Unsupported tar member type ({member.type!r}) for '{member.name}'"
                    )
                if member.mode & 0o6000:
                    raise TarSecurityError(
                        f"Setuid/setgid bit on tar member '{member.name}' is forbidden"
                    )

                norm = validate_tar_member_path(member.name)
                if member.isdir():
                    continue

                if not norm:
                    raise TarSecurityError("Empty file path in tar archive")

                file_count += 1
                if file_count > max_files:
                    raise TarSecurityError(f"Tar archive exceeds max_files limit ({max_files})")
                if member.size < 0:
                    raise TarSecurityError(f"Negative member size for '{norm}'")
                total_uncompressed += member.size
                if total_uncompressed > max_bytes:
                    raise TarSecurityError(
                        f"Uncompressed tar size ({total_uncompressed} bytes) exceeds cap ({max_bytes} bytes)"
                    )
                member_paths.append(norm)
    except tarfile.TarError as exc:
        raise TarSecurityError(f"Malformed tar archive: {exc}") from exc

    return TarValidationSummary(
        file_count=file_count,
        total_uncompressed_bytes=total_uncompressed,
        archive_bytes=len(raw_bytes),
        member_paths=tuple(sorted(member_paths)),
    )


def extract_safe_tar_to_dict(
    raw_bytes: bytes,
    *,
    max_bytes: int = 52_428_800,
    max_files: int = 5000,
) -> dict[str, bytes]:
    """Validate and extract regular files from a tar stream strictly into memory."""
    validate_tar_bytes(raw_bytes, max_bytes=max_bytes, max_files=max_files)
    extracted: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(raw_bytes), mode="r:*") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            norm = validate_tar_member_path(member.name)
            fh = tf.extractfile(member)
            if fh is None:
                continue
            extracted[norm] = fh.read()
    return extracted


def build_safe_tar_bytes(
    files: Mapping[str, bytes],
    *,
    max_bytes: int = 52_428_800,
    max_files: int = 5000,
    uid: int = 65534,
    gid: int = 65534,
) -> bytes:
    """Create a deterministic, validated tar archive strictly in memory."""
    if len(files) > max_files:
        raise TarSecurityError(f"File count ({len(files)}) exceeds max_files ({max_files})")

    total_bytes = 0
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for raw_path in sorted(files.keys()):
            norm = validate_tar_member_path(raw_path)
            if not norm:
                raise TarSecurityError("Empty file path is not allowed")
            data = files[raw_path]
            total_bytes += len(data)
            if total_bytes > max_bytes:
                raise TarSecurityError(f"Total file bytes ({total_bytes}) exceed cap ({max_bytes})")
            info = tarfile.TarInfo(name=norm)
            info.size = len(data)
            info.mode = 0o644
            info.uid = uid
            info.gid = gid
            info.mtime = 0
            tf.addfile(info, io.BytesIO(data))

    out = buf.getvalue()
    if len(out) > max_bytes:
        raise TarSecurityError(f"Built tar archive ({len(out)} bytes) exceeds cap ({max_bytes})")
    return out


def build_safe_dir_tar_bytes(
    dir_name: str,
    *,
    uid: int = 65534,
    gid: int = 65534,
    mode: int = 0o755,
) -> bytes:
    """Create a validated single-directory tar archive for initializing non-root output paths."""
    norm = validate_tar_member_path(dir_name)
    if not norm:
        raise TarSecurityError("Directory name must not be empty")
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        info = tarfile.TarInfo(name=norm)
        info.type = tarfile.DIRTYPE
        info.uid = uid
        info.gid = gid
        info.mode = mode & 0o777
        info.mtime = 0
        tf.addfile(info)
    return buf.getvalue()

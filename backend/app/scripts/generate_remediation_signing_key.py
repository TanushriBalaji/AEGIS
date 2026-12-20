"""Generate REMEDIATION_HANDOFF_SIGNING_KEY and write it to .env without printing it."""

from __future__ import annotations

import argparse
from pathlib import Path
import secrets
import sys

from app.core.config import ROOT_ENV_FILE

ENV_VAR_NAME = "REMEDIATION_HANDOFF_SIGNING_KEY"
MIN_KEY_BYTES = 32


def _read_env_lines(env_path: Path) -> list[str]:
    if not env_path.exists():
        return []
    return env_path.read_text(encoding="utf-8").splitlines()


def _find_env_var_index(lines: list[str], var_name: str) -> int | None:
    prefix = f"{var_name}="
    for idx, line in enumerate(lines):
        if line.startswith(prefix):
            return idx
    return None


def generate_signing_key() -> str:
    """Return a cryptographically random URL-safe key of at least 64 ASCII bytes."""
    key = secrets.token_urlsafe(48)
    assert len(key.encode("utf-8")) >= MIN_KEY_BYTES
    return key


def write_signing_key(
    *,
    env_path: Path = ROOT_ENV_FILE,
    rotate: bool = False,
) -> tuple[str, int]:
    """Write REMEDIATION_HANDOFF_SIGNING_KEY to env_path without returning or printing the key.

    Refuses to overwrite an existing non-empty key unless rotate=True.
    Returns (action, key_byte_length).
    """
    lines = _read_env_lines(env_path)
    idx = _find_env_var_index(lines, ENV_VAR_NAME)
    had_existing = False

    if idx is not None:
        existing_val = lines[idx].split("=", 1)[1].strip()
        if existing_val:
            had_existing = True
            if not rotate:
                raise ValueError(
                    f"{ENV_VAR_NAME} is already set in {env_path.name}; "
                    "pass --rotate to overwrite it."
                )

    new_key = generate_signing_key()
    key_byte_len = len(new_key.encode("utf-8"))

    if idx is not None:
        lines[idx] = f"{ENV_VAR_NAME}={new_key}"
    else:
        lines.append(f"{ENV_VAR_NAME}={new_key}")

    env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    action = "rotated" if had_existing else "created"
    return action, key_byte_len


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Generate a cryptographic REMEDIATION_HANDOFF_SIGNING_KEY and write it to .env "
            "without printing the key value."
        )
    )
    parser.add_argument(
        "--rotate",
        action="store_true",
        help="Overwrite an existing non-empty REMEDIATION_HANDOFF_SIGNING_KEY in .env",
    )
    parser.add_argument(
        "--env-file",
        type=Path,
        default=ROOT_ENV_FILE,
        help="Target .env file path (defaults to repository root .env)",
    )
    args = parser.parse_args(argv)

    try:
        action, key_byte_len = write_signing_key(env_path=args.env_file, rotate=args.rotate)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(
        f"Successfully {action} {ENV_VAR_NAME} in {args.env_file.name} "
        f"(length={key_byte_len} bytes; key value not printed)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

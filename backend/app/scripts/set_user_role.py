"""Set an existing AEGIS user's role from an operator-controlled CLI."""

import argparse
from collections.abc import Callable
import logging
import sys

from pydantic import EmailStr, TypeAdapter, ValidationError
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.logging import configure_logging
from app.database.connection import SessionLocal
from app.models.user import User

_VALID_ROLES = frozenset({"analyst", "admin"})
_EMAIL_ADAPTER = TypeAdapter(EmailStr)
logger = logging.getLogger("aegis.audit")


def _normalize_email(value: str) -> str:
    try:
        return str(_EMAIL_ADAPTER.validate_python(value.strip())).lower()
    except ValidationError as exc:
        raise ValueError("A valid email address is required") from exc


def _normalize_role(value: str) -> str:
    role = value.strip().lower()
    if role not in _VALID_ROLES:
        raise ValueError("role must be analyst or admin")
    return role


def _parse_email(value: str) -> str:
    try:
        return _normalize_email(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _parse_role(value: str) -> str:
    try:
        return _normalize_role(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Set an existing AEGIS user's role. Registration remains analyst-only."
    )
    parser.add_argument("--email", required=True, type=_parse_email)
    parser.add_argument("--role", required=True, type=_parse_role)
    return parser


def update_user_role(
    *,
    email: str,
    role: str,
    session_factory: Callable[[], Session] = SessionLocal,
) -> tuple[int, str, str, bool]:
    """Update one existing user and log a secret-free audit event after commit."""
    normalized_email = _normalize_email(email)
    normalized_role = _normalize_role(role)

    with session_factory() as db:
        user = db.scalar(select(User).where(User.email == normalized_email))
        if user is None:
            raise ValueError("User not found")

        user_id = user.id
        previous_role = user.role
        changed = previous_role != normalized_role
        if changed:
            user.role = normalized_role
            db.commit()

    if changed:
        logger.info(
            "user_role_changed",
            extra={
                "audit_event": "user_role_changed",
                "actor_type": "operator_cli",
                "target_user_id": user_id,
                "old_role": previous_role,
                "new_role": normalized_role,
            },
        )
    return user_id, previous_role, normalized_role, changed


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    configure_logging()
    try:
        user_id, old_role, new_role, changed = update_user_role(
            email=args.email,
            role=args.role,
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except SQLAlchemyError:
        # Never print a database exception that could contain connection details.
        print("Error: database operation failed.", file=sys.stderr)
        return 1

    if changed:
        print(f"Updated role for user id {user_id}: {old_role} -> {new_role}.")
    else:
        print(f"Role for user id {user_id} is already {new_role}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

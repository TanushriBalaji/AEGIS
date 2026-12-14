import logging

import pytest
from sqlalchemy.orm import Session, sessionmaker

from app.models.user import User
from app.scripts.set_user_role import build_parser, update_user_role


def test_role_script_rejects_unknown_role_before_database_access() -> None:
    with pytest.raises(SystemExit) as error:
        build_parser().parse_args(["--email", "ops@example.com", "--role", "superuser"])

    assert error.value.code == 2


def test_role_script_rejects_invalid_email_before_database_access() -> None:
    with pytest.raises(SystemExit) as error:
        build_parser().parse_args(["--email", "not-an-email", "--role", "admin"])

    assert error.value.code == 2


def test_role_script_updates_existing_user_and_emits_audit_event(
    db_session: Session,
    caplog: pytest.LogCaptureFixture,
) -> None:
    user = User(
        email="operator-target@example.com",
        hashed_password="test-hash",
        role="analyst",
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    user_id = user.id
    session_factory = sessionmaker(
        bind=db_session.get_bind(),
        autoflush=False,
        expire_on_commit=False,
        class_=Session,
    )

    with caplog.at_level(logging.INFO, logger="aegis.audit"):
        result = update_user_role(
            email="OPERATOR-TARGET@example.com",
            role="admin",
            session_factory=session_factory,
        )

    assert result == (user_id, "analyst", "admin", True)
    with session_factory() as verify_db:
        updated = verify_db.get(User, user_id)
        assert updated is not None
        assert updated.role == "admin"

    audit_record = next(
        record for record in caplog.records
        if getattr(record, "audit_event", None) == "user_role_changed"
    )
    assert audit_record.target_user_id == user_id
    assert audit_record.old_role == "analyst"
    assert audit_record.new_role == "admin"
    assert not hasattr(audit_record, "email")
    assert not hasattr(audit_record, "hashed_password")


def test_role_script_rejects_unknown_role_when_called_directly() -> None:
    def must_not_open_database() -> Session:
        pytest.fail("database should not be opened for an invalid role")

    with pytest.raises(ValueError, match="role must be analyst or admin"):
        update_user_role(
            email="ops@example.com",
            role="superuser",
            session_factory=must_not_open_database,
        )

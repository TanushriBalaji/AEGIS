from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import create_access_token
from app.models.user import User

VALID_PASSWORD = "StrongTestPassword!2026"


def test_register_success_and_argon2_hash(
    client: TestClient,
    db_session: Session,
) -> None:
    response = client.post(
        "/auth/register",
        json={"email": "  Analyst@Example.COM ", "password": VALID_PASSWORD},
    )
    assert response.status_code == 201
    data = response.json()
    assert data["email"] == "analyst@example.com"
    assert data["role"] == "analyst"
    assert data["is_active"] is True
    assert "id" in data
    assert "created_at" in data
    assert "hashed_password" not in data

    stored_user = db_session.scalar(select(User).where(User.email == "analyst@example.com"))
    assert stored_user is not None
    assert stored_user.hashed_password.startswith("$argon2")
    assert stored_user.hashed_password != VALID_PASSWORD


def test_register_rejects_client_supplied_role(
    client: TestClient,
    db_session: Session,
) -> None:
    response = client.post(
        "/auth/register",
        json={
            "email": "attacker@example.com",
            "password": VALID_PASSWORD,
            "role": "admin",
        },
    )
    assert response.status_code == 422
    stored_user = db_session.scalar(select(User).where(User.email == "attacker@example.com"))
    assert stored_user is None


def test_register_duplicate_email_returns_409(client: TestClient) -> None:
    payload = {"email": "dup@example.com", "password": VALID_PASSWORD}
    first = client.post("/auth/register", json=payload)
    assert first.status_code == 201

    second = client.post(
        "/auth/register",
        json={"email": "  DUP@example.com ", "password": VALID_PASSWORD},
    )
    assert second.status_code == 409


def test_register_short_password_returns_422(client: TestClient) -> None:
    response = client.post(
        "/auth/register",
        json={"email": "short@example.com", "password": "TooShort11!"},
    )
    assert response.status_code == 422


def test_register_excessively_long_password_returns_422(client: TestClient) -> None:
    response = client.post(
        "/auth/register",
        json={"email": "long@example.com", "password": "a" * 129},
    )
    assert response.status_code == 422


def test_register_invalid_email_returns_422(client: TestClient) -> None:
    response = client.post(
        "/auth/register",
        json={"email": "not-an-email", "password": VALID_PASSWORD},
    )
    assert response.status_code == 422


def test_login_success_and_auth_me(client: TestClient) -> None:
    reg = client.post(
        "/auth/register",
        json={"email": "user@example.com", "password": VALID_PASSWORD},
    )
    assert reg.status_code == 201

    login = client.post(
        "/auth/login",
        data={"username": "USER@Example.com", "password": VALID_PASSWORD},
    )
    assert login.status_code == 200
    token_data = login.json()
    assert token_data["token_type"] == "bearer"
    assert isinstance(token_data["access_token"], str)
    assert len(token_data["access_token"]) > 0

    me = client.get(
        "/auth/me",
        headers={"Authorization": f"Bearer {token_data['access_token']}"},
    )
    assert me.status_code == 200
    me_data = me.json()
    assert me_data["email"] == "user@example.com"
    assert me_data["role"] == "analyst"
    assert me_data["is_active"] is True
    assert "hashed_password" not in me_data


def test_login_wrong_password_returns_401(client: TestClient) -> None:
    client.post(
        "/auth/register",
        json={"email": "wrongpw@example.com", "password": VALID_PASSWORD},
    )
    response = client.post(
        "/auth/login",
        data={"username": "wrongpw@example.com", "password": "WrongPassword!2026"},
    )
    assert response.status_code == 401
    assert response.headers.get("www-authenticate") == "Bearer"


def test_login_unknown_user_returns_401(client: TestClient) -> None:
    response = client.post(
        "/auth/login",
        data={"username": "nobody@example.com", "password": VALID_PASSWORD},
    )
    assert response.status_code == 401
    assert response.headers.get("www-authenticate") == "Bearer"


def test_inactive_user_cannot_login_or_access_me(
    client: TestClient,
    db_session: Session,
) -> None:
    reg = client.post(
        "/auth/register",
        json={"email": "inactive@example.com", "password": VALID_PASSWORD},
    )
    assert reg.status_code == 201
    user_id = reg.json()["id"]

    # Mint a valid token before deactivation.
    token = create_access_token(subject=user_id)

    user = db_session.get(User, user_id)
    assert user is not None
    user.is_active = False
    db_session.commit()

    login = client.post(
        "/auth/login",
        data={"username": "inactive@example.com", "password": VALID_PASSWORD},
    )
    assert login.status_code == 401
    assert login.headers.get("www-authenticate") == "Bearer"

    me = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 401


def test_auth_me_without_token_returns_401(client: TestClient) -> None:
    response = client.get("/auth/me")
    assert response.status_code == 401


def test_auth_me_with_garbage_token_returns_401(client: TestClient) -> None:
    response = client.get(
        "/auth/me",
        headers={"Authorization": "Bearer not.a.valid.jwt"},
    )
    assert response.status_code == 401


def test_auth_me_with_expired_token_returns_401(client: TestClient) -> None:
    reg = client.post(
        "/auth/register",
        json={"email": "expired@example.com", "password": VALID_PASSWORD},
    )
    assert reg.status_code == 201
    user_id = reg.json()["id"]

    expired_token = create_access_token(
        subject=user_id,
        expires_delta=timedelta(seconds=-10),
    )
    response = client.get(
        "/auth/me",
        headers={"Authorization": f"Bearer {expired_token}"},
    )
    assert response.status_code == 401

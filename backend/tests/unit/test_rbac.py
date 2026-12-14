from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from typing import Annotated

import pytest

from app.api.deps import get_current_user, rate_limit_user_mutation, require_role
from app.ingestion.rate_limit import TokenBucketRateLimiter
from app.models.user import User


def _user(*, user_id: int, role: str) -> User:
    return User(
        id=user_id,
        email=f"user{user_id}@example.com",
        hashed_password="test-hash",
        role=role,
        is_active=True,
    )


def _app(user_ref: dict[str, User], *, rate_limit_per_minute: int = 1) -> FastAPI:
    app = FastAPI()
    app.state.user_mutation_rate_limiter = TokenBucketRateLimiter(
        requests_per_minute=rate_limit_per_minute
    )
    app.dependency_overrides[get_current_user] = lambda: user_ref["user"]

    @app.get("/analyst")
    def analyst_route(
        current_user: Annotated[User, Depends(require_role("analyst"))],
    ) -> dict[str, str]:
        return {"role": current_user.role}

    @app.get("/admin")
    def admin_route(
        current_user: Annotated[User, Depends(require_role("admin"))],
    ) -> dict[str, str]:
        return {"role": current_user.role}

    @app.post("/mutate")
    def mutation_route(
        current_user: Annotated[User, Depends(rate_limit_user_mutation)],
    ) -> dict[str, int]:
        return {"user_id": current_user.id}

    return app


def test_analyst_has_basic_access_and_is_denied_admin_access() -> None:
    with TestClient(_app({"user": _user(user_id=1, role="analyst")})) as client:
        assert client.get("/analyst").status_code == 200
        denied = client.get("/admin")
        assert denied.status_code == 403
        assert denied.json()["detail"] == "Insufficient permissions"


def test_admin_inherits_analyst_access_and_can_access_admin_routes() -> None:
    with TestClient(_app({"user": _user(user_id=2, role="admin")})) as client:
        assert client.get("/analyst").status_code == 200
        assert client.get("/admin").status_code == 200


def test_mutation_limiter_is_keyed_per_user_and_sets_retry_after() -> None:
    user_ref = {"user": _user(user_id=10, role="analyst")}
    with TestClient(_app(user_ref, rate_limit_per_minute=1)) as client:
        first = client.post("/mutate")
        second = client.post("/mutate")

        assert first.status_code == 200
        assert second.status_code == 429
        assert int(second.headers["retry-after"]) > 0

        user_ref["user"] = _user(user_id=11, role="analyst")
        other_user = client.post("/mutate")
        assert other_user.status_code == 200
        assert other_user.json()["user_id"] == 11


def test_require_role_rejects_unknown_role_names() -> None:
    with pytest.raises(ValueError, match="unsupported role"):
        require_role("superuser")

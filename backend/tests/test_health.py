from collections.abc import Generator

from fastapi.testclient import TestClient

from app.database.connection import get_db
from app.main import app


def test_health_returns_healthy(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "healthy"
    assert payload["service"] == "AEGIS API"
    assert payload["version"] == "0.1.0"


def test_health_database_connected(client: TestClient) -> None:
    response = client.get("/health/database")
    assert response.status_code == 200
    assert response.json() == {"status": "healthy", "database": "connected"}


def test_health_database_unavailable_hides_internals() -> None:
    class FailingSession:
        def execute(self, *_args: object, **_kwargs: object) -> None:
            raise RuntimeError("postgresql+psycopg://secret_user:secret_pass@db:5432/aegis_db")

    def override_failing_db() -> Generator[FailingSession, None, None]:
        yield FailingSession()

    app.dependency_overrides[get_db] = override_failing_db
    try:
        with TestClient(app) as test_client:
            response = test_client.get("/health/database")
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 503
    assert response.json() == {"detail": "Database unavailable"}
    assert "secret_pass" not in response.text
    assert "postgresql" not in response.text

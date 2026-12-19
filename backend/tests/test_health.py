"""Smoke tests for the Phase 1 minimal FastAPI service."""

from fastapi.testclient import TestClient

from app.main import app


client = TestClient(app)


def test_root_returns_service_metadata() -> None:
    response = client.get("/")
    assert response.status_code == 200
    payload = response.json()
    assert payload["service"] == "TraceGuard"
    assert payload["health"] == "/api/health"


def test_health_endpoint_returns_ok() -> None:
    response = client.get("/api/health")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["service"] == "TraceGuard"
    assert "timestamp_utc" in payload

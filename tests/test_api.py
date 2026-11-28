import pytest
from httpx import ASGITransport, AsyncClient

from app import main
from app.config import settings


@pytest.mark.asyncio
async def test_health_is_public_and_verify_fails_closed_without_api_keys(monkeypatch):
    monkeypatch.setattr(settings, "API_KEYS", "")
    async with AsyncClient(
        transport=ASGITransport(app=main.app), base_url="http://test"
    ) as client:
        health = await client.get("/health")
        response = await client.post("/verify", json={"email": "person@example.com"})

    assert health.status_code == 200
    assert response.status_code == 503


@pytest.mark.asyncio
async def test_verify_requires_valid_api_key(monkeypatch):
    monkeypatch.setattr(settings, "API_KEYS", "test-secret")

    async def fake_verify(email):
        return {
            "email": email,
            "result": "unknown",
            "reason": "dns_lookup_failed",
            "checks": {"syntax": True, "mx": False},
            "mx_host": None,
            "duration_ms": 0,
        }

    monkeypatch.setattr(main, "bounded_verify", fake_verify)
    async with AsyncClient(
        transport=ASGITransport(app=main.app), base_url="http://test"
    ) as client:
        unauthorized = await client.post(
            "/verify", json={"email": "person@example.com"}
        )
        authorized = await client.post(
            "/verify",
            json={"email": "person@example.com"},
            headers={"X-API-Key": "test-secret"},
        )

    assert unauthorized.status_code == 401
    assert authorized.status_code == 200
    assert authorized.json()["reason"] == "dns_lookup_failed"

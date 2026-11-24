"""Tests for GET /api/v1/health.

Uses httpx.AsyncClient with ASGI transport to avoid the Python 3.14 / Windows
event-loop hang that affects the synchronous TestClient.
"""
import pytest
import httpx

from app.main import app


@pytest.mark.anyio
async def test_health_returns_200():
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.get("/api/v1/health")
    assert response.status_code == 200


@pytest.mark.anyio
async def test_health_response_body():
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.get("/api/v1/health")
    data = response.json()
    assert data["status"] == "ok"
    assert "version" in data


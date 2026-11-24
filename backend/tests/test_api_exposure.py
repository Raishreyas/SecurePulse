"""Tests for API documentation gating and CORS hardening (Phase 10C-3A)."""
import pytest
import httpx
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import ValidationError

from app.core.config import Settings
from app.main import app as main_app


def _create_test_app(app_env: str = "development", cors_origins: list[str] = None) -> FastAPI:
    """Helper to instantiate an app mirroring main.py with parameterized environment and CORS settings."""
    origins = cors_origins if cors_origins is not None else ["http://localhost:5173"]
    docs_enabled = app_env not in {"production", "prod", "staging"}
    
    test_app = FastAPI(
        title="SecurePulse Test",
        docs_url="/docs" if docs_enabled else None,
        redoc_url="/redoc" if docs_enabled else None,
        openapi_url="/openapi.json" if docs_enabled else None,
    )
    test_app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type", "Accept", "Authorization"],
    )

    @test_app.get("/api/v1/ping")
    def ping():
        return {"ping": "pong"}

    @test_app.post("/api/v1/ping")
    def ping_post():
        return {"ping": "pong"}

    return test_app


# ── Task 1: Environment-Gated API Documentation ──────────────────────────────

@pytest.mark.asyncio
async def test_docs_enabled_in_development():
    """Verify /docs, /redoc, and /openapi.json are accessible in development."""
    test_app = _create_test_app(app_env="development")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=test_app), base_url="http://test") as client:
        r_docs = await client.get("/docs")
        assert r_docs.status_code == 200

        r_redoc = await client.get("/redoc")
        assert r_redoc.status_code == 200

        r_openapi = await client.get("/openapi.json")
        assert r_openapi.status_code == 200


@pytest.mark.asyncio
async def test_docs_enabled_in_testing():
    """Verify documentation endpoints are also accessible in testing environment."""
    test_app = _create_test_app(app_env="testing")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=test_app), base_url="http://test") as client:
        assert (await client.get("/docs")).status_code == 200
        assert (await client.get("/redoc")).status_code == 200
        assert (await client.get("/openapi.json")).status_code == 200


@pytest.mark.asyncio
@pytest.mark.parametrize("strict_env", ["production", "prod", "staging"])
async def test_docs_disabled_in_production_and_staging(strict_env):
    """Verify /docs, /redoc, and /openapi.json return 404 in production and staging environments."""
    test_app = _create_test_app(app_env=strict_env)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=test_app), base_url="http://test") as client:
        r_docs = await client.get("/docs")
        assert r_docs.status_code == 404

        r_redoc = await client.get("/redoc")
        assert r_redoc.status_code == 404

        r_openapi = await client.get("/openapi.json")
        assert r_openapi.status_code == 404


# ── Task 2: Explicit CORS Configuration ──────────────────────────────────────

@pytest.mark.asyncio
async def test_allowed_origin_receives_cors_headers():
    """Verify approved frontend origin (http://localhost:5173) receives valid CORS response headers."""
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main_app), base_url="http://test") as client:
        # Preflight OPTIONS request
        response = await client.options(
            "/api/v1/health",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "Content-Type",
            },
        )
        assert response.status_code == 200
        assert response.headers.get("access-control-allow-origin") == "http://localhost:5173"
        assert response.headers.get("access-control-allow-credentials") == "true"
        assert "GET" in response.headers.get("access-control-allow-methods", "")

        # Simple GET request with Origin
        get_res = await client.get("/api/v1/health", headers={"Origin": "http://localhost:5173"})
        assert get_res.status_code == 200
        assert get_res.headers.get("access-control-allow-origin") == "http://localhost:5173"


@pytest.mark.asyncio
async def test_unapproved_origin_denied_cors():
    """Verify unapproved origins (e.g. evil.com) do not receive Access-Control-Allow-Origin headers."""
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main_app), base_url="http://test") as client:
        response = await client.options(
            "/api/v1/health",
            headers={
                "Origin": "http://evil.com",
                "Access-Control-Request-Method": "GET",
            },
        )
        # For rejected origin, Starlette CORSMiddleware does not return allow-origin
        assert response.headers.get("access-control-allow-origin") is None

        # Simple request with unapproved origin
        get_res = await client.get("/api/v1/health", headers={"Origin": "http://evil.com"})
        assert get_res.headers.get("access-control-allow-origin") is None


@pytest.mark.asyncio
async def test_unapproved_methods_rejected_in_cors_preflight():
    """Verify disallowed HTTP methods (e.g. DELETE, PUT, PATCH) are not granted in preflight."""
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main_app), base_url="http://test") as client:
        response = await client.options(
            "/api/v1/health",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "DELETE",
            },
        )
        # Starlette does not grant allow-methods if the requested method is not allowed
        allowed_methods = response.headers.get("access-control-allow-methods", "")
        assert "DELETE" not in allowed_methods
        assert "PUT" not in allowed_methods
        assert "PATCH" not in allowed_methods


@pytest.mark.asyncio
async def test_unapproved_headers_rejected_in_cors_preflight():
    """Verify disallowed request headers (e.g. X-Custom-Header) are not permitted in preflight."""
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main_app), base_url="http://test") as client:
        response = await client.options(
            "/api/v1/health",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "X-Custom-Malicious-Header",
            },
        )
        allowed_headers = response.headers.get("access-control-allow-headers", "")
        assert "X-Custom-Malicious-Header" not in allowed_headers


def test_wildcard_cors_rejected_in_settings():
    """Verify Settings rejects wildcard '*' in cors_origins when credentials are enabled."""
    with pytest.raises(ValidationError) as exc_info:
        Settings(_env_file=None, cors_origins=["*"], jwt_secret_key="test-jwt-secret-key-32-chars-ok!")
    err_msg = str(exc_info.value)
    assert "Wildcard CORS origin ('*') is not allowed" in err_msg

    with pytest.raises(ValidationError) as exc_info2:
        Settings(_env_file=None, cors_origins=["http://localhost:5173", " * "], jwt_secret_key="test-jwt-secret-key-32-chars-ok!")
    err_msg2 = str(exc_info2.value)
    assert "Wildcard CORS origin ('*') is not allowed" in err_msg2


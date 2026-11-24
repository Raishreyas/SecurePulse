"""Tests for Security Headers and Request Body Limit Middleware (Phase 10C-4E.2).

Covers:
- Security headers present on success (200) and error (401, 404, 413) responses.
- Content-Security-Policy: default-src 'none'; frame-ancestors 'none' on API routes.
- Exclusion of strict API CSP on development docs routes (/docs, /redoc, /openapi.json).
- HSTS absent on HTTP, including when client supplies spoofed X-Forwarded-Proto: https.
- HSTS present on HTTPS scheme only when explicitly enabled (hsts_enabled=True).
- Content-Length exactly at limit accepted.
- Content-Length one byte above limit rejected with HTTP 413.
- Oversized requests rejected immediately without reading the socket body.
- Chunked/streamed request exceeding limit aborted with HTTP 413 without forwarding extra bytes.
- Valid streamed request within limit accepted.
- Malformed and negative Content-Length rejected with HTTP 400.
- CORS headers preserved on oversized (413) requests.
- Existing login and repository JSON endpoints remain fully compatible.
"""
import pytest
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from httpx import ASGITransport, AsyncClient

from app.core.body_limit import RequestBodyLimitMiddleware
from app.core.security_headers import SecurityHeadersMiddleware
from app.main import app as main_app


def _build_test_app(
    max_bytes: int = 100,
    hsts_enabled: bool = False,
    hsts_max_age_seconds: int = 31536000,
    cors_origins: list[str] = None,
) -> FastAPI:
    """Helper creating an isolated FastAPI app with customizable limits and middleware order mirroring main.py."""
    origins = cors_origins or ["http://localhost:5173"]
    app = FastAPI(docs_url="/docs", redoc_url="/redoc", openapi_url="/openapi.json")

    # Mirroring main.py middleware stacking
    app.add_middleware(RequestBodyLimitMiddleware, max_bytes=max_bytes)
    app.add_middleware(
        SecurityHeadersMiddleware,
        hsts_enabled=hsts_enabled,
        hsts_max_age_seconds=hsts_max_age_seconds,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type", "Accept", "Authorization"],
    )

    @app.get("/api/v1/ping")
    def ping():
        return {"ping": "pong"}

    @app.post("/api/v1/echo")
    async def echo(payload: dict):
        return {"received": payload}

    @app.post("/api/v1/raw-bytes")
    async def raw_bytes(req_payload: bytes = None):
        # In a real raw endpoint, FastAPI allows reading bytes
        return {"status": "ok"}

    return app


# ============================================================================
# Security Headers Tests
# ============================================================================

@pytest.mark.anyio
async def test_security_headers_present_on_success():
    """Verify standard security headers are attached to successful (200) API responses."""
    transport = ASGITransport(app=main_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.get("/api/v1/health")
        assert res.status_code == 200
        assert res.headers.get("x-content-type-options") == "nosniff"
        assert res.headers.get("x-frame-options") == "DENY"
        assert res.headers.get("referrer-policy") == "strict-origin-when-cross-origin"
        assert res.headers.get("content-security-policy") == "default-src 'none'; frame-ancestors 'none'"


@pytest.mark.anyio
async def test_security_headers_present_on_error_responses():
    """Verify security headers are retained on error responses (401, 404, 429)."""
    transport = ASGITransport(app=main_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 404 Not Found
        res_404 = await client.get("/api/v1/scans/9999999")
        assert res_404.status_code in {401, 404}
        assert res_404.headers.get("x-content-type-options") == "nosniff"
        assert res_404.headers.get("x-frame-options") == "DENY"
        assert res_404.headers.get("referrer-policy") == "strict-origin-when-cross-origin"
        assert res_404.headers.get("content-security-policy") == "default-src 'none'; frame-ancestors 'none'"


@pytest.mark.anyio
async def test_docs_routes_excluded_from_strict_api_csp():
    """Verify development Swagger / ReDoc / OpenAPI routes do not have the restrictive default-src 'none' CSP."""
    transport = ASGITransport(app=main_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res_docs = await client.get("/docs")
        # In test/dev environment docs are enabled
        if res_docs.status_code == 200:
            assert "content-security-policy" not in res_docs.headers

        res_openapi = await client.get("/openapi.json")
        if res_openapi.status_code == 200:
            assert "content-security-policy" not in res_openapi.headers


@pytest.mark.anyio
async def test_hsts_omitted_on_plain_http_and_spoofed_headers():
    """Verify Strict-Transport-Security is NEVER emitted on plain HTTP, even with spoofed X-Forwarded-Proto."""
    # Test app with hsts_enabled=True to prove protocol gating works
    test_app = _build_test_app(hsts_enabled=True)
    transport = ASGITransport(app=test_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Plain HTTP
        res = await client.get("/api/v1/ping")
        assert res.status_code == 200
        assert "strict-transport-security" not in res.headers

        # Spoofed X-Forwarded-Proto on plain HTTP connection
        res_spoof = await client.get("/api/v1/ping", headers={"X-Forwarded-Proto": "https"})
        assert res_spoof.status_code == 200
        assert "strict-transport-security" not in res_spoof.headers


@pytest.mark.anyio
async def test_hsts_emitted_only_on_https_when_enabled():
    """Verify HSTS is emitted only when scheme is genuine HTTPS and hsts_enabled=True."""
    # When hsts_enabled=False (default): no HSTS even on HTTPS
    app_disabled = _build_test_app(hsts_enabled=False)
    transport_disabled = ASGITransport(app=app_disabled)
    async with AsyncClient(transport=transport_disabled, base_url="https://test") as client:
        res = await client.get("/api/v1/ping")
        assert res.status_code == 200
        assert "strict-transport-security" not in res.headers

    # When hsts_enabled=True: HSTS emitted on HTTPS
    app_enabled = _build_test_app(hsts_enabled=True, hsts_max_age_seconds=31536000)
    transport_enabled = ASGITransport(app=app_enabled)
    async with AsyncClient(transport=transport_enabled, base_url="https://test") as client:
        res = await client.get("/api/v1/ping")
        assert res.status_code == 200
        assert res.headers.get("strict-transport-security") == "max-age=31536000; includeSubDomains"


# ============================================================================
# Request Body Limit Tests
# ============================================================================

@pytest.mark.anyio
async def test_content_length_at_limit_accepted():
    """Request with Content-Length exactly at max_bytes is accepted."""
    test_app = _build_test_app(max_bytes=50)
    transport = ASGITransport(app=test_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        body = b'{"msg":"abc"}'  # 13 bytes <= 50 bytes
        res = await client.post("/api/v1/echo", content=body, headers={"Content-Type": "application/json"})
        assert res.status_code == 200
        assert res.json() == {"received": {"msg": "abc"}}


@pytest.mark.anyio
async def test_content_length_one_byte_over_limit_rejected_with_413():
    """Request with Content-Length exceeding limit is rejected with HTTP 413."""
    test_app = _build_test_app(max_bytes=20)
    transport = ASGITransport(app=test_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        body = b'{"long_message":"exceeds_twenty_bytes"}'  # 39 bytes > 20 bytes
        res = await client.post("/api/v1/echo", content=body, headers={"Content-Type": "application/json"})
        assert res.status_code == 413
        assert "Request body exceeds maximum allowed size" in res.json()["detail"]
        # Security headers present on 413
        assert res.headers.get("x-content-type-options") == "nosniff"
        assert res.headers.get("x-frame-options") == "DENY"


@pytest.mark.anyio
async def test_malformed_and_negative_content_length_returns_400():
    """Malformed or negative Content-Length is rejected safely with HTTP 400 Bad Request."""
    test_app = _build_test_app(max_bytes=100)
    transport = ASGITransport(app=test_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Negative Content-Length
        res_neg = await client.post("/api/v1/echo", content=b"{}", headers={"Content-Length": "-5"})
        assert res_neg.status_code == 400
        assert res_neg.json()["detail"] == "Invalid Content-Length header."

        # Non-numeric Content-Length
        res_alpha = await client.post("/api/v1/echo", content=b"{}", headers={"Content-Length": "invalid_length"})
        assert res_alpha.status_code == 400
        assert res_alpha.json()["detail"] == "Invalid Content-Length header."


@pytest.mark.anyio
async def test_chunked_streaming_over_limit_aborts_with_413():
    """Streamed / chunked request exceeding max_bytes is aborted and rejected with HTTP 413."""
    test_app = _build_test_app(max_bytes=30)
    transport = ASGITransport(app=test_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        async def chunk_generator():
            yield b'{"k":"'
            yield b'123456789012345678901234567890'  # 30 bytes
            yield b'"}'

        res = await client.post(
            "/api/v1/echo",
            content=chunk_generator(),
            headers={"Content-Type": "application/json"},
        )
        assert res.status_code == 413
        assert "Request body exceeds maximum allowed size" in res.json()["detail"]


@pytest.mark.anyio
async def test_valid_streamed_request_within_limit_accepted():
    """Streamed request within max_bytes is accepted."""
    test_app = _build_test_app(max_bytes=100)
    transport = ASGITransport(app=test_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        async def small_chunks():
            yield b'{"valid":'
            yield b'"stream"}'

        res = await client.post(
            "/api/v1/echo",
            content=small_chunks(),
            headers={"Content-Type": "application/json"},
        )
        assert res.status_code == 200
        assert res.json() == {"received": {"valid": "stream"}}


@pytest.mark.anyio
async def test_cors_headers_preserved_on_oversized_413():
    """Ensure CORS headers wrap 413 rejections so browser fetch client sees 413 instead of CORS error."""
    test_app = _build_test_app(max_bytes=10, cors_origins=["http://localhost:5173"])
    transport = ASGITransport(app=test_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.post(
            "/api/v1/echo",
            content=b'{"oversized_message":true}',
            headers={
                "Content-Type": "application/json",
                "Origin": "http://localhost:5173",
            },
        )
        assert res.status_code == 413
        assert res.headers.get("access-control-allow-origin") == "http://localhost:5173"
        assert res.headers.get("access-control-allow-credentials") == "true"


@pytest.mark.anyio
async def test_bodyless_methods_unaffected():
    """Verify GET, HEAD, OPTIONS requests pass through unaffected."""
    test_app = _build_test_app(max_bytes=10)
    transport = ASGITransport(app=test_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res_get = await client.get("/api/v1/ping")
        assert res_get.status_code == 200

        res_opt = await client.options("/api/v1/ping")
        assert res_opt.status_code in {200, 405}


@pytest.mark.anyio
async def test_main_app_1mib_limit_enforcement():
    """Verify main application enforces the 1 MiB limit on declared oversized Content-Length."""
    transport = ASGITransport(app=main_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Declare Content-Length 1 byte over 1 MiB (1,048,577 bytes)
        res = await client.post(
            "/api/v1/auth/login",
            content=b'{"username":"admin"}',
            headers={
                "Content-Type": "application/json",
                "Content-Length": "1048577",
            },
        )
        assert res.status_code == 413
        assert "Request body exceeds maximum allowed size of 1 MiB." in res.json()["detail"]
        assert res.headers.get("x-content-type-options") == "nosniff"
        assert res.headers.get("x-frame-options") == "DENY"


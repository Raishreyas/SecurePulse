"""Security headers ASGI middleware (Phase 10C-4E.2)."""
from typing import Callable, Set


class SecurityHeadersMiddleware:
    """
    Pure ASGI middleware that attaches essential security headers to all HTTP responses.

    Headers applied:
    - X-Content-Type-Options: nosniff
    - X-Frame-Options: DENY
    - Referrer-Policy: strict-origin-when-cross-origin
    - Content-Security-Policy: default-src 'none'; frame-ancestors 'none' (API routes only)
    - Strict-Transport-Security: max-age=<seconds>; includeSubDomains (strictly HTTPS when enabled)
    """

    DOCS_PATHS: Set[str] = {
        "/docs",
        "/redoc",
        "/openapi.json",
        "/docs/oauth2-redirect",
    }

    def __init__(
        self,
        app: Callable,
        hsts_enabled: bool = False,
        hsts_max_age_seconds: int = 31536000,
    ):
        self.app = app
        self.hsts_enabled = hsts_enabled
        self.hsts_max_age_seconds = hsts_max_age_seconds

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        path = scope.get("path", "")
        # Genuine ASGI HTTPS scheme check; X-Forwarded-Proto is deliberately untrusted
        is_https = scope.get("scheme") == "https"

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                existing_names = {k.lower() for k, _ in headers}

                # Core baseline security headers
                if b"x-content-type-options" not in existing_names:
                    headers.append((b"x-content-type-options", b"nosniff"))
                if b"x-frame-options" not in existing_names:
                    headers.append((b"x-frame-options", b"DENY"))
                if b"referrer-policy" not in existing_names:
                    headers.append((b"referrer-policy", b"strict-origin-when-cross-origin"))

                # Content-Security-Policy: default-src 'none'; frame-ancestors 'none'
                # Exempt Swagger / ReDoc / OpenAPI interactive documentation endpoints
                is_docs = path in self.DOCS_PATHS or path.startswith(("/docs/", "/redoc/"))
                if not is_docs and b"content-security-policy" not in existing_names:
                    headers.append(
                        (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'")
                    )

                # Strict-Transport-Security (HSTS):
                # Strictly gated by explicit hsts_enabled flag AND genuine HTTPS request scheme
                if self.hsts_enabled and is_https and b"strict-transport-security" not in existing_names:
                    hsts_val = f"max-age={self.hsts_max_age_seconds}; includeSubDomains".encode("ascii")
                    headers.append((b"strict-transport-security", hsts_val))

                message = {**message, "headers": headers}

            await send(message)

        await self.app(scope, receive, send_wrapper)


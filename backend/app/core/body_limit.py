"""Request body size limit ASGI middleware (Phase 10C-4E.2)."""
import json
from typing import Callable, Optional


class _PayloadTooLarge(Exception):
    """Internal sentinel exception when streamed payload exceeds limit."""
    pass


class RequestBodyLimitMiddleware:
    """
    Pure ASGI middleware enforcing an upper bound on inbound HTTP request bodies.

    Guarantees:
    - Pre-check: Inspects Content-Length and immediately rejects oversized requests with 413
      without reading or buffering any bytes from the network socket.
    - Streaming: Counts chunks in-flight for chunked or unstated lengths without buffering.
      Aborts immediately upon exceeding max_bytes.
    - Safety: Malformed or negative Content-Length is rejected with 400 Bad Request.
    - Single-Response: Ensures exactly one HTTP response is transmitted; ignores downstream
      double-response attempts if an error was already sent.
    """

    BODYLESS_METHODS = {"GET", "HEAD", "OPTIONS"}

    def __init__(self, app: Callable, max_bytes: int = 1048576):
        self.app = app
        self.max_bytes = max_bytes

    def _format_error_body(self) -> bytes:
        limit_mb = self.max_bytes / (1024 * 1024)
        if limit_mb.is_integer():
            limit_str = f"{int(limit_mb)} MiB"
        else:
            limit_str = f"{self.max_bytes} bytes"
        payload = {"detail": f"Request body exceeds maximum allowed size of {limit_str}."}
        return json.dumps(payload).encode("utf-8")

    async def _send_json_error(self, send: Callable, status_code: int, body: bytes) -> None:
        await send({
            "type": "http.response.start",
            "status": status_code,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        })
        await send({
            "type": "http.response.body",
            "body": body,
            "more_body": False,
        })

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        method = scope.get("method", "GET").upper()
        headers = scope.get("headers", [])

        # Extract and validate Content-Length header if present
        cl_raw: Optional[bytes] = None
        for name, value in headers:
            if name.lower() == b"content-length":
                cl_raw = value
                break

        if cl_raw is not None:
            try:
                cl_str = cl_raw.decode("ascii").strip()
                content_length = int(cl_str)
                if content_length < 0:
                    err = json.dumps({"detail": "Invalid Content-Length header."}).encode("utf-8")
                    return await self._send_json_error(send, 400, err)
            except (ValueError, UnicodeDecodeError):
                err = json.dumps({"detail": "Invalid Content-Length header."}).encode("utf-8")
                return await self._send_json_error(send, 400, err)

            if content_length > self.max_bytes:
                # Reject declared oversized body immediately without reading socket
                return await self._send_json_error(send, 413, self._format_error_body())

        # Fast-path pass-through for methods that typically do not carry request bodies
        if method in self.BODYLESS_METHODS and cl_raw is None:
            return await self.app(scope, receive, send)

        # Stream counter for chunked or unstated request bodies (or declared bodies to guard against spoofing)
        received_bytes = 0
        response_started = False
        limit_exceeded = False

        async def send_wrapper(message):
            nonlocal response_started
            # Prevent downstream app from sending response if middleware already sent 413
            if limit_exceeded:
                return
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        async def receive_wrapper():
            nonlocal received_bytes, limit_exceeded
            message = await receive()
            if message["type"] == "http.request":
                chunk = message.get("body", b"")
                received_bytes += len(chunk)
                if received_bytes > self.max_bytes:
                    limit_exceeded = True
                    if not response_started:
                        await self._send_json_error(send, 413, self._format_error_body())
                    raise _PayloadTooLarge()
            return message

        try:
            await self.app(scope, receive_wrapper, send_wrapper)
        except _PayloadTooLarge:
            # Swallow internal sentinel; 413 response already transmitted
            pass


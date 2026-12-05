"""Pure-ASGI security middleware (no web framework required, so it is unit-tested directly).

Threat model: a web page the user happens to visit (DNS rebinding, cross-site POST/fetch, form CSRF) must not
be able to drive or read this local API. CORS headers alone are NOT treated as CSRF protection: mutating
requests additionally need a per-launch token, a JSON content type and a non-cross-site fetch context.
A malicious *local process* can still call the API — the same as it could run the CLI as the same user.
"""
from __future__ import annotations

import json
import logging
import time
import uuid
from typing import Any, Awaitable, Callable, Optional

from .contract import API_PREFIX
from .errors import ApiError
from .security import (BOOTSTRAP_HEADER, MUTATING_METHODS, TOKEN_HEADER, TokenStore, host_allowed, origin_allowed)
from .settings import ApiSettings

Scope = dict
Receive = Callable[[], Awaitable[dict]]
Send = Callable[[dict], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

BOOTSTRAP_PATH = f"{API_PREFIX}/session/bootstrap"
ALLOWED_METHODS = "GET, POST, PUT, PATCH, DELETE, OPTIONS"
ALLOWED_REQUEST_HEADERS = f"Content-Type, {TOKEN_HEADER}, {BOOTSTRAP_HEADER}, Last-Event-ID"
log = logging.getLogger("codeguard.api.access")


def request_headers(scope: Scope) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for k, v in scope.get("headers", []):
        out.setdefault(k.decode("latin-1").lower(), []).append(v.decode("latin-1"))
    return out


def one(headers: dict[str, list[str]], name: str) -> Optional[str]:
    vals = headers.get(name)
    return vals[0] if vals else None


async def send_json_error(send: Send, err: ApiError, request_id: str, extra: Optional[list[tuple[bytes, bytes]]] = None) -> None:
    body = json.dumps(err.body(request_id)).encode()
    await send({"type": "http.response.start", "status": err.status,
                "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()), *(extra or [])]})
    await send({"type": "http.response.body", "body": body})


class RequestContextMiddleware:
    """Assigns a request id (header + scope) and writes one structured access-log line. Never logs bodies or queries."""

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        rid = uuid.uuid4().hex[:16]
        scope.setdefault("state", {})["request_id"] = rid
        scope["codeguard.request_id"] = rid
        t0, status = time.monotonic(), [0]

        async def wrapped(msg: dict) -> None:
            if msg["type"] == "http.response.start":
                status[0] = msg["status"]
                msg = {**msg, "headers": [*msg.get("headers", []), (b"x-request-id", rid.encode())]}
            await send(msg)

        try:
            await self.app(scope, receive, wrapped)
        finally:
            log.info("request", extra={"request_id": rid, "method": scope["method"], "path": scope["path"][:200],
                                       "status": status[0], "ms": round((time.monotonic() - t0) * 1000, 1)})


class SecurityHeadersMiddleware:
    def __init__(self, app: ASGIApp, dev_origins: tuple[str, ...] = ()):
        self.app = app
        connect = " ".join(["'self'", *dev_origins])
        self.static_csp = ("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                           f"connect-src {connect}; frame-ancestors 'none'; base-uri 'none'; form-action 'none'").encode()
        self.api_csp = b"default-src 'none'; frame-ancestors 'none'"

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        is_api = scope["path"].startswith(API_PREFIX)

        async def wrapped(msg: dict) -> None:
            if msg["type"] == "http.response.start":
                have = {k.lower() for k, _ in msg.get("headers", [])}
                extra = [(b"x-content-type-options", b"nosniff"), (b"referrer-policy", b"no-referrer"),
                         (b"x-frame-options", b"DENY"), (b"content-security-policy", self.api_csp if is_api else self.static_csp)]
                if is_api:
                    extra.append((b"cache-control", b"no-store"))
                msg = {**msg, "headers": [*msg.get("headers", []), *[h for h in extra if h[0] not in have]]}
            await send(msg)

        await self.app(scope, receive, wrapped)


class HostMiddleware:
    """DNS-rebinding defence: the Host header must be exactly one of our loopback names with our port."""

    def __init__(self, app: ASGIApp, settings: ApiSettings):
        self.app, self.allowed = app, settings.allowed_hosts()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        hosts = request_headers(scope).get("host", [])
        if len(hosts) != 1 or not host_allowed(hosts[0], self.allowed):
            return await send_json_error(send, ApiError(421, "host_not_allowed", "The Host header is not allowed. This API only "
                                         "answers requests addressed to its own loopback address."), scope.get("codeguard.request_id", ""))
        await self.app(scope, receive, send)


class CorsMiddleware:
    """Exact-origin allowlist (never '*'). A disallowed Origin is refused outright, not just left without CORS headers."""

    def __init__(self, app: ASGIApp, settings: ApiSettings):
        self.app, self.allowed = app, settings.allowed_origins()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        h = request_headers(scope)
        origins = h.get("origin", [])
        rid = scope.get("codeguard.request_id", "")
        if not origins:
            return await self.app(scope, receive, send)
        if len(origins) != 1 or not origin_allowed(origins[0], self.allowed):
            return await send_json_error(send, ApiError(403, "origin_not_allowed", "This origin is not allowed to use the API."), rid)
        origin = origins[0]
        vary = (b"vary", b"Origin")
        if scope["method"] == "OPTIONS" and "access-control-request-method" in h:   # CORS preflight
            wanted = [x.strip().lower() for x in (one(h, "access-control-request-headers") or "").split(",") if x.strip()]
            ok_headers = {x.strip().lower() for x in ALLOWED_REQUEST_HEADERS.split(",")}
            if one(h, "access-control-request-method") not in ALLOWED_METHODS.split(", ") or not set(wanted) <= ok_headers:
                return await send_json_error(send, ApiError(403, "cors_preflight_rejected", "Method or headers not allowed."), rid)
            await send({"type": "http.response.start", "status": 204,
                        "headers": [(b"access-control-allow-origin", origin.encode()), vary,
                                    (b"access-control-allow-methods", ALLOWED_METHODS.encode()),
                                    (b"access-control-allow-headers", ALLOWED_REQUEST_HEADERS.encode()),
                                    (b"access-control-max-age", b"600"), (b"content-length", b"0")]})
            return await send({"type": "http.response.body", "body": b""})

        async def wrapped(msg: dict) -> None:
            if msg["type"] == "http.response.start":
                msg = {**msg, "headers": [*msg.get("headers", []), (b"access-control-allow-origin", origin.encode()), vary,
                                          (b"access-control-expose-headers", b"Content-Disposition, X-Request-ID")]}
            await send(msg)

        await self.app(scope, receive, wrapped)


class BodyLimitMiddleware:
    """Buffers (small) request bodies up to a hard limit; replays them to the app. Oversized bodies get 413."""

    def __init__(self, app: ASGIApp, max_bytes: int):
        self.app, self.max_bytes = app, max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] not in {"POST", "PUT", "PATCH"}:
            return await self.app(scope, receive, send)
        rid = scope.get("codeguard.request_id", "")
        declared = one(request_headers(scope), "content-length")
        too_big = ApiError(413, "payload_too_large", f"Request bodies are limited to {self.max_bytes} bytes.")
        if declared is not None and (not declared.isdigit() or int(declared) > self.max_bytes):
            return await send_json_error(send, too_big, rid)
        chunks, total = [], 0
        while True:
            msg = await receive()
            if msg["type"] == "http.disconnect":
                return
            total += len(msg.get("body", b""))
            if total > self.max_bytes:
                return await send_json_error(send, too_big, rid)
            chunks.append(msg.get("body", b""))
            if not msg.get("more_body"):
                break
        body, sent = b"".join(chunks), [False]

        async def replay() -> dict:
            if not sent[0]:
                sent[0] = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        await self.app(scope, replay, send)


class CsrfTokenMiddleware:
    """Mutating /api requests need: JSON content type (when a body is sent), a non-cross-site fetch context, and a valid
    per-launch token. The token bootstrap call is the single exception: it needs the custom client header instead
    (a custom header forces a CORS preflight, which disallowed origins cannot pass)."""

    def __init__(self, app: ASGIApp, tokens: TokenStore):
        self.app, self.tokens = app, tokens

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] not in MUTATING_METHODS or not scope["path"].startswith(API_PREFIX):
            return await self.app(scope, receive, send)
        h = request_headers(scope)
        rid = scope.get("codeguard.request_id", "")
        fail = lambda e: send_json_error(send, e, rid)  # noqa: E731
        if one(h, "sec-fetch-site") == "cross-site":
            return await fail(ApiError(403, "cross_site_request", "Cross-site requests are not allowed."))
        length = one(h, "content-length")
        has_body = (length is not None and length != "0") or "transfer-encoding" in h
        ctype = (one(h, "content-type") or "").split(";")[0].strip().lower()
        if has_body and ctype != "application/json":
            return await fail(ApiError(415, "unsupported_media_type", "Send request bodies as application/json."))
        if scope["path"].rstrip("/") == BOOTSTRAP_PATH and scope["method"] == "POST":
            if not (one(h, BOOTSTRAP_HEADER) or "").strip():
                return await fail(ApiError(403, "client_header_required", f"The {BOOTSTRAP_HEADER} header is required."))
            return await self.app(scope, receive, send)
        if not self.tokens.verify(one(h, TOKEN_HEADER)):
            return await fail(ApiError(401, "invalid_token", "A valid API token is required for this request. Obtain one with "
                                       f"POST {BOOTSTRAP_PATH} and send it in the X-CodeGuard-Token header."))
        await self.app(scope, receive, send)


def wrap_asgi(app: ASGIApp, settings: ApiSettings, tokens: TokenStore) -> ASGIApp:
    """Compose the stack. Outermost first: request-id/logging → security headers → Host → CORS → body limit → CSRF/token."""
    stack: ASGIApp = CsrfTokenMiddleware(app, tokens)
    stack = BodyLimitMiddleware(stack, settings.max_body_bytes)
    stack = CorsMiddleware(stack, settings)
    stack = HostMiddleware(stack, settings)
    stack = SecurityHeadersMiddleware(stack, settings.dev_origins)
    return RequestContextMiddleware(stack)

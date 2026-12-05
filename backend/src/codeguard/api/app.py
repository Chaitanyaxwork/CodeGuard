"""FastAPI application factory.

FastAPI/Starlette are imported lazily inside create_app() so this module (and the rest of the package) can be
imported — and the services tested — without the web stack installed. The result is a plain ASGI callable:
the FastAPI app wrapped by the security middleware stack (Host, CORS, body limit, CSRF/token, headers).
"""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Optional

from .. import __version__
from ..core.config import Config
from ..core.exceptions import CodeGuardError
from .contract import API_PREFIX
from .errors import ApiError, from_exception
from .middleware import wrap_asgi
from .services import Services
from .settings import ApiSettings
from .static_files import LANDING_HTML, cache_control_for, default_frontend_dir, resolve_static

log = logging.getLogger("codeguard.api")


class ApiApplication:
    """ASGI callable bundling the wrapped app with handles tests and the launcher need."""

    def __init__(self, asgi: Any, fastapi_app: Any, services: Services):
        self.asgi, self.fastapi, self.services = asgi, fastapi_app, services

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        await self.asgi(scope, receive, send)


def create_app(settings: ApiSettings, *, services: Optional[Services] = None, base_config: Optional[Config] = None,
               frontend_dir: Optional[Path] = None) -> ApiApplication:
    from fastapi import FastAPI, Request
    from fastapi.exceptions import RequestValidationError
    from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
    from starlette.exceptions import HTTPException as StarletteHTTPException

    from .routes import fixes, findings, health, models, reports, scans, settings as settings_routes, system

    svc = services or Services(settings, base_config=base_config)
    static_root = frontend_dir if frontend_dir is not None else (settings.frontend_dir or default_frontend_dir())

    @asynccontextmanager
    async def lifespan(_app: Any):
        svc.start()
        try:
            yield
        finally:
            svc.stop()

    app = FastAPI(title="CodeGuard local API", version=__version__, lifespan=lifespan,
                  docs_url=None, redoc_url=None,                      # the stock Swagger/ReDoc pages load scripts from a CDN
                  openapi_url=f"{API_PREFIX}/openapi.json")
    app.state.services = svc
    for module in (health, system, models, scans, findings, fixes, reports, settings_routes):
        app.include_router(module.router, prefix=API_PREFIX)

    def rid(request: Request) -> str:
        return getattr(request.state, "request_id", "")

    @app.exception_handler(ApiError)
    async def _api_error(request: Request, exc: ApiError):
        return JSONResponse(exc.body(rid(request)), status_code=exc.status)

    @app.exception_handler(RequestValidationError)
    async def _validation_error(request: Request, exc: RequestValidationError):
        # Only location / message / type: never echo the submitted values (they may contain paths or code).
        errors = [{"field": ".".join(str(p) for p in e.get("loc", ()) if p != "body"), "message": str(e.get("msg", "")),
                   "type": str(e.get("type", ""))} for e in exc.errors()][:20]
        err = ApiError(422, "validation_error", "The request is invalid.", {"errors": errors})
        return JSONResponse(err.body(rid(request)), status_code=422)

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(request: Request, exc: StarletteHTTPException):
        code = {404: "route_not_found", 405: "method_not_allowed"}.get(exc.status_code, "http_error")
        message = exc.detail if isinstance(exc.detail, str) else "The request could not be completed."
        return JSONResponse(ApiError(exc.status_code, code, message).body(rid(request)), status_code=exc.status_code,
                            headers=getattr(exc, "headers", None))

    @app.exception_handler(CodeGuardError)
    async def _engine_error(request: Request, exc: CodeGuardError):
        err = from_exception(exc)
        return JSONResponse(err.body(rid(request)), status_code=err.status)

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception):
        log.error("unhandled error", extra={"request_id": rid(request), "path": request.url.path[:200]}, exc_info=exc)
        return JSONResponse(from_exception(exc).body(rid(request)), status_code=500)

    @app.get("/{full_path:path}", include_in_schema=False)
    def frontend(full_path: str):
        """Static frontend with SPA fallback. Unknown /api/... paths are JSON 404s, never HTML."""
        if full_path == "api" or full_path.startswith("api/"):
            raise ApiError(404, "route_not_found", "No such API route.")
        if static_root is not None:
            file = resolve_static(static_root, full_path)
            if file is not None:
                return FileResponse(file, headers={"Cache-Control": cache_control_for(full_path)})
            index = resolve_static(static_root, "index.html")
            if index is not None:
                return FileResponse(index, headers={"Cache-Control": "no-cache"})
        return HTMLResponse(LANDING_HTML)

    return ApiApplication(wrap_asgi(app, settings, svc.tokens), app, svc)

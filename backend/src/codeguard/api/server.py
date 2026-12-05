"""Starts the local API with uvicorn: loopback only, no access log (paths/queries stay out of logs), clean shutdown."""
from __future__ import annotations

import inspect
from typing import Optional

from ..core.config import Config
from ..core.exceptions import ConfigError
from .logging_setup import configure_logging
from .settings import ApiSettings


def run_server(settings: ApiSettings, base_config: Optional[Config] = None) -> None:
    import uvicorn

    from .app import create_app

    if settings.host not in {"127.0.0.1", "::1"}:  # defence in depth; ApiSettings already enforces this
        raise ConfigError("refusing to start: the API may only bind to a loopback address")
    configure_logging()
    application = create_app(settings, base_config=base_config)
    options = dict(host=settings.host, port=settings.port, log_config=None, access_log=False, lifespan="on",
                   server_header=False, proxy_headers=False)
    if "timeout_graceful_shutdown" in inspect.signature(uvicorn.Config).parameters:
        options["timeout_graceful_shutdown"] = 5  # open SSE streams must not block shutdown
    uvicorn.Server(uvicorn.Config(application, **options)).run()

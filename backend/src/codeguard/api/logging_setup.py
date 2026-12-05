"""Structured JSON logging that cannot leak source code: only whitelisted fields are ever emitted."""
from __future__ import annotations

import json
import logging
import sys
import time
import traceback
from typing import Any, Optional, TextIO

from ..core.redaction import redact

_ALLOWED_EXTRA = ("request_id", "scan_id", "method", "path", "status", "ms", "mode", "ai", "files", "findings", "seconds")


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        data: dict[str, Any] = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created)) + "Z",
                                "level": record.levelname, "logger": record.name, "msg": redact(record.getMessage())}
        for key in _ALLOWED_EXTRA:  # whitelist: arbitrary `extra=` keys are dropped, never serialised
            if hasattr(record, key):
                value = getattr(record, key)
                data[key] = redact(value) if isinstance(value, str) else value
        if record.exc_info:
            data["exc"] = redact("".join(traceback.format_exception(*record.exc_info)))[-4000:]
        return json.dumps(data, ensure_ascii=False, default=str)


def configure_logging(level: int = logging.INFO, stream: Optional[TextIO] = None) -> logging.Logger:
    """Idempotent: attach one JSON handler to the 'codeguard' logger tree (never to the root logger)."""
    logger = logging.getLogger("codeguard")
    for h in list(logger.handlers):
        if getattr(h, "_codeguard", False):
            logger.removeHandler(h)
    handler = logging.StreamHandler(stream or sys.stderr)
    handler.setFormatter(JsonFormatter())
    handler._codeguard = True  # type: ignore[attr-defined]
    logger.addHandler(handler)
    logger.setLevel(level)
    logger.propagate = False
    return logger

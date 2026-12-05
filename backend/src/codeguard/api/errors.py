"""Framework-independent API errors. Services raise ApiError; the web layer turns it into the error JSON."""
from __future__ import annotations

from typing import Any, Optional

from ..core.exceptions import (CodeGuardError, ConfigError, FileReadError, GitError, LLMError, ModelNotFoundError,
                               PatchError, ProviderUnavailableError, ValidationError)


class ApiError(Exception):
    """An error with an HTTP status, a stable machine-readable ``code`` and a human message."""

    def __init__(self, status: int, code: str, message: str, details: Optional[dict[str, Any]] = None):
        super().__init__(message)
        self.status, self.code, self.message, self.details = status, code, message, details or {}

    def body(self, request_id: str = "") -> dict[str, Any]:
        """The ONE error format every endpoint uses."""
        return {"error": {"code": self.code, "message": self.message, "details": self.details, "request_id": request_id}}


def not_found(what: str, ident: str = "") -> ApiError:
    return ApiError(404, f"{what}_not_found", f"{what.replace('_', ' ').capitalize()} not found.", {"id": ident} if ident else {})


def conflict(code: str, message: str, **details: Any) -> ApiError:
    return ApiError(409, code, message, details)


def invalid(field: str, message: str) -> ApiError:
    return ApiError(422, "validation_error", f"Invalid '{field}': {message}", {"field": field})


def from_exception(exc: BaseException) -> ApiError:
    """Map engine exceptions to API errors (messages from the engine never contain source code)."""
    if isinstance(exc, ApiError):
        return exc
    if isinstance(exc, (ProviderUnavailableError, ModelNotFoundError)):
        return ApiError(503 if isinstance(exc, ProviderUnavailableError) else 422,
                        "ai_unavailable" if isinstance(exc, ProviderUnavailableError) else "model_not_installed", str(exc))
    if isinstance(exc, PatchError):
        return ApiError(409, "patch_rejected", str(exc))
    if isinstance(exc, (GitError, FileReadError, ConfigError, ValidationError)):
        return ApiError(422, "invalid_request", str(exc))
    if isinstance(exc, LLMError):
        return ApiError(502, "ai_error", str(exc))
    if isinstance(exc, CodeGuardError):
        return ApiError(400, "codeguard_error", str(exc))
    return ApiError(500, "internal_error", "An internal error occurred. See the backend log for the request id.")

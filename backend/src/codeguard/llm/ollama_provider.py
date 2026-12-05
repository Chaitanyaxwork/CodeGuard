"""Ollama provider using only the standard library.

* Talks exclusively to the configured (loopback) endpoint.
* Proxy environment variables are ignored on purpose: HTTP(S)_PROXY must never be able to
  reroute source code away from this machine.
* HTTP redirects are refused: a (possibly spoofed) local service must not be able to bounce the
  request — which contains source code — to another host.
* ``localhost`` is rewritten to ``127.0.0.1`` so no DNS / hosts-file lookup can change the destination.
* Never calls /api/pull — models are only ever installed by the user.
"""
from __future__ import annotations

import json
import re
import socket
import urllib.error
import urllib.request
from typing import Any, Optional
from urllib.parse import urlparse

from ..core.config import Config
from ..core.exceptions import (InferenceTimeoutError, InvalidModelResponseError, LLMError,
                               ModelNotFoundError, ProviderUnavailableError)
from .base import LLMProvider, ModelInfo


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:  # type: ignore[override]
        return None  # urllib then raises HTTPError(3xx), which _request reports


def _pin_loopback(host: str) -> str:
    parsed = urlparse(host)
    if parsed.hostname == "localhost":
        netloc = "127.0.0.1" + (f":{parsed.port}" if parsed.port else "")
        return parsed._replace(netloc=netloc).geturl()
    return host


class OllamaProvider(LLMProvider):
    name = "ollama"

    def __init__(self, config: Config):
        config.assert_local_endpoint()
        self._remote_models: set[str] = set()
        self.config = config
        self.host = _pin_loopback(config.ollama_host).rstrip("/")
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _RefuseRedirects())

    # ------------------------------------------------------------------ plumbing
    def _request(self, path: str, payload: Optional[dict[str, Any]] = None, timeout: float = 10.0) -> Any:
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(self.host + path, data=data, method="POST" if data else "GET",
                                     headers={"Content-Type": "application/json"})
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                body = resp.read()
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = json.loads(exc.read().decode("utf-8", "replace")).get("error", "")
            except (ValueError, AttributeError, OSError):  # error detail is best effort
                detail = ""
            if 300 <= exc.code < 400:
                raise ProviderUnavailableError(
                    f"the inference endpoint answered with an HTTP redirect (status {exc.code}); redirects are refused "
                    "so code cannot be forwarded to another host") from exc
            if exc.code == 404:
                raise ModelNotFoundError(detail or "model or endpoint not found") from exc
            if "memory" in detail.lower():
                raise LLMError(f"Not enough memory to load the model: {detail}. Try a smaller model or lower num_ctx.") from exc
            raise LLMError(f"Ollama returned HTTP {exc.code}: {detail or exc.reason}") from exc
        except (socket.timeout, TimeoutError) as exc:
            raise InferenceTimeoutError(f"no answer from the local model within {timeout:.0f}s") from exc
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, (socket.timeout, TimeoutError)):
                raise InferenceTimeoutError(f"no answer from the local model within {timeout:.0f}s") from exc
            raise ProviderUnavailableError(f"cannot reach Ollama at {self.host}: {exc.reason}") from exc
        except OSError as exc:
            raise ProviderUnavailableError(f"cannot reach Ollama at {self.host}: {exc}") from exc
        try:
            return json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise InvalidModelResponseError("Ollama returned a non-JSON HTTP body") from exc

    # ------------------------------------------------------------------ interface
    def is_available(self) -> bool:
        try:
            self._request("/api/version", timeout=3.0)
            return True
        except LLMError:
            return False

    def version(self) -> Optional[str]:
        try:
            return str(self._request("/api/version", timeout=3.0).get("version"))
        except LLMError:
            return None

    def list_models(self) -> list[ModelInfo]:
        payload = self._request("/api/tags", timeout=10.0)
        models = []
        for m in payload.get("models", []) or []:
            name = str(m.get("name") or m.get("model"))
            if self._cloud_name(name) or m.get("remote_host") or m.get("remote_model"):
                self._remote_models.add(name)
                continue
            details = m.get("details") or {}
            models.append(ModelInfo(name=str(m.get("name") or m.get("model")), size_bytes=m.get("size"),
                                    parameter_size=details.get("parameter_size"),
                                    quantization=details.get("quantization_level"), family=details.get("family")))
        return models

    @staticmethod
    def _cloud_name(model: str) -> bool:
        return bool(re.search(r"(?:^|[:/_-])cloud(?:$|[:/_-])", model, re.IGNORECASE))

    def generate(self, messages: list[dict[str, str]], *, model: str, json_mode: bool = True,
                 options: Optional[dict[str, Any]] = None, timeout: Optional[float] = None) -> str:
        if self._cloud_name(model) or model in self._remote_models:
            raise ModelNotFoundError("Cloud-backed models are not allowed. Install a local model and disable Ollama cloud features.")
        body: dict[str, Any] = {
            "model": model, "messages": messages, "stream": False,
            "options": {"temperature": self.config.temperature, "num_ctx": self.config.num_ctx,
                        "num_predict": self.config.max_output_tokens, **(options or {})},
        }
        if json_mode:
            body["format"] = "json"
        reply = self._request("/api/chat", body, timeout=timeout or float(self.config.inference_timeout_s))
        content = (reply.get("message") or {}).get("content") if isinstance(reply, dict) else None
        if not isinstance(content, str):
            raise InvalidModelResponseError("Ollama reply had no message content")
        return content

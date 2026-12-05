"""Optional llama.cpp provider (llama-cpp-python). Loads a local GGUF file; no network involved.

NOTE: this provider is implemented against the llama-cpp-python API but could not be executed
in the development sandbox (package not installable offline). Treat it as unverified.

TIMEOUT LIMITATION (deliberate and documented): llama-cpp-python runs inference synchronously inside
native code. There is no safe way to interrupt a running completion from Python — killing a worker
thread leaks the model/KV-cache and can crash the process, and spawning a child process per call would
re-load the model each time. Therefore ``inference_timeout_s`` is NOT enforced for this provider
(``enforces_timeout = False``). Runtime is bounded only by ``max_output_tokens`` and ``num_ctx``, and the
orchestrator warns about this in every scan result. Use the Ollama provider if you need hard timeouts.
No network is used by this provider.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any, Optional

from ..core.config import Config
from ..core.exceptions import InvalidModelResponseError, LLMError, ModelNotFoundError, ProviderUnavailableError
from .base import LLMProvider, ModelInfo


class LlamaCppProvider(LLMProvider):
    name = "llama_cpp"
    enforces_timeout = False

    def __init__(self, config: Config):
        self.config = config
        self._llm: Any = None

    def _path(self) -> Path:
        if not self.config.llama_cpp_model_path:
            raise ModelNotFoundError("llama_cpp_model_path is not configured (path to a local .gguf file)")
        p = Path(self.config.llama_cpp_model_path).expanduser()
        if not p.is_file():
            raise ModelNotFoundError(f"GGUF model file not found: {p.name}")
        return p

    def is_available(self) -> bool:
        return importlib.util.find_spec("llama_cpp") is not None

    def list_models(self) -> list[ModelInfo]:
        if not self.is_available():
            raise ProviderUnavailableError("llama-cpp-python is not installed (pip install llama-cpp-python)")
        p = self._path()
        return [ModelInfo(name=p.name, size_bytes=p.stat().st_size)]

    def generate(self, messages: list[dict[str, str]], *, model: str, json_mode: bool = True,
                 options: Optional[dict[str, Any]] = None, timeout: Optional[float] = None) -> str:
        if not self.is_available():
            raise ProviderUnavailableError("llama-cpp-python is not installed (pip install llama-cpp-python)")
        if self._llm is None:
            from llama_cpp import Llama  # type: ignore[import-not-found]
            try:
                self._llm = Llama(model_path=str(self._path()), n_ctx=self.config.num_ctx, verbose=False)
            except ValueError as exc:
                raise LLMError(f"could not load GGUF model: {exc}") from exc
        kwargs: dict[str, Any] = {"messages": messages, "temperature": self.config.temperature,
                                  "max_tokens": self.config.max_output_tokens}
        if json_mode:
            kwargs["response_format"] = {"type": "json_object"}
        out = self._llm.create_chat_completion(**kwargs)
        try:
            return str(out["choices"][0]["message"]["content"])
        except (KeyError, IndexError, TypeError) as exc:
            raise InvalidModelResponseError("llama.cpp returned an unexpected structure") from exc

    def close(self) -> None:
        """Free the loaded model's memory (best effort; safe to call repeatedly)."""
        llm, self._llm = self._llm, None
        if llm is not None and hasattr(llm, "close"):
            llm.close()

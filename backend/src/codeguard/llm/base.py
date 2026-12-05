"""Provider interface so local inference backends are interchangeable."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Optional


@dataclass
class ModelInfo:
    name: str
    size_bytes: Optional[int] = None
    parameter_size: Optional[str] = None
    quantization: Optional[str] = None
    family: Optional[str] = None


class LLMProvider(ABC):
    name: str = "base"
    #: True if ``generate(..., timeout=...)`` really interrupts a slow inference. Providers that cannot
    #: do this safely must set False; the orchestrator then tells the user instead of implying a limit.
    enforces_timeout: bool = True

    def close(self) -> None:
        """Release resources (loaded models, sockets). Default: nothing to release."""

    @abstractmethod
    def is_available(self) -> bool:
        """True if the local inference service can be reached."""

    @abstractmethod
    def list_models(self) -> list[ModelInfo]:
        """Models installed in the local runtime. Raises ProviderUnavailableError."""

    @abstractmethod
    def generate(self, messages: list[dict[str, str]], *, model: str, json_mode: bool = True,
                 options: Optional[dict[str, Any]] = None, timeout: Optional[float] = None) -> str:
        """Run one chat completion and return the assistant text.

        ``timeout`` is honoured only when ``enforces_timeout`` is True.
        Raises ProviderUnavailableError, ModelNotFoundError, InferenceTimeoutError or LLMError.
        """

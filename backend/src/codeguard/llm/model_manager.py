"""Local model management: detection, discovery, selection, health checks and setup guidance.

CodeGuard NEVER downloads models. Every install step is a command the user runs themselves.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Optional

from ..core.config import Config
from ..core.exceptions import (CodeGuardError, ConfigError, LLMError, ModelNotFoundError,
                               ProviderUnavailableError)
from .base import LLMProvider, ModelInfo
from .llama_cpp_provider import LlamaCppProvider
from .ollama_provider import OllamaProvider


def build_provider(config: Config) -> LLMProvider:
    if config.provider == "ollama":
        return OllamaProvider(config)
    if config.provider == "llama_cpp":
        return LlamaCppProvider(config)
    raise ConfigError(f"unknown provider {config.provider!r}")


def find_model(models: list[ModelInfo], name: str) -> Optional[ModelInfo]:
    by_name = {m.name: m for m in models}
    if name in by_name:
        return by_name[name]
    if ":" not in name and f"{name}:latest" in by_name:
        return by_name[f"{name}:latest"]
    return None


@dataclass
class HardwareProfile:
    ram_gb: Optional[float]
    model: str
    num_ctx: int
    chunk_max_lines: int
    note: str


def detect_ram_gb() -> Optional[float]:
    try:
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 1024 ** 3
    except (ValueError, OSError, AttributeError):
        pass
    try:
        if os.name == "nt":
            import ctypes

            class _Mem(ctypes.Structure):
                _fields_ = [("l", ctypes.c_ulong), ("p", ctypes.c_ulong), ("total", ctypes.c_ulonglong)] + \
                           [(f"x{i}", ctypes.c_ulonglong) for i in range(5)]
            m = _Mem()
            m.l = ctypes.sizeof(_Mem)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))  # type: ignore[attr-defined]
            return m.total / 1024 ** 3
        out = subprocess.run(["sysctl", "-n", "hw.memsize"], capture_output=True, text=True, timeout=3, check=False)
        return int(out.stdout.strip()) / 1024 ** 3
    except Exception:  # noqa: BLE001 — hardware probing is best effort
        return None


def recommend_profile(ram_gb: Optional[float]) -> HardwareProfile:
    """Conservative defaults. Memory use depends on quantisation, context size (KV cache) and the
    runtime — parameter count alone does not determine it — so these are starting points, not guarantees."""
    note = ("Memory use depends on quantisation and context size as well as parameter count; "
            "lower num_ctx first if the model fails to load.")
    if ram_gb is None or ram_gb <= 8.5:
        return HardwareProfile(ram_gb, "qwen2.5-coder:3b", 4096, 100, "Lightweight quantised 3B model, small context. " + note)
    if ram_gb < 24:
        return HardwareProfile(ram_gb, "qwen2.5-coder:7b", 4096, 120, "A quantised 7B model should fit; keep the context modest. " + note)
    return HardwareProfile(ram_gb, "qwen2.5-coder:7b", 8192, 200, "Room for a larger context window. " + note)


@dataclass
class RuntimeStatus:
    provider: str
    binary_found: Optional[bool]
    service_running: bool
    version: Optional[str]
    host: str
    models: list[ModelInfo] = field(default_factory=list)
    selected_model: str = ""
    selected_available: bool = False
    problems: list[str] = field(default_factory=list)
    instructions: list[str] = field(default_factory=list)

    @property
    def ready(self) -> bool:
        return self.service_running and self.selected_available


class ModelManager:
    def __init__(self, config: Config, provider: Optional[LLMProvider] = None):
        self.config = config
        self.provider = provider or build_provider(config)

    def status(self, model: Optional[str] = None) -> RuntimeStatus:
        model = model or self.config.model
        if self.config.provider == "llama_cpp":
            return self._llama_status(model)
        assert isinstance(self.provider, OllamaProvider)
        st = RuntimeStatus(provider="ollama", binary_found=shutil.which("ollama") is not None,
                           service_running=False, version=None, host=self.config.ollama_host, selected_model=model)
        st.version = self.provider.version()
        st.service_running = st.version is not None
        if st.service_running:
            try:
                st.models = self.provider.list_models()
            except LLMError as exc:
                st.problems.append(f"Could not list models: {exc}")
            st.selected_available = find_model(st.models, model) is not None
            if not st.selected_available:
                base = model.split(":")[0]
                similar = [m.name for m in st.models if m.name.startswith(base)]
                st.problems.append(f"Model '{model}' is not installed." + (f" Similar installed models: {', '.join(similar)}." if similar else ""))
        else:
            st.problems.append(f"Ollama service is not reachable at {self.config.ollama_host}.")
        st.instructions = self.setup_instructions(st)
        return st

    def _llama_status(self, model: str) -> RuntimeStatus:
        st = RuntimeStatus(provider="llama_cpp", binary_found=None, service_running=self.provider.is_available(),
                           version=None, host="in-process", selected_model=model)
        if not st.service_running:
            st.problems.append("llama-cpp-python is not installed.")
            st.instructions = ["pip install llama-cpp-python   # then set llama_cpp_model_path to a local .gguf file"]
            return st
        try:
            st.models = self.provider.list_models()
            st.selected_available = bool(st.models)
        except CodeGuardError as exc:
            st.problems.append(str(exc))
            st.instructions = ["Set llama_cpp_model_path in .codeguard.toml to a local .gguf model file."]
        return st

    def setup_instructions(self, st: RuntimeStatus) -> list[str]:
        steps: list[str] = []
        if st.provider != "ollama":
            return steps
        if not st.binary_found and not st.service_running:
            steps.append("Install Ollama from https://ollama.com/download (a one-time download you run yourself).")
        if not st.service_running:
            steps.append("Start the local service:  ollama serve")
        if st.service_running and not st.selected_available:
            steps.append(f"Install the model yourself (CodeGuard never downloads models):  ollama pull {st.selected_model}")
        steps.append("Or run without AI:  codeguard scan <path> --no-ai")
        return steps if (st.problems or not st.ready) else []

    def ensure_ready(self, model: Optional[str] = None) -> ModelInfo:
        """Raise a helpful, specific error unless the model can be used right now."""
        model = model or self.config.model
        st = self.status(model)
        hint = " ".join(st.instructions)
        if self.config.provider == "llama_cpp":  # one in-process GGUF file; the 'model' name is not a registry key
            if not st.selected_available:
                raise ProviderUnavailableError(" ".join(st.problems) + " " + hint)
            return st.models[0]
        if not st.service_running:
            raise ProviderUnavailableError(" ".join(st.problems) + " " + hint)
        found = find_model(st.models, model)
        if found is None:
            raise ModelNotFoundError(" ".join(st.problems) + " " + hint)
        return found

"""Configuration: defaults, TOML loading, validation, and the loopback-only guarantee."""
from __future__ import annotations

import ipaddress
import os
import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

from .exceptions import ConfigError, NonLocalEndpointError

DEFAULT_MODEL = "qwen2.5-coder:3b"
CONFIG_FILENAMES = (".codeguard.toml",)
USER_CONFIG = Path.home() / ".config" / "codeguard" / "config.toml"

DEFAULT_EXCLUDE_DIRS = (
    ".git", ".hg", ".svn", ".venv", "venv", "env", "node_modules", "__pycache__", "dist", "build",
    "coverage", ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".idea", ".vscode",
    "site-packages", ".next", "target", ".gradle", ".codeguard-backups",
)


@dataclass
class Config:
    # --- local inference -------------------------------------------------
    provider: str = "ollama"                 # "ollama" | "llama_cpp"
    model: str = DEFAULT_MODEL
    ollama_host: str = "http://127.0.0.1:11434"   # loopback only — this is enforced, there is no opt-out
    llama_cpp_model_path: Optional[str] = None
    num_ctx: int = 4096                      # conservative for 8 GB machines
    max_output_tokens: int = 1024
    temperature: float = 0.0
    inference_timeout_s: int = 300           # CPU inference can be slow
    max_retries: int = 2                     # extra attempts for malformed output only
    max_consecutive_ai_failures: int = 3
    redact_before_inference: bool = True
    # --- scanning --------------------------------------------------------
    chunk_max_lines: int = 120
    chunk_overlap_lines: int = 10
    chunk_max_chars: int = 9000
    max_file_bytes: int = 1_000_000
    max_ai_chunks: int = 300
    max_findings_per_chunk: int = 15
    exclude_dirs: list[str] = field(default_factory=lambda: list(DEFAULT_EXCLUDE_DIRS))
    exclude_globs: list[str] = field(default_factory=list)
    scan_sensitive_files: bool = False
    include_best_effort_languages: bool = True
    use_bandit: bool = True                  # only used if bandit is installed
    # --- output ----------------------------------------------------------
    backup_dir: str = str(Path.home() / ".codeguard" / "backups")

    def validate(self) -> "Config":
        if self.provider not in {"ollama", "llama_cpp"}:
            raise ConfigError(f"unknown provider {self.provider!r} (use 'ollama' or 'llama_cpp')")
        if not self.model or not isinstance(self.model, str):
            raise ConfigError("model must be a non-empty string")
        for name, lo in [("num_ctx", 512), ("max_output_tokens", 64), ("inference_timeout_s", 1),
                         ("chunk_max_lines", 10), ("max_file_bytes", 1024), ("max_ai_chunks", 1),
                         ("max_findings_per_chunk", 1)]:
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < lo:
                raise ConfigError(f"{name} must be an integer >= {lo}")
        if not (0 <= self.chunk_overlap_lines < self.chunk_max_lines):
            raise ConfigError("chunk_overlap_lines must be >= 0 and < chunk_max_lines")
        if not (isinstance(self.max_retries, int) and 0 <= self.max_retries <= 5):
            raise ConfigError("max_retries must be between 0 and 5 (retries are bounded by design)")
        self.assert_local_endpoint()
        return self

    def assert_local_endpoint(self) -> None:
        """Enforce the core guarantee: inference only ever talks to a loopback address.

        There is deliberately NO setting to disable this. Only ``localhost`` or a loopback IP literal
        is accepted; any other host name (including look-alikes such as ``127.0.0.1.example.com`` or
        ``http://127.0.0.1@example.com``) is rejected.
        """
        if self.provider != "ollama":
            return  # llama_cpp runs in-process and opens no sockets
        parsed = urlparse(self.ollama_host)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ConfigError(f"invalid ollama_host: {self.ollama_host!r}")
        if parsed.username or parsed.password:
            raise NonLocalEndpointError("ollama_host must not contain credentials")
        host = parsed.hostname
        if host == "localhost":
            return
        try:
            if ipaddress.ip_address(host).is_loopback:
                return
        except ValueError:
            pass
        raise NonLocalEndpointError(
            f"ollama_host {self.ollama_host!r} is not a loopback address. CodeGuard only talks to a local "
            "inference service on this machine (127.0.0.1, ::1 or localhost) so your code never leaves it. "
            "This restriction cannot be disabled."
        )

    @classmethod
    def load(cls, path: Optional[Path] = None, overrides: Optional[dict[str, Any]] = None) -> "Config":
        cfg = cls()
        sources: list[Path] = []
        if path is not None:
            if not Path(path).is_file():
                raise ConfigError(f"config file not found: {path}")
            sources.append(Path(path))
        else:
            sources.extend(p for p in (USER_CONFIG, *(Path.cwd() / n for n in CONFIG_FILENAMES)) if p.is_file())
        known = {f.name for f in fields(cls)}
        for src in sources:
            try:
                data = tomllib.loads(src.read_text(encoding="utf-8"))
            except (OSError, tomllib.TOMLDecodeError) as exc:
                raise ConfigError(f"cannot read config {src}: {exc}") from exc
            data = data.get("codeguard", data)
            if "allow_non_local_host" in data:
                raise ConfigError(f"'allow_non_local_host' in {src} is no longer supported: CodeGuard only uses "
                                  "loopback inference endpoints and this cannot be overridden. Remove the key.")
            unknown = set(data) - known
            if unknown:
                raise ConfigError(f"unknown config keys in {src}: {', '.join(sorted(unknown))}")
            for key, value in data.items():
                setattr(cfg, key, value)
        env_model = os.environ.get("CODEGUARD_MODEL")
        if env_model:
            cfg.model = env_model
        env_host = os.environ.get("CODEGUARD_OLLAMA_HOST")
        if env_host:
            cfg.ollama_host = env_host
        for key, value in (overrides or {}).items():
            if value is None:
                continue
            if key not in known:
                raise ConfigError(f"unknown config override: {key}")
            setattr(cfg, key, value)
        return cfg.validate()

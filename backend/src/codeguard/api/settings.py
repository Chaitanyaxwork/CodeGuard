"""Launch-time API settings: bind address, authorised scan roots, exact CORS origins. NOT changeable via the API."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable
from urllib.parse import urlparse

from ..core.exceptions import ConfigError
from ..core.pathsafety import vet_user_path

LOOPBACK_HOSTS = {"127.0.0.1": "127.0.0.1", "localhost": "127.0.0.1", "::1": "::1", "[::1]": "::1"}
DEFAULT_PORT = 8765
_LOCAL_NAMES = {"localhost", "127.0.0.1", "::1"}


def validate_bind_host(host: str) -> str:
    """Only approved loopback addresses may ever be bound (0.0.0.0, LAN/public IPs and names are rejected)."""
    canonical = LOOPBACK_HOSTS.get((host or "").strip().lower())
    if canonical is None:
        raise ConfigError(f"refusing to bind the API to {host!r}: only loopback addresses (127.0.0.1, localhost, ::1) are "
                          "allowed. There is no option to expose the API to the network.")
    return canonical


def validate_port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ConfigError(f"invalid port {port!r} (choose 1-65535)")
    return port


def normalize_dev_origin(origin: str) -> str:
    """Accept only an exact http(s)://localhost|127.0.0.1|[::1]:PORT origin (no path, query, credentials or wildcard)."""
    p = urlparse(origin.strip())
    try:
        port = p.port
    except ValueError:
        port = None
    host = (p.hostname or "").lower()
    if (p.scheme not in {"http", "https"} or host not in _LOCAL_NAMES or port is None or p.username or p.password
            or p.path not in ("", "/") or p.query or p.fragment or "*" in origin):
        raise ConfigError(f"invalid frontend development origin {origin!r}: use an exact origin such as http://localhost:5173 "
                          "(loopback host with an explicit port; no wildcards or paths).")
    shown = f"[{host}]" if ":" in host else host
    return f"{p.scheme}://{shown}:{port}"


def resolve_allow_roots(roots: Iterable["os.PathLike[str] | str"]) -> tuple[Path, ...]:
    """Authorised scan roots: real directories, no symlinks, never the filesystem root itself."""
    out: list[Path] = []
    for r in roots:
        v = vet_user_path(r)
        if v.link is not None:
            raise ConfigError(f"allowed root {os.fspath(r)!r} passes through a symlink ('{v.link}'); use the real path")
        if not v.ok or v.path is None or not v.path.is_dir():
            raise ConfigError(f"allowed root {os.fspath(r)!r} is not an existing directory")
        if v.path == Path(v.path.anchor):
            raise ConfigError("the filesystem root cannot be an allowed scan root")
        out.append(v.path)
    if not out:
        raise ConfigError("at least one allowed scan root is required")
    return tuple(out)


@dataclass
class ApiSettings:
    host: str = "127.0.0.1"
    port: int = DEFAULT_PORT
    allow_roots: tuple[Path, ...] = ()
    dev_origins: tuple[str, ...] = ()
    data_dir: Path = field(default_factory=lambda: Path.home() / ".codeguard")
    frontend_dir: "Path | None" = None
    token_ttl_s: int = 1800
    max_body_bytes: int = 1_000_000
    max_queued_scans: int = 20
    keep_results_in_memory: int = 20
    plan_ttl_s: int = 900

    def __post_init__(self) -> None:
        self.host = validate_bind_host(self.host)
        self.port = validate_port(self.port)
        self.dev_origins = tuple(dict.fromkeys(normalize_dev_origin(o) for o in self.dev_origins))
        if not self.allow_roots:
            self.allow_roots = resolve_allow_roots([Path.home()])
        if not 30 <= self.token_ttl_s <= 86400:
            raise ConfigError("token_ttl_s must be between 30 and 86400 seconds")

    @property
    def db_path(self) -> Path:
        return self.data_dir / "codeguard.db"

    def allowed_hosts(self) -> frozenset[str]:
        """Host-header values accepted (DNS-rebinding defence): loopback names with OUR port only."""
        return frozenset({f"127.0.0.1:{self.port}", f"localhost:{self.port}", f"[::1]:{self.port}"})

    def allowed_origins(self) -> frozenset[str]:
        """Exact origins allowed to call the API: the served origin(s) plus explicitly configured dev origins."""
        same = {f"http://127.0.0.1:{self.port}", f"http://localhost:{self.port}", f"http://[::1]:{self.port}"}
        return frozenset(same | set(self.dev_origins))

    def path_allowed(self, real_path: Path) -> bool:
        return any(real_path == r or real_path.is_relative_to(r) for r in self.allow_roots)

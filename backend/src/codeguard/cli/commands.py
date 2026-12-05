"""CLI business logic with no Typer/Rich dependency, so it is unit-testable and reusable."""
from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional, Sequence

from ..core.config import Config
from ..core.exceptions import CodeGuardError, ConfigError
from ..core.models import ScanResult, Severity
from ..core.orchestrator import Orchestrator, ProgressCallback, ScanRequest
from ..llm.model_manager import ModelManager, RuntimeStatus, detect_ram_gb, recommend_profile
from ..reporting.formatter import meets_threshold

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR, EXIT_AI_REQUIRED = 0, 1, 2, 3


@dataclass
class Check:
    name: str
    status: str  # "ok" | "warn" | "fail"
    detail: str
    hint: str = ""


def build_config(config_path: Optional[Path] = None, **overrides: object) -> Config:
    return Config.load(config_path, {k: v for k, v in overrides.items() if v is not None})


def run_scan(paths: Sequence[Path], *, diff: bool = False, staged: bool = False, base: Optional[str] = None,
             model: Optional[str] = None, no_ai: bool = False, config: Optional[Config] = None,
             config_path: Optional[Path] = None, progress: Optional[ProgressCallback] = None) -> tuple[ScanResult, Orchestrator]:
    if diff and staged:
        raise ConfigError("use either --diff or --staged, not both")
    if base and not diff:
        raise ConfigError("--base only applies to --diff")
    cfg = config or build_config(config_path)
    mode = "staged" if staged else "diff" if diff else "path"
    orch = Orchestrator(cfg, progress=progress)
    req = ScanRequest(targets=list(paths) or [Path(".")], mode=mode, base=base, use_ai=not no_ai, model=model)
    return orch.scan(req), orch


def parse_severity(value: str) -> Severity:
    try:
        return Severity(value.strip().upper())
    except ValueError:
        raise ConfigError(f"invalid severity {value!r} (choose: {', '.join(s.value for s in Severity)})") from None


def exit_code_for(result: ScanResult, fail_on: Optional[str] = None, require_ai: bool = False) -> int:
    if require_ai and not result.ai.available:
        return EXIT_AI_REQUIRED
    if fail_on and meets_threshold(result, parse_severity(fail_on)):
        return EXIT_FINDINGS
    return EXIT_OK


def models_status(config: Config) -> RuntimeStatus:
    return ModelManager(config).status()


def _writable(path: Path) -> bool:
    probe = path
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    return probe.is_dir() and os.access(probe, os.W_OK)


def doctor(config_path: Optional[Path] = None) -> list[Check]:
    checks: list[Check] = []
    v = sys.version_info
    checks.append(Check("Python", "ok" if v >= (3, 11) else "fail", f"{v.major}.{v.minor}.{v.micro}",
                        "" if v >= (3, 11) else "CodeGuard needs Python 3.11 or newer."))
    try:
        cfg = build_config(config_path)
        checks.append(Check("Configuration", "ok", f"valid (provider={cfg.provider}, model={cfg.model})"))
        checks.append(Check("Local-only endpoint", "ok", f"{cfg.ollama_host if cfg.provider == 'ollama' else 'in-process llama.cpp'} "
                            "(loopback only; no cloud inference)"))
    except CodeGuardError as exc:
        checks.append(Check("Configuration", "fail", str(exc), "Fix .codeguard.toml or ~/.config/codeguard/config.toml"))
        cfg = None
    for mod, label, required, hint in [("typer", "typer (CLI)", True, "pip install typer"),
                                       ("rich", "rich (terminal output)", True, "pip install rich"),
                                       ("streamlit", "streamlit (dashboard)", False, "pip install 'codeguard[dashboard]'"),
                                       ("fastapi", "fastapi (web API)", False, "pip install 'codeguard[api]'"),
                                       ("uvicorn", "uvicorn (web API server)", False, "pip install 'codeguard[api]'"),
                                       ("pydantic", "pydantic (web API schemas)", False, "pip install 'codeguard[api]'"),
                                       ("bandit", "bandit (extra Python rules)", False, "pip install bandit  (optional)"),
                                       ("llama_cpp", "llama-cpp-python (alt. backend)", False, "pip install llama-cpp-python  (optional)")]:
        found = importlib.util.find_spec(mod) is not None
        checks.append(Check(label, "ok" if found else ("fail" if required else "warn"),
                            "installed" if found else "not installed", "" if found else hint))
    from ..core.pathsafety import DESCRIPTOR_ANCHORED, safety_mode
    checks.append(Check("Filesystem safety mode", "ok" if DESCRIPTOR_ANCHORED else "warn", safety_mode(),
                        "" if DESCRIPTOR_ANCHORED else "Symlink-swap races cannot be fully excluded on this platform."))
    try:  # catches broken installs where the dashboard files were not packaged
        from ..dashboard import app_file
        with app_file() as app_path:
            present = app_path.is_file()
    except Exception:  # noqa: BLE001 — a diagnostic must report, never crash
        present = False
    checks.append(Check("Dashboard app (packaged)", "ok" if present else "fail",
                        "found in this installation" if present else "missing from this installation",
                        "" if present else "Reinstall CodeGuard (the wheel must include codeguard/dashboard/app.py)."))
    git = shutil.which("git")
    checks.append(Check("git", "ok" if git else "warn", git or "not found", "" if git else "Needed only for --diff / --staged."))
    if cfg is not None:
        status = ModelManager(cfg).status()
        if status.provider == "ollama":
            checks.append(Check("Ollama binary", "ok" if status.binary_found else "warn",
                                "found on PATH" if status.binary_found else "not found on PATH",
                                "" if status.binary_found else "Install from https://ollama.com/download"))
            checks.append(Check("Ollama service", "ok" if status.service_running else "fail",
                                f"v{status.version} at {status.host}" if status.service_running else f"not reachable at {status.host}",
                                "" if status.service_running else "Run: ollama serve   (or scan with --no-ai)"))
        if status.service_running:
            names = ", ".join(m.name for m in status.models) or "none installed"
            checks.append(Check("Installed models", "ok" if status.models else "warn", names))
            checks.append(Check(f"Model '{status.selected_model}'", "ok" if status.selected_available else "fail",
                                "available" if status.selected_available else "not installed",
                                "" if status.selected_available else f"Run yourself: ollama pull {status.selected_model}"))
        prof = recommend_profile(detect_ram_gb())
        checks.append(Check("Hardware profile", "ok", f"RAM ≈ {prof.ram_gb:.1f} GB → suggested {prof.model}, num_ctx {prof.num_ctx}"
                            if prof.ram_gb else f"RAM unknown → suggested {prof.model}", prof.note))
        for label, path in (("Report directory (cwd)", Path.cwd()), ("Backup directory", Path(cfg.backup_dir).expanduser())):
            ok = _writable(path)
            checks.append(Check(label, "ok" if ok else "fail", f"{path} is writable" if ok else f"{path} is not writable",
                                "" if ok else "Choose a writable location (backup_dir in config / --output)."))
    return checks


# ---------------------------------------------------------------------------------------- dashboard
#: The ONLY accepted dashboard addresses (value = canonical form passed to Streamlit). The dashboard has no
#: user authentication, so anything reachable from a network — 0.0.0.0, '::', LAN/public IPs, host names,
#: other 127.x addresses — is refused, not merely warned about.
APPROVED_DASHBOARD_HOSTS = {"127.0.0.1": "127.0.0.1", "localhost": "127.0.0.1", "::1": "::1", "[::1]": "::1"}


def validate_dashboard_host(host: str) -> str:
    canonical = APPROVED_DASHBOARD_HOSTS.get((host or "").strip().lower())
    if canonical is None:
        raise ConfigError(
            f"refusing to bind the dashboard to {host!r}: it has no authentication, so it may only listen on a loopback "
            "address (127.0.0.1, localhost or ::1). There is no option to expose it to the network.")
    return canonical


def validate_port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ConfigError(f"invalid port {port!r} (choose 1-65535)")
    return port


def dashboard_command(host: str, port: int, app_path: Path) -> list[str]:
    """Exact Streamlit command line. Validation happens here too, so no caller can skip it."""
    return [sys.executable, "-m", "streamlit", "run", str(app_path),
            "--server.address", validate_dashboard_host(host), "--server.port", str(validate_port(port)),
            "--server.headless", "false",
            "--server.enableXsrfProtection", "true",     # keep CSRF protection on
            "--browser.gatherUsageStats", "false",       # no telemetry
            "--theme.primaryColor", "#2563eb"]


def dashboard_env(base: Optional[dict] = None) -> dict:
    env = dict(os.environ if base is None else base)
    env.pop("STREAMLIT_SERVER_ADDRESS", None)            # the explicit flag above is authoritative
    env["STREAMLIT_BROWSER_GATHER_USAGE_STATS"] = "false"
    env["CODEGUARD_DASHBOARD"] = "1"                     # tells the app it was started by the validated launcher
    return env


def launch_dashboard(host: str = "127.0.0.1", port: int = 8501, *, runner: Optional[Callable[..., int]] = None,
                     streamlit_available: Optional[bool] = None) -> int:
    """Validate, locate the PACKAGED app, and start Streamlit. Raises before launching on any bad input."""
    canonical = validate_dashboard_host(host)
    validate_port(port)
    available = importlib.util.find_spec("streamlit") is not None if streamlit_available is None else streamlit_available
    if not available:
        raise CodeGuardError("streamlit is not installed. Run: pip install 'codeguard[dashboard]'")
    from ..dashboard import app_file
    with app_file() as path:
        if not path.is_file():
            raise CodeGuardError("the packaged dashboard application is missing from this installation")
        return (runner or subprocess.call)(dashboard_command(canonical, port, path), env=dashboard_env())


# ---------------------------------------------------------------------------------------- API server
DEV_ORIGINS_VITE = ("http://localhost:5173", "http://127.0.0.1:5173")


def launch_server(host: str = "127.0.0.1", port: int = 8765, allow_roots: Sequence[Path] = (), dev_origins: Sequence[str] = (),
                  dev: bool = False, frontend_dir: Optional[Path] = None, data_dir: Optional[Path] = None, *,
                  base_config: Optional[Config] = None, runner: Optional[Callable[..., None]] = None,
                  deps_available: Optional[bool] = None) -> int:
    """Validate EVERYTHING first (loopback host, port, authorised roots, exact dev origins, frontend dir) and only then
    start the API. Raises before binding anything on any invalid input; there is no way to expose the API to the network."""
    from ..api.settings import ApiSettings, resolve_allow_roots
    from ..core.pathsafety import vet_user_path

    roots = resolve_allow_roots(list(allow_roots) or [Path.home()])
    fdir: Optional[Path] = None
    if frontend_dir is not None:
        v = vet_user_path(frontend_dir)
        if v.link is not None or not v.ok or v.path is None or not (v.path / "index.html").is_file():
            raise ConfigError(f"--frontend-dir {os.fspath(frontend_dir)!r} must be a real directory (no symlinks) containing index.html")
        fdir = v.path
    kwargs: dict = {"host": host, "port": port, "allow_roots": roots, "frontend_dir": fdir,
                    "dev_origins": tuple([*dev_origins, *(DEV_ORIGINS_VITE if dev else ())])}
    if data_dir is not None:
        kwargs["data_dir"] = Path(data_dir).expanduser()
    settings = ApiSettings(**kwargs)  # validates host, port and every origin
    ok = deps_available if deps_available is not None else all(importlib.util.find_spec(m) is not None for m in ("fastapi", "uvicorn", "pydantic"))
    if not ok:
        raise CodeGuardError("The API server needs FastAPI, uvicorn and Pydantic. Install them with: pip install 'codeguard[api]'")
    shown = f"[{settings.host}]" if ":" in settings.host else settings.host
    sys.stderr.write(f"CodeGuard API listening on http://{shown}:{settings.port} (loopback only)\n"
                     f"  scan roots: {', '.join(str(r) for r in settings.allow_roots)}\n"
                     f"  frontend origins allowed: {', '.join(sorted(settings.dev_origins)) or 'none (same-origin only)'}\n"
                     "  press Ctrl+C to stop\n")
    if runner is None:
        from ..api.server import run_server
        runner = run_server
    runner(settings, base_config)
    return 0

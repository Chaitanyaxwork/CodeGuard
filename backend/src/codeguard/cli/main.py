"""Typer application. Heavy imports happen inside build_app() so a missing dependency yields a
friendly message instead of a traceback.

NOTE: do NOT add ``from __future__ import annotations`` here. Typer resolves parameter annotations
with ``typing.get_type_hints`` against this module's globals, so every annotation symbol must be a
real module-level name (``Optional``/``List``/``Path`` are standard library, so importing them
eagerly costs nothing) and annotations must not be quoted strings that mention lazily imported names.
"""
import sys
from pathlib import Path
from typing import List, Optional


def main() -> None:
    try:
        import rich  # noqa: F401
        import typer  # noqa: F401
    except ImportError as exc:
        sys.stderr.write(
            f"CodeGuard needs its CLI dependencies ({exc.name} is missing).\n"
            "Install them with:  pip install -e .      (or: pip install -r requirements.txt)\n"
            "Core scanning needs no network access after installation.\n")
        raise SystemExit(2) from None
    build_app()()


def build_app():  # type: ignore[no-untyped-def]
    import json
    import shlex
    import subprocess
    from importlib import metadata

    import typer
    from rich.console import Console
    from rich.markup import escape
    from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn

    from .. import __version__
    from ..core.exceptions import CodeGuardError, PatchError
    from ..core.models import Finding
    from ..core.patching import apply_fix, plan_fix
    from ..reporting import FORMATS, export, write_report
    from . import commands, render

    out = Console(highlight=False)
    err = Console(stderr=True, highlight=False)
    app = typer.Typer(add_completion=False, no_args_is_help=True,
                      help="CodeGuard — local AI code review & security linter. Your code never leaves this machine.")
    models_app = typer.Typer(no_args_is_help=True, help="Inspect the local model runtime.")
    app.add_typer(models_app, name="models")

    def fail(exc: Exception, code: int = commands.EXIT_ERROR) -> typer.Exit:
        err.print(f"[red]Error:[/red] {escape(str(exc))}")  # messages may contain [brackets]; never treat as markup
        return typer.Exit(code)

    def _show_version(value: bool) -> None:
        # Runs while arguments are parsed (eager), i.e. BEFORE click demands a sub-command.
        if value:
            try:
                installed = metadata.version("codeguard")
            except metadata.PackageNotFoundError:  # running from a source checkout
                installed = __version__
            typer.echo(f"codeguard {installed}")
            raise typer.Exit()

    @app.callback()
    def _root(version: Optional[bool] = typer.Option(None, "--version", callback=_show_version, is_eager=True,
                                                      help="Show the version and exit.")) -> None:
        """CodeGuard — local AI code review & security linter."""

    @app.command()
    def scan(
        paths: Optional[List[Path]] = typer.Argument(None, help="Files or directories to scan (default: current directory)."),
        diff: bool = typer.Option(False, "--diff", help="Scan only unstaged git changes."),
        staged: bool = typer.Option(False, "--staged", help="Scan only staged git changes."),
        base: Optional[str] = typer.Option(None, "--base", help="With --diff: compare against this git ref."),
        model: Optional[str] = typer.Option(None, "--model", "-m", help="Local model name (e.g. qwen2.5-coder:3b)."),
        no_ai: bool = typer.Option(False, "--no-ai", help="Static analysis only; the LLM is not contacted."),
        fmt: str = typer.Option("terminal", "--format", "-f", help="terminal | json | markdown | sarif"),
        output: Optional[Path] = typer.Option(None, "--output", "-o", help="Write the report to this file."),
        fail_on: Optional[str] = typer.Option(None, "--fail-on", help="Exit 1 if any finding is at least this severity."),
        require_ai: bool = typer.Option(False, "--require-ai", help="Exit 3 if AI analysis could not run."),
        config_file: Optional[Path] = typer.Option(None, "--config", help="Path to a config TOML file."),
    ) -> None:
        """Scan files, a directory, or git changes. Read-only: your files are never modified."""
        if fmt != "terminal" and fmt not in FORMATS:
            raise fail(CodeGuardError(f"unknown format {fmt!r} (terminal, {', '.join(FORMATS)})"))
        try:
            with Progress(SpinnerColumn(), TextColumn("[bold]{task.fields[stage]}[/bold]"), BarColumn(),
                          TextColumn("{task.completed}/{task.total}"), TextColumn("{task.description}"),
                          console=err, transient=True) as prog:
                task = prog.add_task("starting…", total=1, stage="scan")

                def on_progress(stage: str, cur: int, total: int, msg: str) -> None:
                    prog.update(task, completed=cur, total=max(total, 1), description=msg[:60], stage=stage)

                result, _ = commands.run_scan(paths or [], diff=diff, staged=staged, base=base, model=model,
                                              no_ai=no_ai, config_path=config_file, progress=on_progress)
            if output is not None:
                path = write_report(result, "json" if fmt == "terminal" else fmt, output)
                err.print(f"Report written to {path}")
                if fmt == "terminal":
                    render.print_result(result, out)
            elif fmt == "terminal":
                render.print_result(result, out)
            else:
                typer.echo(export(result, fmt))  # click.echo copes with consoles that cannot encode Unicode
            raise typer.Exit(commands.exit_code_for(result, fail_on, require_ai))
        except CodeGuardError as exc:
            raise fail(exc)

    @models_app.command("list")
    def models_list(config_file: Optional[Path] = typer.Option(None, "--config")) -> None:
        """List models installed in the local runtime."""
        try:
            render.print_models(commands.models_status(commands.build_config(config_file)), out, list_only=True)
        except CodeGuardError as exc:
            raise fail(exc)

    @models_app.command("status")
    def models_status(model: Optional[str] = typer.Option(None, "--model", "-m"),
                      config_file: Optional[Path] = typer.Option(None, "--config")) -> None:
        """Show runtime health and whether the selected model is installed."""
        try:
            cfg = commands.build_config(config_file, model=model)
            st = commands.models_status(cfg)
            render.print_models(st, out)
            raise typer.Exit(0 if st.ready else 1)
        except CodeGuardError as exc:
            raise fail(exc)

    @app.command()
    def doctor(config_file: Optional[Path] = typer.Option(None, "--config")) -> None:
        """Check the environment: Python, dependencies, Ollama, model, writable directories."""
        checks = commands.doctor(config_file)
        render.print_checks(checks, out)
        raise typer.Exit(1 if any(c.status == "fail" for c in checks) else 0)

    @app.command()
    def apply(report: Path = typer.Argument(..., help="A JSON report produced by 'scan --format json'."),
              finding_id: str = typer.Argument(..., help="ID of the finding whose suggested patch to apply."),
              root: Path = typer.Option(Path("."), "--root", help="Project root the report was generated for."),
              yes: bool = typer.Option(False, "--yes", help="Skip the interactive confirmation (explicit consent)."),
              verify_cmd: Optional[str] = typer.Option(None, "--verify-cmd", help="Command to run after patching, e.g. 'pytest -q'."),
              config_file: Optional[Path] = typer.Option(None, "--config")) -> None:
        """Apply ONE suggested patch — only after showing the diff and getting your confirmation."""
        try:
            cfg = commands.build_config(config_file)
            data = json.loads(Path(report).read_text(encoding="utf-8"))
            match = next((f for f in data.get("findings", []) if f.get("id") == finding_id), None)
            if match is None:
                raise PatchError(f"finding {finding_id} not found in report")
            plan = plan_fix(Finding.from_dict(match), root.resolve())
            out.print(f"[bold]Proposed change to {plan.rel_path}[/bold]")
            out.print(plan.diff or "(no textual change)", markup=False)

            def confirm(_diff: str) -> bool:
                return True if yes else typer.confirm(f"Apply this change to {plan.rel_path}? A backup will be created", default=False)

            res = apply_fix(plan, confirm=confirm, backup_root=Path(cfg.backup_dir),
                            verify_cmd=shlex.split(verify_cmd) if verify_cmd else None, verify_cwd=root.resolve())
            if res.applied:
                out.print(f"[green]Applied.[/green] Backup: {res.backup_path}  ({res.verification})")
            else:
                out.print(f"[yellow]No changes made:[/yellow] {res.verification}")
                raise typer.Exit(1)
        except (OSError, json.JSONDecodeError) as exc:
            raise fail(exc)
        except CodeGuardError as exc:
            raise fail(exc)

    @app.command()
    def dashboard(port: int = typer.Option(8501, "--port", min=1, max=65535, help="Port to listen on."),
                  host: str = typer.Option("127.0.0.1", "--host",
                                           help="Loopback address only: 127.0.0.1, localhost or ::1. Anything else is rejected.")) -> None:
        """Launch the local Streamlit dashboard (loopback only, telemetry off, XSRF protection on)."""
        try:
            raise typer.Exit(commands.launch_dashboard(host, port))
        except CodeGuardError as exc:
            raise fail(exc)

    @app.command()
    def serve(host: str = typer.Option("127.0.0.1", "--host", help="Loopback address only: 127.0.0.1, localhost or ::1."),
              port: int = typer.Option(8765, "--port", min=1, max=65535, help="Port for the local API."),
              allow_root: Optional[List[Path]] = typer.Option(None, "--allow-root", help="Directory the API may scan (repeatable). Default: your home directory."),
              dev_origin: Optional[List[str]] = typer.Option(None, "--dev-origin", help="Exact frontend dev origin to allow, e.g. http://localhost:5173 (repeatable)."),
              dev: bool = typer.Option(False, "--dev", help="Allow the default Vite dev origins (http://localhost:5173 and http://127.0.0.1:5173)."),
              frontend_dir: Optional[Path] = typer.Option(None, "--frontend-dir", help="Built frontend (directory containing index.html) to serve at /."),
              data_dir: Optional[Path] = typer.Option(None, "--data-dir", help="Where the local history database is kept (default ~/.codeguard)."),
              config_file: Optional[Path] = typer.Option(None, "--config")) -> None:
        """Start the local REST API for the web frontend (loopback only; no authentication needed from you, no cloud)."""
        try:
            cfg = commands.build_config(config_file)
            raise typer.Exit(commands.launch_server(host, port, allow_root or [], dev_origin or [], dev, frontend_dir, data_dir, base_config=cfg))
        except CodeGuardError as exc:
            raise fail(exc)

    return app

"""Terminal rendering with Rich (falls back to plain text). All scanned text is markup-escaped."""
from __future__ import annotations

from typing import Optional

from ..core.models import SEVERITY_ORDER, ScanResult
from ..llm.model_manager import RuntimeStatus
from ..reporting.formatter import SEVERITY_COLORS, _ai_line, render_text, skipped_summary
from .commands import Check


def print_result(result: ScanResult, console: Optional[object] = None, max_findings: int = 100) -> None:
    try:
        from rich.console import Console
        from rich.markup import escape
        from rich.panel import Panel
        from rich.table import Table
    except ImportError:  # pragma: no cover - plain fallback
        print(render_text(result))
        return
    from ..core.redaction import redact
    con = console or Console(highlight=False)
    counts = result.counts()
    summary = "  ".join(f"[{SEVERITY_COLORS[s.value]}] {s.value} {counts[s.value]} [/]" for s in SEVERITY_ORDER)
    con.print(Panel.fit(f"{summary}\nFiles scanned: {len(result.files)}   skipped: {len(result.skipped)}   "
                        f"findings: {len(result.findings)}   duplicates merged: {result.duplicates_removed}\n"
                        f"AI: {escape(_ai_line(result))}", title=f"CodeGuard · {escape(result.root_name)} ({result.mode})"))
    for w in result.warnings:
        con.print(f"[yellow]⚠ {escape(redact(w))}[/yellow]")
    if result.findings:
        table = Table(show_lines=False, header_style="bold")
        for col in ("Severity", "Location", "Finding", "Source", "Conf."):
            table.add_column(col, overflow="fold")
        for f in result.findings[:max_findings]:
            loc = f"{f.file_path}:{f.start_line}" + (f"-{f.end_line}" if f.end_line != f.start_line else "")
            src = "AI (unverified)" if f.is_ai_assessment else f"static {f.rule_id or ''}".strip()
            table.add_row(f"[{SEVERITY_COLORS[f.severity.value]}]{f.severity.value}[/]", escape(loc),
                          escape(redact(f.title)), escape(src), f"{f.confidence:.2f}")
        con.print(table)
        if len(result.findings) > max_findings:
            con.print(f"[dim]… {len(result.findings) - max_findings} more. Use --format json|markdown|sarif for the full list.[/dim]")
    else:
        con.print("[green]No findings within the analysed scope.[/green] [dim](Not a guarantee the code is secure.)[/dim]")
    for reason, n, ex in skipped_summary(result):
        con.print(f"[dim]Skipped {n}: {escape(reason)} — e.g. {escape(', '.join(ex[:3]))}[/dim]")


def print_checks(checks: list[Check], console: Optional[object] = None) -> None:
    from rich.console import Console
    from rich.markup import escape
    from rich.table import Table
    con = console or Console(highlight=False)
    table = Table(header_style="bold")
    for col in ("", "Check", "Result", "What to do"):
        table.add_column(col, overflow="fold")
    icons = {"ok": "[green]✔[/green]", "warn": "[yellow]![/yellow]", "fail": "[red]✘[/red]"}
    for c in checks:
        table.add_row(icons[c.status], escape(c.name), escape(c.detail), escape(c.hint))
    con.print(table)


def print_models(status: RuntimeStatus, console: Optional[object] = None, list_only: bool = False) -> None:
    from rich.console import Console
    from rich.markup import escape
    from rich.table import Table
    con = console or Console(highlight=False)
    if not list_only:
        con.print(f"Provider: [bold]{status.provider}[/bold]   host: {escape(status.host)}   "
                  f"service: {'[green]running[/green]' if status.service_running else '[red]not reachable[/red]'}"
                  f"{'  v' + escape(status.version) if status.version else ''}")
        con.print(f"Selected model: [bold]{escape(status.selected_model)}[/bold] → "
                  f"{'[green]installed[/green]' if status.selected_available else '[red]not installed[/red]'}")
    if status.models:
        table = Table(header_style="bold")
        for col in ("Model", "Parameters", "Quantization", "Size"):
            table.add_column(col)
        for m in status.models:
            size = f"{m.size_bytes / 1024 ** 3:.1f} GB" if m.size_bytes else "?"
            table.add_row(escape(m.name) + (" ←" if m.name == status.selected_model else ""), escape(m.parameter_size or "?"),
                          escape(m.quantization or "?"), size)
        con.print(table)
    elif status.service_running:
        con.print("[yellow]No models installed.[/yellow]")
    for p in status.problems:
        con.print(f"[red]{escape(p)}[/red]")
    for i in status.instructions:
        con.print(f"  → {escape(i)}")

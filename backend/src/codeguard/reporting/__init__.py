"""Report export. All formats redact secrets and use scan-root-relative paths."""
from __future__ import annotations

import os
import tempfile
from pathlib import Path

from ..core.exceptions import CodeGuardError
from ..core.models import ScanResult
from .json_report import to_json
from .markdown_report import to_markdown
from .sarif_report import to_sarif

FORMATS = {"json": (to_json, ".json", "application/json"),
           "markdown": (to_markdown, ".md", "text/markdown"),
           "sarif": (to_sarif, ".sarif", "application/sarif+json")}


def export(result: ScanResult, fmt: str) -> str:
    try:
        return FORMATS[fmt][0](result)
    except KeyError:
        raise CodeGuardError(f"unknown report format {fmt!r} (choose: terminal, {', '.join(FORMATS)})") from None


def write_report(result: ScanResult, fmt: str, path: Path) -> Path:
    """Write a report that ALWAYS ends with mode 0600 (reports contain code excerpts).

    The data goes to an exclusively-created 0600 temp file in the destination directory which then
    atomically replaces the target. Consequences: an existing 0644 report is replaced by a 0600 one (a
    plain O_CREAT|O_TRUNC open would keep the old mode); a symlink planted at the destination is refused
    and can never redirect the write; a failed write never leaves a half-written report.
    """
    text = export(result, fmt)  # format errors surface before anything touches the disk
    path = Path(path).expanduser()
    tmp_name = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.is_symlink():
            raise CodeGuardError(f"refusing to write the report through a symlink: {path.name}")
        if path.is_dir():
            raise CodeGuardError(f"report path is a directory: {path}")
        fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")  # O_EXCL, 0600
        with os.fdopen(fd, "wb") as fh:
            if hasattr(os, "fchmod"):
                os.fchmod(fh.fileno(), 0o600)
            fh.write(text.encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
        tmp_name = None
    except OSError as exc:
        raise CodeGuardError(f"cannot write report to {path}: {exc.strerror or exc}") from exc
    finally:
        if tmp_name is not None:
            Path(tmp_name).unlink(missing_ok=True)
    return path

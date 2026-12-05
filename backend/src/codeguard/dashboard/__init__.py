"""Packaged Streamlit dashboard.

The application lives in ``codeguard/dashboard/app.py`` so it ships inside the wheel. Importing this
package never imports Streamlit (it stays an optional dependency); ``app_file()`` only locates the file.
"""
from __future__ import annotations

from contextlib import contextmanager
from importlib import resources
from pathlib import Path
from typing import Iterator


@contextmanager
def app_file() -> Iterator[Path]:
    """Yield the real filesystem path of the packaged ``app.py`` (works for wheels and editable installs)."""
    with resources.as_file(resources.files(__package__).joinpath("app.py")) as path:
        yield Path(path)

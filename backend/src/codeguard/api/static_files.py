"""Serving the built React frontend: a symlink-safe, traversal-proof file resolver (stdlib only)."""
from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Optional

from ..core.pathsafety import link_in_components

LANDING_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>CodeGuard local API</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:42rem;margin:4rem auto;padding:0 1rem;color:#111}code{background:#eee;padding:.1em .35em;border-radius:4px}</style></head>
<body><h1>CodeGuard local API</h1>
<p>The backend is running on this machine only. No frontend build is installed, so this is the API-only landing page.</p>
<ul><li>Health: <code>/api/v1/health</code></li><li>OpenAPI schema: <code>/api/v1/openapi.json</code></li></ul>
<p>To serve the dashboard from here, build the frontend and start the backend with <code>codeguard serve --frontend-dir /path/to/dist</code>.</p>
</body></html>"""


def default_frontend_dir() -> Optional[Path]:
    """The frontend bundled inside the package (src/codeguard/api/static), if one was installed."""
    packaged = Path(__file__).resolve().parent / "static"
    return packaged if (packaged / "index.html").is_file() else None


def resolve_static(root: Path, url_path: str) -> Optional[Path]:
    """Map a URL path to a REGULAR file below ``root``; None for anything else.

    Refuses: empty paths, '.'/'..'/empty segments, backslashes, NUL, symlinks in any component (including the
    file itself), and non-regular files. The result is always inside ``root``.
    """
    rel = url_path.lstrip("/")
    if not rel or "\x00" in rel or "\\" in rel or any(seg in ("", ".", "..") for seg in rel.split("/")):
        return None
    candidate = Path(root).joinpath(*rel.split("/"))
    if link_in_components(Path(root), candidate) is not None:
        return None
    try:
        st = os.lstat(candidate)
    except OSError:
        return None
    return candidate if stat.S_ISREG(st.st_mode) else None


def cache_control_for(url_path: str) -> str:
    """Vite fingerprints files under /assets, so those may be cached forever; the HTML shell must always revalidate."""
    return "public, max-age=31536000, immutable" if url_path.lstrip("/").startswith("assets/") else "no-cache"

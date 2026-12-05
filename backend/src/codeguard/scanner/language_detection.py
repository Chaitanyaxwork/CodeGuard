"""Map files to languages and an honest level of analysis support."""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


@dataclass(frozen=True)
class Language:
    name: str
    support: str  # "ast" (parsed), "pattern" (regex rules), "best-effort" (generic rules + AI only)


_PY = Language("python", "ast")
_EXT: dict[str, Language] = {
    ".py": _PY, ".pyi": _PY,
    **{e: Language("javascript", "pattern") for e in (".js", ".mjs", ".cjs", ".jsx")},
    **{e: Language("typescript", "pattern") for e in (".ts", ".tsx", ".mts", ".cts")},
    ".java": Language("java", "pattern"),
    ".c": Language("c", "pattern"), ".h": Language("c", "pattern"),
    **{e: Language("cpp", "pattern") for e in (".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx", ".c++")},
    ".go": Language("go", "best-effort"), ".rb": Language("ruby", "best-effort"),
    ".php": Language("php", "best-effort"), ".rs": Language("rust", "best-effort"),
    ".cs": Language("csharp", "best-effort"), ".kt": Language("kotlin", "best-effort"),
    ".swift": Language("swift", "best-effort"), ".sh": Language("shell", "best-effort"),
    ".bash": Language("shell", "best-effort"), ".sql": Language("sql", "best-effort"),
    ".scala": Language("scala", "best-effort"),
}
_SHEBANG = re.compile(r"^#!\s*(?:/usr/bin/env\s+)?(?:\S*/)?(python[\d.]*|node|bash|sh|ruby|php)\b")
_SHEBANG_MAP = {
    "node": Language("javascript", "pattern"), "bash": Language("shell", "best-effort"),
    "sh": Language("shell", "best-effort"), "ruby": Language("ruby", "best-effort"),
    "php": Language("php", "best-effort"),
}


def detect_language(path: Path, first_line: str = "") -> Optional[Language]:
    """Return the Language for ``path`` or None if it is not a recognised source file."""
    lang = _EXT.get(path.suffix.lower())
    if lang:
        return lang
    if not path.suffix and first_line.startswith("#!"):
        m = _SHEBANG.match(first_line)
        if m:
            tag = m.group(1)
            return _PY if tag.startswith("python") else _SHEBANG_MAP.get(tag)
    return None


def supported_extensions() -> list[str]:
    return sorted(_EXT)

"""Read-only git integration: which files/lines changed. Never modifies the repository."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Optional

from ..core.exceptions import GitError

_REF_OK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/~^@{}-]*$")
_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
# --no-ext-diff/--no-textconv: a repo's config must not be able to make git run external programs.
_SAFE_DIFF_FLAGS = ["--no-color", "--no-ext-diff", "--no-textconv", "--unified=0", "--diff-filter=ACMR"]


def _git(args: list[str], cwd: Path) -> str:
    try:
        proc = subprocess.run(
            # core.fsmonitor=false: a repository's own config can name a program that plain `git diff` would
            # execute (verified on git 2.43). Scanning an untrusted repo must never run its code.
            ["git", "-c", "core.quotepath=off", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", *args],
            cwd=cwd, capture_output=True, text=True, timeout=60, check=False,
            env={"PATH": __import__("os").environ.get("PATH", ""), "GIT_OPTIONAL_LOCKS": "0",
                 "HOME": __import__("os").environ.get("HOME", ""), "LC_ALL": "C"},
        )
    except FileNotFoundError as exc:
        raise GitError("git is not installed or not on PATH") from exc
    except subprocess.TimeoutExpired as exc:
        raise GitError("git timed out") from exc
    if proc.returncode != 0:
        raise GitError(proc.stderr.strip() or f"git {' '.join(args[:2])} failed")
    return proc.stdout


def find_repo_root(start: Path) -> Path:
    start = Path(start).resolve()
    cwd = start if start.is_dir() else start.parent
    return Path(_git(["rev-parse", "--show-toplevel"], cwd).strip())


def validate_ref(ref: str) -> str:
    """Reject refs that could be parsed as git options or contain odd characters."""
    if not _REF_OK.match(ref) or ".." in ref.replace("...", ""):
        raise GitError(f"invalid git ref: {ref!r}")
    return ref


def parse_unified_diff(diff_text: str) -> dict[str, list[tuple[int, int]]]:
    """Return {path: [(start, end), ...]} of changed/added lines in the *new* file."""
    changes: dict[str, list[tuple[int, int]]] = {}
    current: Optional[str] = None
    for line in diff_text.splitlines():
        if line.startswith("+++ "):
            target = line[4:].strip().strip('"')
            current = None if target == "/dev/null" else (target[2:] if target.startswith("b/") else target)
            if current is not None:
                changes.setdefault(current, [])
        elif line.startswith("@@") and current is not None:
            m = _HUNK.match(line)
            if m:
                start = int(m.group(1))
                count = int(m.group(2)) if m.group(2) is not None else 1
                if count > 0:  # pure deletions have no lines in the new file
                    changes[current].append((start, start + count - 1))
    return changes


def changed_files(start: Path, *, staged: bool = False, base: Optional[str] = None) -> tuple[Path, dict[str, list[tuple[int, int]]]]:
    """Return (repo_root, changed line ranges) for staged, unstaged, or base-relative changes."""
    root = find_repo_root(start)
    args = ["diff", *_SAFE_DIFF_FLAGS]
    if staged:
        args.append("--cached")
    elif base:
        args.append(validate_ref(base))
    args.append("--")
    return root, parse_unified_diff(_git(args, root))

"""Safe file discovery and reading.

Nothing here ever executes scanned code. Sensitive files (keys, .env, credentials) are never read.
"""
from __future__ import annotations

import codecs
import fnmatch
import hashlib
import os
import stat
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Iterable, Optional, Sequence

from ..core.config import Config
from ..core.exceptions import FileReadError
from ..core.models import SkippedFile
from ..core.pathsafety import (Identity, identity_of, is_link, is_symlink_error, link_in_components, open_nofollow,
                               vet_user_path)
from .language_detection import Language, detect_language

SENSITIVE_NAMES = {
    ".env", ".envrc", ".netrc", ".npmrc", ".pypirc", ".htpasswd", ".dockercfg", "kubeconfig",
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "credentials", "credentials.json",
    "secrets.json", "secrets.yml", "secrets.yaml", "service-account.json", "token.json",
}
SENSITIVE_SUFFIXES = {".pem", ".key", ".crt", ".cer", ".der", ".p12", ".pfx", ".jks", ".keystore", ".kdbx", ".gpg"}
_DATA_SUFFIXES = {".json", ".yml", ".yaml", ".ini", ".cfg", ".conf", ".toml", ".properties", ""}
_SENSITIVE_GLOBS = ("service-account*", "*credentials*", "*secret*")


def is_sensitive(name: str) -> bool:
    lower = name.lower()
    if lower in SENSITIVE_NAMES or lower.startswith(".env"):
        return True
    suffix = Path(lower).suffix
    if suffix in SENSITIVE_SUFFIXES:
        return True
    # Names like "my-credentials.json" — but never plain source files such as credentials.py
    return suffix in _DATA_SUFFIXES and any(fnmatch.fnmatch(lower, g) for g in _SENSITIVE_GLOBS)


@dataclass
class SourceFile:
    path: Path
    rel_path: str
    language: Language
    size: int


@dataclass
class DiscoveryResult:
    root: Path
    files: list[SourceFile]
    skipped: list[SkippedFile]
    root_id: Optional[Identity] = None  # (device, inode) of the root when discovered; reads re-verify it


@dataclass
class SourceText:
    text: str
    lines: list[str]
    encoding: str
    newline: str
    mixed_newlines: bool = False
    sha256: str = ""  # hash of the exact bytes read (used to detect that a file changed since a scan)


def _matches_globs(rel: str, name: str, globs: Iterable[str]) -> Optional[str]:
    for g in globs:
        if fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(name, g):
            return g
    return None


def classify_file(path: Path, root: Path, config: Config, *, check_parents: bool = True) -> "SourceFile | SkippedFile":
    """Decide whether one file is scannable. Reads at most a tiny prefix (shebang).

    ``path`` must be ``root / <relative path>`` built from real directories (no resolve() is done here,
    so a link can never be silently followed). ``check_parents`` re-verifies every directory component
    below ``root`` (used for paths that did not come from our own directory walk, e.g. git diff output).
    """
    try:
        rel = PurePosixPath(path.relative_to(root)).as_posix()
    except ValueError:
        return SkippedFile(str(path.name), "outside the scan root")
    if check_parents:
        bad = link_in_components(root, path.parent) if path.parent != root else None
        if bad:
            return SkippedFile(rel, f"path passes through symlinked directory '{bad}' (not followed)")
    try:
        st = os.lstat(path)
    except OSError as exc:
        return SkippedFile(rel, f"cannot stat file: {exc.strerror or exc}")
    if stat.S_ISLNK(st.st_mode) or is_link(path):
        return SkippedFile(rel, "symlink not followed")
    if not stat.S_ISREG(st.st_mode):  # FIFOs / sockets / devices could block or never end
        return SkippedFile(rel, "not a regular file (pipe, socket or device)")
    if is_sensitive(path.name) and not config.scan_sensitive_files:
        return SkippedFile(rel, "sensitive file excluded by default (contents never read)")
    glob = _matches_globs(rel, path.name, config.exclude_globs)
    if glob:
        return SkippedFile(rel, f"matches exclusion pattern {glob!r}")
    try:
        size = path.stat().st_size
    except OSError as exc:
        return SkippedFile(rel, f"cannot stat file: {exc.strerror or exc}")
    first = ""
    if not path.suffix:
        try:
            with open(path, "rb") as fh:
                first = fh.readline(200).decode("utf-8", "replace")
        except OSError:
            pass
    lang = detect_language(path, first)
    if lang is None:
        return SkippedFile(rel, "unsupported file type")
    if lang.support == "best-effort" and not config.include_best_effort_languages:
        return SkippedFile(rel, f"{lang.name}: best-effort languages disabled")
    if size > config.max_file_bytes:
        return SkippedFile(rel, f"exceeds size limit ({size} > {config.max_file_bytes} bytes)")
    if size == 0:
        return SkippedFile(rel, "empty file")
    return SourceFile(path=path, rel_path=rel, language=lang, size=size)


def _display(raw: "os.PathLike[str] | str") -> str:
    """Name used in skip reports: the last component only (no absolute paths in reports)."""
    return os.path.basename(os.path.normpath(os.fspath(raw))) or str(raw)


def discover_files(targets: Sequence[Path], config: Config) -> DiscoveryResult:
    """Recursively discover scannable files under ``targets`` (files and/or directories).

    Symlink policy (no exceptions, see core/pathsafety.py): a symlink is never followed and never
    scanned — as a target, as ANY parent component of a target, or inside a project. Each is reported
    as skipped. Components are inspected with lstat BEFORE anything is resolved, so a link cannot pull
    an external file or directory into the scan scope. Only root-owned system aliases directly under
    ``/`` (e.g. macOS ``/tmp``) are accepted as parents.
    """
    skipped: list[SkippedFile] = []
    accepted: list[Path] = []
    for raw in targets:
        v = vet_user_path(raw)
        if v.link is not None:
            if v.link_is_final:
                name = _display(raw)
                is_dir = os.path.isdir(Path(os.path.expanduser(os.fspath(raw))))
                skipped.append(SkippedFile(name + ("/" if is_dir else ""),
                                           "symlink target not followed (scan scope cannot be redirected by a link)",
                                           kind="directory" if is_dir else "file"))
            else:
                skipped.append(SkippedFile(_display(raw), f"path passes through symlink '{v.link}' — parent symlinks are not "
                                           "followed; pass the real path instead"))
            continue
        if v.missing or v.error:
            raise FileReadError(f"path does not exist or is not accessible: {os.fspath(raw)}" + (f" ({v.error})" if v.error else ""))
        assert v.path is not None
        accepted.append(v.path)
    if not accepted:
        try:
            fallback_root = Path(os.path.realpath(os.getcwd()))
        except OSError:
            fallback_root = Path(os.sep)
        return DiscoveryResult(root=fallback_root, files=[], skipped=skipped)
    if len(accepted) == 1:
        root = accepted[0] if accepted[0].is_dir() else accepted[0].parent
    else:
        root = Path(os.path.commonpath([str(t if t.is_dir() else t.parent) for t in accepted]))
    files: list[SourceFile] = []
    seen: set[Path] = set()
    excluded_dirs = set(config.exclude_dirs)

    def consider(p: Path, check_parents: bool) -> None:
        if not is_link(p):  # symlinks must always be classified (and reported), never silently deduplicated
            if p in seen:
                return
            seen.add(p)
        result = classify_file(p, root, config, check_parents=check_parents)
        (files if isinstance(result, SourceFile) else skipped).append(result)  # type: ignore[arg-type]

    def on_walk_error(exc: OSError) -> None:  # unreadable directories must be reported, never silently dropped
        where = getattr(exc, "filename", None)
        try:
            rel = PurePosixPath(Path(where).relative_to(root)).as_posix() + "/" if where else "?"
        except ValueError:
            rel = "?"
        skipped.append(SkippedFile(rel, f"cannot read directory: {exc.strerror or exc}", kind="directory"))

    for target in accepted:
        if target.is_file():
            consider(target, check_parents=False)  # all components were vetted above
            continue
        for dirpath, dirnames, filenames in os.walk(target, followlinks=False, onerror=on_walk_error):
            keep = []
            for d in sorted(dirnames):
                full = Path(dirpath) / d
                rel = PurePosixPath(full.relative_to(root)).as_posix() + "/"
                if is_link(full):  # os.walk lists symlinked dirs (and Windows junctions) but must not descend
                    skipped.append(SkippedFile(rel, "symlinked directory not followed", kind="directory"))
                elif d in excluded_dirs:
                    skipped.append(SkippedFile(rel, "excluded directory (not traversed)", kind="directory"))
                else:
                    keep.append(d)
            dirnames[:] = keep
            for name in sorted(filenames):
                consider(Path(dirpath) / name, check_parents=False)
    files.sort(key=lambda f: f.rel_path)
    try:
        root_id: Optional[Identity] = identity_of(root)
    except OSError:
        root_id = None
    return DiscoveryResult(root=root, files=files, skipped=skipped, root_id=root_id)


def read_raw(path: Path, max_bytes: int, root: Optional[Path] = None, root_id: Optional[Identity] = None) -> bytes:
    """Read at most ``max_bytes`` of a regular file, refusing a symlink at ANY component below ``root``.

    With ``root`` (preferred) every component is opened with O_NOFOLLOW relative to its parent
    directory fd on POSIX, so a file or directory swapped for a link after discovery is refused.
    Without ``root`` only the final component is protected.
    """
    try:
        if root is not None:
            fd = open_nofollow(Path(root), Path(path), root_id=root_id)
        else:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
                         | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):  # swapped for a pipe/device after discovery
                raise FileReadError(f"{Path(path).name} is not a regular file")
            raw = fh.read(max_bytes + 1)
    except ValueError as exc:  # path not under root
        raise FileReadError(f"{Path(path).name}: outside the scan root") from exc
    except OSError as exc:
        if is_symlink_error(exc):
            raise FileReadError(f"refusing to read {Path(path).name}: a path component is a symlink or was replaced "
                                "after discovery (symlinks are never followed)") from exc
        raise FileReadError(f"cannot read {Path(path).name}: {exc.strerror or exc}") from exc
    if len(raw) > max_bytes:
        raise FileReadError(f"{Path(path).name} exceeds size limit of {max_bytes} bytes")
    if b"\x00" in raw[:8192]:
        raise FileReadError(f"{Path(path).name} looks like a binary file")
    return raw


def decode_source(raw: bytes) -> SourceText:
    """Decode bytes into normalised text. ``encoding`` is a real codec name so a patch can be written back
    in the same encoding (BOM and Latin-1 files must not be silently re-encoded)."""
    encoding = "utf-8-sig" if raw.startswith(codecs.BOM_UTF8) else "utf-8"
    try:
        text = raw.decode(encoding)
    except UnicodeDecodeError:
        text, encoding = raw.decode("latin-1"), "latin-1"
    crlf, lf, cr = raw.count(b"\r\n"), raw.count(b"\n"), raw.count(b"\r")
    mixed = (cr != crlf) or (crlf > 0 and crlf != lf)
    newline = "\r\n" if crlf and not mixed else "\n"
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return SourceText(text=text, lines=lines, encoding=encoding, newline=newline, mixed_newlines=mixed,
                      sha256=hashlib.sha256(raw).hexdigest())


def read_source(path: Path, max_bytes: int, root: Optional[Path] = None, root_id: Optional[Identity] = None) -> SourceText:
    """Read a source file safely: size-capped, binary-rejecting, encoding-tolerant, symlink-refusing.

    Line numbers are 1-based indices into ``lines``; newlines are normalised to ``\\n`` and the
    original style is returned so patches can restore it.
    """
    return decode_source(read_raw(path, max_bytes, root, root_id))

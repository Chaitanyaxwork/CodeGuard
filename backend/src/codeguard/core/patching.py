"""Safe, explicit patching. Default behaviour everywhere else in CodeGuard is read-only.

apply_fix() performs: confirm → re-open the verified directory chain → verify identities + original hash →
private backup → atomic write → read-back → syntax check → optional verify command → rollback on failure.

Filesystem safety model (POSIX): every operation is DESCRIPTOR-RELATIVE. The project root and the target's
parent directory are opened from ``/`` with O_NOFOLLOW at each component and kept open; the target file is
read, the temp file is created (O_EXCL), renamed over the target and fsynced *through those directory fds*,
never through a path. A symlink swapped in for any path component between validation and write therefore
cannot redirect the write (verified by tests that perform the swap at the worst moment). Directory and file
identities ((device, inode)) recorded at plan time are re-checked at apply time, so replacing a directory
with a *different real directory* is also detected. On platforms without these primitives (Windows) the same
logic runs on checked paths, which is NOT race-free.
"""
from __future__ import annotations

import ast
import difflib
import errno
import hashlib
import os
import re
import secrets
import stat
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Callable, Optional

from ..scanner.file_discovery import decode_source
from .exceptions import PatchError
from .models import Finding
from .pathsafety import DirAnchor, Identity, is_link, is_symlink_error, vet_user_path

MAX_BYTES = 1_000_000
_STAMP_RE = re.compile(r"^\d{8}T\d{12}Z(?:-\d+)?$")


@dataclass
class PatchPlan:
    root: Path               # verified project root the plan was made for
    path: Path               # absolute target file (informational; operations are descriptor-relative)
    rel_path: str
    new_text: str
    newline: str
    encoding: str            # codec used to write the file back (keeps BOM / Latin-1 intact)
    diff: str
    original_sha256: str     # hash of the exact bytes the plan was computed from
    is_python: bool
    root_id: Optional[Identity] = None    # (device, inode) of the project root when planned
    parent_id: Optional[Identity] = None  # ... of the target's parent directory
    file_id: Optional[Identity] = None    # ... of the target file
    mode: int = 0o644                     # permission bits of the original file (restored on the replacement)


@dataclass
class ApplyResult:
    applied: bool
    backup_path: Optional[Path]
    diff: str
    verification: str
    notes: list[str] = field(default_factory=list)


def _vet_root(root: Path) -> Path:
    v = vet_user_path(root)
    if v.link is not None:
        raise PatchError(f"project root passes through a symlink ('{v.link}'); pass the real path")
    if not v.ok:
        raise PatchError("project root does not exist")
    assert v.path is not None
    return v.path


def _split_rel(rel: str) -> tuple[str, ...]:
    """Validate the finding's relative path from its RAW segments (PurePosixPath would normalise './' and '//')."""
    segments = rel.split("/")
    if (not rel or rel.startswith("/") or "\\" in rel or "\x00" in rel
            or any(seg in ("", ".", "..") for seg in segments)):
        raise PatchError(f"unsafe file path in finding: {rel!r}")
    return tuple(PurePosixPath(rel).parts)


def _translate(exc: OSError, what: str) -> PatchError:
    if is_symlink_error(exc):
        return PatchError(f"refusing to patch through a symlink or a directory that was replaced after planning ({what})")
    if isinstance(exc, FileNotFoundError):
        return PatchError(f"file not found: {what}")
    return PatchError(f"{what}: {exc.strerror or exc}")


def _read_target(parent: DirAnchor, name: str, rel: str) -> "tuple[bytes, os.stat_result]":
    try:
        raw, st = parent.read_file(name, MAX_BYTES)
    except OSError as exc:
        if exc.errno == errno.EINVAL:
            raise PatchError(f"not a regular file: {rel}") from exc
        raise _translate(exc, rel) from exc
    if len(raw) > MAX_BYTES:
        raise PatchError(f"{rel} exceeds the patchable size limit")
    if b"\x00" in raw[:8192]:
        raise PatchError(f"{rel} looks like a binary file")
    return raw, st


def plan_fix(finding: Finding, root: Path) -> PatchPlan:
    """Validate a finding's suggested fix against the current file and build the diff. Writes nothing."""
    if finding.fix is None:
        raise PatchError("this finding has no suggested patch")
    base = _vet_root(root)
    parts = _split_rel(finding.file_path)
    try:
        with DirAnchor.open_real(base) as root_dir, root_dir.descend(parts[:-1]) as parent:
            raw, st = _read_target(parent, parts[-1], finding.file_path)
            root_id, parent_id = root_dir.identity(), parent.identity()
    except OSError as exc:
        raise _translate(exc, finding.file_path) from exc
    src = decode_source(raw)
    if src.mixed_newlines:
        raise PatchError("the file has mixed line endings; refusing to rewrite it (it would alter unrelated lines)")
    needle = finding.fix.original_code.strip("\n")
    lo, hi = max(0, finding.start_line - 3), min(len(src.lines), finding.end_line + 2)
    region = "\n".join(src.lines[lo:hi])
    if region.count(needle) != 1:
        raise PatchError("the original code was not found exactly once at the reported lines "
                         "(the file may have changed since the scan, or the report text was redacted)")
    replacement = finding.fix.replacement_code.strip("\n")
    new_lines = src.lines[:lo] + region.replace(needle, replacement, 1).split("\n") + src.lines[hi:]
    new_text = "\n".join(new_lines) + ("\n" if src.text.endswith("\n") else "")
    try:
        new_text.encode(src.encoding)
    except UnicodeEncodeError as exc:
        raise PatchError(f"the replacement cannot be represented in the file's {src.encoding} encoding") from exc
    is_py = parts[-1].endswith((".py", ".pyi"))
    if is_py:
        try:
            ast.parse(new_text)
        except SyntaxError as exc:
            raise PatchError(f"the patch would produce a Python syntax error: {exc.msg} (line {exc.lineno})") from exc
    diff = "\n".join(difflib.unified_diff(src.lines, new_text.split("\n")[:len(new_lines)],
                                          f"a/{finding.file_path}", f"b/{finding.file_path}", lineterm=""))
    return PatchPlan(base, base.joinpath(*parts), finding.file_path, new_text, src.newline, src.encoding, diff,
                     hashlib.sha256(raw).hexdigest(), is_py, root_id, parent_id, (st.st_dev, st.st_ino),
                     stat.S_IMODE(st.st_mode))


# ------------------------------------------------------------------------------------------ backups
def _harden_anchor(anchor: DirAnchor) -> None:
    """Make an existing CodeGuard backup tree private (0700 dirs / 0600 files), descriptor-relative, never following links."""
    anchor.fchmod(0o700)
    if anchor.fd is None:
        return
    for entry in list(os.scandir(anchor.fd)):
        if entry.is_symlink():
            continue
        if entry.is_dir(follow_symlinks=False):
            with anchor.child(entry.name) as sub:
                _harden_anchor(sub)
        elif entry.is_file(follow_symlinks=False):
            fd = anchor.open_file(entry.name, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
            try:
                if hasattr(os, "fchmod"):
                    os.fchmod(fd, 0o600)
            finally:
                os.close(fd)


def _prepare_backup_root(backup_root: Path) -> "tuple[Path, list[str], Identity]":
    """Validate/create the backup root. No symlink in its path; new directories are 0700; an existing
    directory must be ours. Old CodeGuard-only backup roots are tightened; foreign directories are left
    alone (their contents stay protected by the 0700 timestamp directory). Returns (path, notes, identity)."""
    notes: list[str] = []
    v = vet_user_path(backup_root, allow_missing=True)
    if v.link is not None:
        raise PatchError(f"backup directory path passes through a symlink ('{v.link}'); choose a real directory (backup_dir)")
    if not v.ok or v.error:
        raise PatchError(f"invalid backup directory: {v.error or 'cannot resolve'}")
    assert v.path is not None
    root = v.path
    prefix = Path(*root.parts[:len(root.parts) - len(v.tail)]) if v.tail else root
    try:
        anchor = DirAnchor.open_real(prefix)
    except OSError as exc:
        raise _translate(exc, "backup directory") from exc
    try:
        for part in v.tail:
            try:
                nxt = anchor.mkdir_private(part)
            except FileExistsError:
                nxt = anchor.child(part)
            anchor.close()
            anchor = nxt
        if not v.tail:
            if os.name == "posix" and anchor.owner_uid() != os.geteuid():
                raise PatchError("backup directory is owned by another user; refusing to store source code there")
            if os.name == "posix":
                names = anchor.listdir()
                if all(_STAMP_RE.match(n) for n in names):  # empty, or only CodeGuard backups: ours to tighten
                    _harden_anchor(anchor)
                elif anchor.mode() & 0o077:
                    notes.append("The backup directory is accessible to other users; this backup is inside a private (0700) "
                                 "subdirectory, but consider choosing a private backup_dir.")
        return root, notes, anchor.identity()
    except OSError as exc:
        raise _translate(exc, "backup directory") from exc
    finally:
        anchor.close()


def _write_backup(root: Path, rel: str, data: bytes, expect: "Optional[Identity]" = None) -> Path:
    """Write the byte-exact original to <root>/<timestamp>/<rel>: 0700 directories and a 0600 file created
    exclusively (O_EXCL|O_NOFOLLOW), all relative to the verified backup-root descriptor — the original source
    is never visible with broader permissions and no path component can be swapped underneath."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    parts = PurePosixPath(rel).parts
    with DirAnchor.open_real(root, expect) as root_dir:
        for attempt in range(1000):
            name = stamp if attempt == 0 else f"{stamp}-{attempt}"
            try:
                cur = root_dir.mkdir_private(name)
                break
            except FileExistsError:
                continue
        else:  # pragma: no cover
            raise PatchError("could not create a unique backup directory")
        stamp_name = name
        try:
            for part in parts[:-1]:
                try:
                    nxt = cur.mkdir_private(part)
                except FileExistsError:
                    nxt = cur.child(part)
                cur.close()
                cur = nxt
            fd = cur.create_exclusive(parts[-1], 0o600)
            try:
                with os.fdopen(fd, "wb") as fh:
                    fd = -1
                    fh.write(data)
                    fh.flush()
                    os.fsync(fh.fileno())
            except BaseException:
                if fd != -1:
                    os.close(fd)
                cur.unlink(parts[-1])
                raise
        finally:
            cur.close()
    return root / stamp_name / PurePosixPath(*parts)


# ------------------------------------------------------------------------------------------ apply
def _write_replacing(parent: DirAnchor, name: str, data: bytes, mode: int) -> None:
    """Write ``data`` to ``name`` inside ``parent`` atomically: exclusive random-named temp file in the SAME
    directory fd → fsync → rename over the target (both names relative to the directory fd) → fsync the dir."""
    tmp = f".{name}.{secrets.token_hex(8)}.codeguard.tmp"
    fd = parent.create_exclusive(tmp, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(data)
            fh.flush()
            if hasattr(os, "fchmod"):
                os.fchmod(fh.fileno(), mode & 0o7777)  # replacement keeps the original file's permission bits
            os.fsync(fh.fileno())
        parent.replace(tmp, name)
        parent.fsync()
    except BaseException:
        if fd != -1:
            os.close(fd)
        try:
            parent.unlink(tmp)
        except OSError:
            pass
        raise


def apply_fix(plan: PatchPlan, *, confirm: Callable[[str], bool], backup_root: Path,
              verify_cmd: Optional[list[str]] = None, verify_cwd: Optional[Path] = None) -> ApplyResult:
    """Apply a validated plan. ``confirm`` receives the diff and must return True; there is no default.

    Order: confirm → re-open the directory chain (identities must match the plan) → verify file identity and
    original hash → backup → atomic write → read-back → syntax check → optional verify command → rollback.
    """
    if not confirm(plan.diff):
        return ApplyResult(False, None, plan.diff, "not confirmed — no changes made")
    parts = _split_rel(plan.rel_path)
    name = parts[-1]
    try:
        root_dir = DirAnchor.open_real(_vet_root(plan.root), plan.root_id)
    except OSError as exc:
        raise PatchError("the project root was replaced or became a symlink after the patch was planned"
                         if is_symlink_error(exc) else f"project root: {exc.strerror or exc}") from exc
    parent: Optional[DirAnchor] = None
    try:
        try:
            parent = root_dir.descend(parts[:-1], plan.parent_id)
        except OSError as exc:
            raise _translate(exc, plan.rel_path) from exc
        before, st = _read_target(parent, name, plan.rel_path)
        if plan.file_id is not None and (st.st_dev, st.st_ino) != tuple(plan.file_id):
            raise PatchError("the file was replaced after the patch was planned (different file identity); re-run the scan")
        if hashlib.sha256(before).hexdigest() != plan.original_sha256:
            raise PatchError("the file changed after the patch was planned; re-run the scan")
        try:
            backup_dir, notes, backup_id = _prepare_backup_root(Path(backup_root).expanduser())
            backup = _write_backup(backup_dir, plan.rel_path, before, backup_id)  # exact original bytes, 0600 in a 0700 tree
        except OSError as exc:
            raise PatchError(f"could not create a private backup: {exc.strerror or exc}") from exc
        data = plan.new_text.replace("\n", plan.newline).encode(plan.encoding)
        mode = stat.S_IMODE(st.st_mode)
        try:
            _write_replacing(parent, name, data, mode)
        except OSError as exc:
            raise PatchError(f"could not write file: {exc.strerror or exc}") from exc
        problem: Optional[str] = None
        verification = "syntax check passed" if plan.is_python else "no automatic verification available for this language"
        try:
            written, _ = _read_target(parent, name, plan.rel_path)
        except PatchError as exc:
            written, problem = b"", f"post-write read-back failed: {exc}"
        if problem is None and written != data:
            problem = "post-write read-back did not match the intended content"
        elif problem is None and plan.is_python:
            try:
                ast.parse(written.decode(plan.encoding))
            except (SyntaxError, UnicodeDecodeError) as exc:
                problem = f"post-patch syntax check failed: {exc}"
        if problem is None and verify_cmd:
            try:
                proc = subprocess.run(verify_cmd, cwd=verify_cwd or plan.root, capture_output=True, text=True,
                                      timeout=600, check=False)
                verification = f"verify command exited {proc.returncode}"
                if proc.returncode != 0:
                    problem = f"verify command failed (exit {proc.returncode})"
            except (OSError, subprocess.TimeoutExpired) as exc:
                problem = f"verify command could not complete: {exc}"
        if problem:
            _write_replacing(parent, name, before, mode)  # atomic rollback to the exact original bytes, same directory fd
            return ApplyResult(False, backup, plan.diff, f"{problem}; original file restored", notes)
        return ApplyResult(True, backup, plan.diff, verification, notes)
    finally:
        if parent is not None:
            parent.close()
        root_dir.close()

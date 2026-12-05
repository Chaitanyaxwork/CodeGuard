"""Symlink-safe path handling shared by discovery, patching and backups.

Policy: a symlink (or Windows junction) is never followed — not as the target itself, and not as ANY
component of the path the user supplies. The single exception is an operating-system alias that sits
directly under the filesystem root and is owned by root (macOS: ``/tmp``, ``/var``, ``/etc`` →
``/private/*``; some immutable Linux distros: ``/home`` → ``/var/home``). A normal user cannot create
entries in ``/``, so these are administrator-controlled, not user-controlled.

Everything here works on *lstat* results and builds the real path itself instead of calling
``Path.resolve()`` on user input, so a link can never be silently followed.
"""
from __future__ import annotations

import errno
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

_WIN_LINK_TAGS = {0xA000000C, 0xA0000003}  # IO_REPARSE_TAG_SYMLINK, IO_REPARSE_TAG_MOUNT_POINT (junction)
_HAS_DIRFD = (hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY") and os.open in os.supports_dir_fd)


def stat_is_link(st: os.stat_result) -> bool:
    """True for symlinks and Windows junctions (but not e.g. OneDrive placeholders)."""
    return stat.S_ISLNK(st.st_mode) or getattr(st, "st_reparse_tag", 0) in _WIN_LINK_TAGS


def is_link(path: Path) -> bool:
    try:
        return stat_is_link(os.lstat(path))
    except OSError:
        return False


def root_owned(st: os.stat_result) -> bool:
    return os.name == "posix" and st.st_uid == 0


@dataclass
class Vetted:
    path: Optional[Path] = None          # real, link-free path (set when accepted)
    link: Optional[str] = None           # name of the offending symlink component
    link_is_final: bool = False
    missing: bool = False
    tail: tuple[str, ...] = ()           # not-yet-existing components (only with allow_missing)
    error: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.path is not None


def vet_user_path(raw: "str | os.PathLike[str]", *, allow_missing: bool = False, cwd: Optional[Path] = None,
                  fs_anchor: Optional[Path] = None,
                  trusted_owner: Callable[[os.stat_result], bool] = root_owned) -> Vetted:
    """Walk EVERY component of a user-supplied path with lstat.

    * relative paths start at the process's real working directory;
    * ``..`` is applied physically (safe because the walked prefix contains no links);
    * the final component must never be a link; intermediate links are rejected unless they are
      root-owned aliases directly under ``fs_anchor`` (default: the filesystem root).
    """
    p = Path(os.path.expanduser(os.fspath(raw)))
    if p.is_absolute():
        cur = Path(p.anchor)
        parts = list(p.parts[1:])
    else:
        try:
            cur = Path(os.path.realpath(cwd or os.getcwd()))
        except OSError:  # e.g. the working directory was deleted
            return Vetted(error="the current directory is not accessible")
        parts = list(p.parts)
    anchor = fs_anchor if fs_anchor is not None else Path(cur.anchor or p.anchor or os.sep)
    parts = [x for x in parts if x not in ("", ".")]
    for i, part in enumerate(parts):
        if part == "..":
            cur = cur.parent
            continue
        nxt = cur / part
        is_last = i == len(parts) - 1
        try:
            st = os.lstat(nxt)
        except FileNotFoundError:
            if not allow_missing:
                return Vetted(missing=True)
            rest = tuple(x for x in parts[i:])
            if ".." in rest:
                return Vetted(error="'..' after a non-existent component")
            return Vetted(path=cur.joinpath(*rest), tail=rest)
        except OSError as exc:
            return Vetted(error=exc.strerror or str(exc))
        if stat_is_link(st):
            if not is_last and nxt.parent == anchor and trusted_owner(st):
                cur = Path(os.path.realpath(nxt))  # administrator-controlled system alias (e.g. macOS /tmp)
                continue
            return Vetted(link=part, link_is_final=is_last)
        cur = nxt
    return Vetted(path=cur)


def link_in_components(root: Path, path: Path) -> Optional[str]:
    """Name of the first symlink among the components of ``path`` below ``root`` (None if clean)."""
    try:
        parts = path.relative_to(root).parts
    except ValueError:
        return ""
    cur = root
    for part in parts:
        cur = cur / part
        if is_link(cur):
            return part
    return None


def open_nofollow(root: Path, path: Path, flags: int = os.O_RDONLY, root_id: "Identity | None" = None) -> int:
    """Open ``path`` (below ``root``) refusing a symlink at ANY component, race-free on POSIX.

    The whole chain — including ``root`` itself — is opened from the filesystem root with O_NOFOLLOW per
    component and every step is relative to the previous directory fd, so a link (or a different directory)
    swapped in after discovery cannot redirect the read. ``root_id`` pins the root's (device, inode).
    Elsewhere it falls back to lstat-checking each component immediately before opening (not race-free).
    """
    parts = path.relative_to(root).parts
    if not parts:
        raise OSError(errno.EISDIR, "not a file")
    if _HAS_DIRFD:
        with DirAnchor.open_real(root, root_id) as root_dir, root_dir.descend(parts[:-1]) as parent:
            return parent.open_file(parts[-1], flags | getattr(os, "O_NONBLOCK", 0))
    bad = link_in_components(root, path)
    if bad:
        raise OSError(errno.ELOOP, "symlink in path")
    return os.open(path, flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0))


def is_symlink_error(exc: OSError) -> bool:
    """open() errors that mean 'a path component is (now) a symlink or no longer a plain directory'."""
    return exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.ESTALE)


Identity = tuple  # (st_dev, st_ino)
_DIR_FLAGS = (os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
_FILE_FLAGS = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0)
# NOTE: os.replace is NOT listed in os.supports_dir_fd (an implementation quirk) although on POSIX it accepts
# src_dir_fd/dst_dir_fd exactly like os.rename, which IS listed. Testing os.replace here silently disabled the
# descriptor-anchored mode on Linux — tests now assert that POSIX platforms really use it.
_DIRFD_OPS = (_HAS_DIRFD and os.name == "posix" and os.rename in os.supports_dir_fd and os.mkdir in os.supports_dir_fd
              and os.stat in os.supports_dir_fd and os.unlink in os.supports_dir_fd)
DESCRIPTOR_ANCHORED = _DIRFD_OPS


def safety_mode() -> str:
    """Human-readable filesystem safety mode, surfaced by `doctor` and the system-status endpoint."""
    return ("descriptor-anchored (openat-style, race-free against symlink swaps)" if DESCRIPTOR_ANCHORED
            else "path-checked fallback (NOT race-free; see docs/PRIVACY.md)")


def _plain_name(name: str) -> str:
    if not name or name in (".", "..") or "/" in name or "\\" in name or "\x00" in name:
        raise OSError(errno.EINVAL, f"not a plain file name: {name!r}")
    return name


class DirAnchor:
    """A VERIFIED directory used as the anchor for every later operation.

    On POSIX it wraps an open directory fd obtained by walking from ``/`` with ``O_NOFOLLOW`` at every
    component; all reads, creates, renames, unlinks and chmods are *relative to that fd* (openat-style),
    so replacing a path component by a symlink between validation and use cannot redirect them — the
    operation stays inside the directory that was verified. ``identity()`` ((device, inode)) lets callers
    detect that a directory was swapped for a *different real directory*.

    On platforms without these primitives (Windows) it degrades to checked path operations. That fallback
    is NOT race-free; this is documented in docs/PRIVACY.md.
    """

    def __init__(self, path: Path, fd: Optional[int]):
        self.path = Path(path)
        self.fd = fd

    @classmethod
    def open_real(cls, path: "os.PathLike[str] | str", expect: "Optional[Identity]" = None) -> "DirAnchor":
        """Open an absolute, link-free directory path with no symlink followed at any component."""
        p = Path(path)
        if not p.is_absolute():
            raise OSError(errno.EINVAL, "an absolute path is required")
        if not _DIRFD_OPS:
            bad = link_in_components(Path(p.anchor), p)
            if bad or not p.is_dir():
                raise OSError(errno.ELOOP if bad else errno.ENOTDIR, "symlink or not a directory")
            anchor = cls(p, None)
        else:
            fd = os.open(p.anchor or os.sep, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
            try:
                for part in p.parts[1:]:
                    nfd = os.open(part, _DIR_FLAGS, dir_fd=fd)
                    os.close(fd)
                    fd = nfd
            except BaseException:
                os.close(fd)
                raise
            anchor = cls(p, fd)
        if expect is not None and anchor.identity() != tuple(expect):
            anchor.close()
            raise OSError(errno.ESTALE, "directory was replaced after it was verified")
        return anchor

    def child(self, name: str, expect: "Optional[Identity]" = None) -> "DirAnchor":
        """Open sub-directory ``name`` (``"."`` duplicates this anchor) without following symlinks."""
        if name != ".":
            _plain_name(name)
        if self.fd is not None:
            sub = DirAnchor(self.path / name, os.open(name, _DIR_FLAGS, dir_fd=self.fd))
        else:
            target = self.path / name
            if is_link(target) or not target.is_dir():
                raise OSError(errno.ELOOP, "symlink or not a directory")
            sub = DirAnchor(target, None)
        if expect is not None and sub.identity() != tuple(expect):
            sub.close()
            raise OSError(errno.ESTALE, "directory was replaced after it was verified")
        return sub

    def descend(self, parts: "tuple[str, ...] | list[str]", expect: "Optional[Identity]" = None) -> "DirAnchor":
        """Open a chain of sub-directories; always returns a NEW anchor (the caller closes it)."""
        cur = self.child(".")
        try:
            for part in parts:
                nxt = cur.child(part)
                cur.close()
                cur = nxt
            if expect is not None and cur.identity() != tuple(expect):
                raise OSError(errno.ESTALE, "directory was replaced after it was verified")
        except BaseException:
            cur.close()
            raise
        return cur

    def identity(self) -> Identity:
        st = os.fstat(self.fd) if self.fd is not None else os.stat(self.path)
        return (st.st_dev, st.st_ino)

    def owner_uid(self) -> int:
        return (os.fstat(self.fd) if self.fd is not None else os.stat(self.path)).st_uid

    def mode(self) -> int:
        return stat.S_IMODE((os.fstat(self.fd) if self.fd is not None else os.stat(self.path)).st_mode)

    def lstat(self, name: str) -> os.stat_result:
        _plain_name(name)
        return os.stat(name, dir_fd=self.fd, follow_symlinks=False) if self.fd is not None else os.lstat(self.path / name)

    def listdir(self) -> list[str]:
        return os.listdir(self.fd if self.fd is not None else self.path)

    def open_file(self, name: str, flags: int = os.O_RDONLY, mode: int = 0o600) -> int:
        """Open ``name`` inside this directory, never following a symlink. Creation modes are exact (no umask widening)."""
        _plain_name(name)
        flags |= _FILE_FLAGS
        if self.fd is not None:
            return os.open(name, flags, mode, dir_fd=self.fd)
        if is_link(self.path / name):
            raise OSError(errno.ELOOP, "symlink")
        return os.open(self.path / name, flags, mode)

    def read_file(self, name: str, max_bytes: int) -> "tuple[bytes, os.stat_result]":
        """Read a REGULAR file (non-blocking open; pipes/devices are refused) and return (bytes, fstat)."""
        fd = self.open_file(name, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise OSError(errno.EINVAL, "not a regular file")
            return fh.read(max_bytes + 1), st

    def create_exclusive(self, name: str, mode: int = 0o600) -> int:
        """Create a NEW file (O_EXCL: a pre-planted file or symlink is never followed or reused)."""
        fd = self.open_file(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        if hasattr(os, "fchmod"):
            os.fchmod(fd, mode)
        return fd

    def mkdir_private(self, name: str) -> "DirAnchor":
        """Create sub-directory ``name`` with mode exactly 0700 and return an anchor on it (FileExistsError if present)."""
        _plain_name(name)
        if self.fd is not None:
            os.mkdir(name, 0o700, dir_fd=self.fd)
        else:
            os.mkdir(self.path / name, 0o700)
        sub = self.child(name)
        if sub.fd is not None and hasattr(os, "fchmod"):
            os.fchmod(sub.fd, 0o700)
        return sub

    def fchmod(self, mode: int) -> None:
        if self.fd is not None and hasattr(os, "fchmod"):
            os.fchmod(self.fd, mode)

    def replace(self, src: str, dst: str) -> None:
        """Atomically rename ``src`` over ``dst``, both names resolved inside THIS directory."""
        _plain_name(src); _plain_name(dst)
        if self.fd is not None:
            os.replace(src, dst, src_dir_fd=self.fd, dst_dir_fd=self.fd)
        else:
            os.replace(self.path / src, self.path / dst)

    def unlink(self, name: str) -> None:
        _plain_name(name)
        if self.fd is not None:
            os.unlink(name, dir_fd=self.fd)
        else:
            os.unlink(self.path / name)

    def fsync(self) -> None:
        if self.fd is not None:
            try:
                os.fsync(self.fd)
            except OSError:
                pass  # not supported on every filesystem

    def close(self) -> None:
        if self.fd is not None:
            try:
                os.close(self.fd)
            finally:
                self.fd = None

    def __enter__(self) -> "DirAnchor":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def identity_of(path: "os.PathLike[str] | str") -> Identity:
    """(device, inode) of a directory path, without following a final symlink."""
    st = os.stat(path, follow_symlinks=False)
    return (st.st_dev, st.st_ino)


def ensure_private_dir(path: "os.PathLike[str] | str") -> Path:
    """Create ``path`` (and missing parents) as 0700 directories without ever following a symlink.

    Existing directories are used as they are (never chmodded: they may not be ours to restrict). The path
    must not contain a symlink (except root-owned aliases directly under ``/``).
    """
    v = vet_user_path(path, allow_missing=True)
    if v.link is not None:
        raise OSError(errno.ELOOP, f"path passes through a symlink ('{v.link}'); choose a real directory")
    if not v.ok:
        raise OSError(errno.ENOENT, v.error or "cannot resolve path")
    assert v.path is not None
    target = v.path
    prefix = Path(*target.parts[:len(target.parts) - len(v.tail)]) if v.tail else target
    anchor = DirAnchor.open_real(prefix)
    try:
        for part in v.tail:
            try:
                nxt = anchor.mkdir_private(part)
            except FileExistsError:
                nxt = anchor.child(part)
            anchor.close()
            anchor = nxt
        if not v.tail and os.name == "posix" and anchor.owner_uid() != os.geteuid():
            raise OSError(errno.EPERM, "directory is owned by another user")
    finally:
        anchor.close()
    return target

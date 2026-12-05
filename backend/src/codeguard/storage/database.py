"""SQLite access: private files, per-call connections, explicit transactions, versioned migrations.

Everything lives in one local file (default ``~/.codeguard/codeguard.db``). The directory is created 0700
and the database file 0600; the file is opened with O_NOFOLLOW so a planted symlink is never followed.
"""
from __future__ import annotations

import os
import re
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Optional, Sequence

from ..core.exceptions import CodeGuardError
from ..core.models import utcnow_iso
from ..core.pathsafety import ensure_private_dir


class SchemaError(CodeGuardError):
    """The database cannot be used (newer schema, corrupt, or not a CodeGuard database)."""


SCHEMA_V1 = """
CREATE TABLE scans (
    id               TEXT PRIMARY KEY,
    status           TEXT NOT NULL,
    stage            TEXT NOT NULL DEFAULT 'queued',
    mode             TEXT NOT NULL,
    target_path      TEXT NOT NULL,
    root_name        TEXT NOT NULL DEFAULT '',
    root_path        TEXT NOT NULL DEFAULT '',
    ai_enabled       INTEGER NOT NULL DEFAULT 0,
    model            TEXT NOT NULL DEFAULT '',
    provider         TEXT NOT NULL DEFAULT '',
    exclude_patterns TEXT NOT NULL DEFAULT '[]',
    created_at       TEXT NOT NULL,
    started_at       TEXT,
    completed_at     TEXT,
    files_discovered INTEGER NOT NULL DEFAULT 0,
    files_scanned    INTEGER NOT NULL DEFAULT 0,
    findings_count   INTEGER NOT NULL DEFAULT 0,
    severity_counts  TEXT NOT NULL DEFAULT '{}',
    errors           TEXT NOT NULL DEFAULT '[]',
    warnings         TEXT NOT NULL DEFAULT '[]',
    tool_version     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_scans_created ON scans(created_at DESC);

CREATE TABLE findings (
    scan_id       TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    finding_id    TEXT NOT NULL,
    severity      TEXT NOT NULL,
    severity_rank INTEGER NOT NULL,
    category      TEXT NOT NULL,
    source        TEXT NOT NULL,
    language      TEXT NOT NULL DEFAULT '',
    file_path     TEXT NOT NULL,
    start_line    INTEGER NOT NULL,
    end_line      INTEGER NOT NULL,
    confidence    REAL NOT NULL,
    title         TEXT NOT NULL,
    has_patch     INTEGER NOT NULL DEFAULT 0,
    data          TEXT NOT NULL,
    PRIMARY KEY (scan_id, finding_id)
);
CREATE INDEX idx_findings_scan_sev ON findings(scan_id, severity_rank, file_path, start_line);
CREATE INDEX idx_findings_scan_file ON findings(scan_id, file_path);

CREATE TABLE scan_details (
    scan_id TEXT PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
    data    TEXT NOT NULL
);

CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

#: (version, description, SQL). Append only; never edit an applied migration.
MIGRATIONS: list[tuple[int, str, str]] = [(1, "initial schema", SCHEMA_V1)]

_SAFE_NAME = re.compile(r"^[A-Za-z0-9._-]+$")


class Database:
    def __init__(self, path: "os.PathLike[str] | str", migrations: Optional[Sequence[tuple[int, str, str]]] = None):
        self.path = Path(path)
        self.migrations = list(migrations if migrations is not None else MIGRATIONS)
        self._init_lock = threading.Lock()
        self._ready = False

    def _create_private_file(self, path: Path) -> None:
        """Make sure the database file exists with mode 0600 and is not a symlink."""
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(path, flags, 0o600)
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)  # tighten a file created with a wider mode by an older version
        finally:
            os.close(fd)

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=10.0, isolation_level=None)  # autocommit; we BEGIN explicitly
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 10000")
        return conn

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """One atomic transaction on a fresh connection: commit on success, roll back on any exception."""
        self.initialize()
        conn = self.connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            else:
                conn.execute("COMMIT")
        finally:
            conn.close()

    @contextmanager
    def read(self) -> Iterator[sqlite3.Connection]:
        self.initialize()
        conn = self.connect()
        try:
            yield conn
        finally:
            conn.close()

    def initialize(self) -> None:
        if self._ready:
            return
        with self._init_lock:
            if self._ready:
                return
            try:
                ensure_private_dir(self.path.parent)
                self._create_private_file(self.path)
            except OSError as exc:
                raise SchemaError(f"cannot prepare the database location: {exc.strerror or exc}") from exc
            self._migrate()
            self._ready = True

    def schema_version(self, conn: Optional[sqlite3.Connection] = None) -> int:
        own = conn is None
        conn = conn or self.connect()
        try:
            return int(conn.execute("PRAGMA user_version").fetchone()[0])
        finally:
            if own:
                conn.close()

    def _migrate(self) -> None:
        latest = max((v for v, _, _ in self.migrations), default=0)
        conn = self.connect()
        try:
            try:
                current = int(conn.execute("PRAGMA user_version").fetchone()[0])
                conn.execute("SELECT count(*) FROM sqlite_master").fetchone()  # raises on a corrupt / non-database file
            except sqlite3.DatabaseError as exc:
                raise SchemaError(f"{self.path.name} is not a usable CodeGuard database: {exc}") from exc
            if current > latest:
                raise SchemaError(f"the database was created by a newer CodeGuard (schema v{current}, this build supports "
                                  f"v{latest}); refusing to touch it. Upgrade CodeGuard or choose another data directory.")
            pending = [m for m in sorted(self.migrations) if m[0] > current]
            if not pending:
                return
            if current > 0:
                self._backup_before_migration(conn, current)
            for version, description, sql in pending:
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    for statement in _split_statements(sql):
                        conn.execute(statement)
                    conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, "
                                 "description TEXT NOT NULL, applied_at TEXT NOT NULL)")
                    conn.execute("INSERT INTO schema_migrations VALUES (?, ?, ?)", (version, description, utcnow_iso()))
                    conn.execute(f"PRAGMA user_version = {int(version)}")  # int() — never interpolate untrusted text
                    conn.execute("COMMIT")
                except BaseException as exc:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK")
                    if isinstance(exc, sqlite3.Error):
                        raise SchemaError(f"migration {version} ({description}) failed and was rolled back: {exc}") from exc
                    raise
        finally:
            conn.close()

    def _backup_before_migration(self, conn: sqlite3.Connection, version: int) -> Path:
        """Copy the live database (consistent, via SQLite's backup API) to <name>.premigrate-v<N>.bak, mode 0600."""
        dest = self.path.with_name(f"{self.path.name}.premigrate-v{version}.bak")
        if not _SAFE_NAME.match(dest.name):
            raise SchemaError("unsafe database file name")
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        os.close(os.open(dest, flags, 0o600))
        target = sqlite3.connect(str(dest))
        try:
            conn.backup(target)
        finally:
            target.close()
        if hasattr(os, "chmod"):
            os.chmod(dest, 0o600)
        return dest


def _split_statements(script: str) -> list[str]:
    """Split a migration script on ';' (our migrations contain no semicolons inside string literals)."""
    return [s.strip() for s in script.split(";") if s.strip()]

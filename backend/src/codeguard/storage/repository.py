"""Scan history repository. Plain dicts in, plain dicts out; every statement is parameterised."""
from __future__ import annotations

import json
import sqlite3
from typing import Any, Iterable, Optional, Sequence

from ..core.models import SEVERITY_ORDER
from .database import Database

TERMINAL_STATES = ("completed", "failed", "cancelled")
_SEVERITY_RANK = {s.value: i for i, s in enumerate(SEVERITY_ORDER)}
_JSON_COLS = {"exclude_patterns", "severity_counts", "errors", "warnings"}
_UPDATABLE = {"status", "stage", "root_name", "root_path", "ai_enabled", "model", "provider", "started_at", "completed_at",
              "files_discovered", "files_scanned", "findings_count", "severity_counts", "errors", "warnings", "tool_version"}
_INSERT_COLS = ["id", "status", "stage", "mode", "target_path", "root_name", "root_path", "ai_enabled", "model", "provider",
                "exclude_patterns", "created_at", "started_at", "completed_at", "files_discovered", "files_scanned",
                "findings_count", "severity_counts", "errors", "warnings", "tool_version"]


def _like(term: str) -> str:
    """Escape LIKE wildcards so user search text matches literally (used with ESCAPE '\\')."""
    return "%" + term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def _scan_dict(row: sqlite3.Row) -> dict[str, Any]:
    d = dict(row)
    for col in _JSON_COLS:
        d[col] = json.loads(d[col]) if d.get(col) else ([] if col != "severity_counts" else {})
    d["ai_enabled"] = bool(d["ai_enabled"])
    return d


class ScanRepository:
    def __init__(self, db: Database):
        self.db = db
        with db.read() as conn:
            try:
                conn.execute("SELECT json_extract('{\"a\":1}', '$.a')").fetchone()
                self._json1 = True
            except sqlite3.Error:
                self._json1 = False

    # ------------------------------------------------------------------ scans
    def create_scan(self, meta: dict[str, Any]) -> None:
        values = []
        for col in _INSERT_COLS:
            v = meta.get(col)
            if col in _JSON_COLS:
                v = json.dumps(v if v is not None else ({} if col == "severity_counts" else []))
            elif col == "ai_enabled":
                v = int(bool(v))
            elif v is None and col in {"stage", "root_name", "root_path", "model", "provider", "tool_version"}:
                v = "queued" if col == "stage" else ""
            elif v is None and col in {"files_discovered", "files_scanned", "findings_count"}:
                v = 0
            values.append(v)
        with self.db.transaction() as conn:
            conn.execute(f"INSERT INTO scans ({', '.join(_INSERT_COLS)}) VALUES ({', '.join('?' * len(_INSERT_COLS))})", values)

    def update_scan(self, scan_id: str, **fields: Any) -> None:
        bad = set(fields) - _UPDATABLE
        if bad:
            raise ValueError(f"cannot update columns: {sorted(bad)}")
        if not fields:
            return
        sets, values = [], []
        for col, v in fields.items():
            sets.append(f"{col} = ?")
            values.append(json.dumps(v) if col in _JSON_COLS else (int(bool(v)) if col == "ai_enabled" else v))
        with self.db.transaction() as conn:
            conn.execute(f"UPDATE scans SET {', '.join(sets)} WHERE id = ?", [*values, scan_id])

    def get_scan(self, scan_id: str) -> Optional[dict[str, Any]]:
        with self.db.read() as conn:
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return _scan_dict(row) if row else None

    def list_scans(self, limit: int = 50, offset: int = 0) -> tuple[list[dict[str, Any]], int]:
        with self.db.read() as conn:
            total = conn.execute("SELECT count(*) FROM scans").fetchone()[0]
            rows = conn.execute("SELECT * FROM scans ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?",
                                (int(limit), int(offset))).fetchall()
        return [_scan_dict(r) for r in rows], int(total)

    def delete_scan(self, scan_id: str) -> bool:
        with self.db.transaction() as conn:
            return conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,)).rowcount > 0  # findings/details cascade

    def clear_history(self, keep_ids: Iterable[str] = ()) -> int:
        keep = list(keep_ids)
        with self.db.transaction() as conn:
            if keep:
                return conn.execute(f"DELETE FROM scans WHERE id NOT IN ({', '.join('?' * len(keep))})", keep).rowcount
            return conn.execute("DELETE FROM scans").rowcount

    def prune(self, keep: int, protect: Sequence[str] = ()) -> int:
        """Delete the oldest finished scans beyond ``keep`` (never touches queued/running ones or ``protect``)."""
        with self.db.transaction() as conn:
            rows = conn.execute("SELECT id FROM scans WHERE status IN ('completed','failed','cancelled') "
                                "ORDER BY created_at DESC, rowid DESC LIMIT -1 OFFSET ?", (int(max(keep, 0)),)).fetchall()
            doomed = [r["id"] for r in rows if r["id"] not in set(protect)]
            for sid in doomed:
                conn.execute("DELETE FROM scans WHERE id = ?", (sid,))
            return len(doomed)

    def mark_interrupted(self, when: str) -> int:
        """Scans left non-terminal by a crash/restart can never finish: mark them failed."""
        with self.db.transaction() as conn:
            return conn.execute(
                "UPDATE scans SET status='failed', stage='failed', completed_at=?, errors=? "
                "WHERE status NOT IN ('completed','failed','cancelled')",
                (when, json.dumps(["Interrupted: the CodeGuard backend stopped before this scan finished."]))).rowcount

    # ------------------------------------------------------------------ results
    def save_results(self, scan_id: str, findings: Sequence[dict[str, Any]], details: dict[str, Any]) -> None:
        """Replace this scan's findings/details atomically. ``findings`` are already redacted, without patch bodies."""
        with self.db.transaction() as conn:
            conn.execute("DELETE FROM findings WHERE scan_id = ?", (scan_id,))
            conn.executemany(
                "INSERT INTO findings (scan_id, finding_id, severity, severity_rank, category, source, language, file_path, "
                "start_line, end_line, confidence, title, has_patch, data) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                [(scan_id, f["finding_id"], f["severity"], _SEVERITY_RANK[f["severity"]], f["category"], f["source"],
                  f.get("language", ""), f["file_path"], f["start_line"], f["end_line"], f["confidence"], f["title"],
                  int(bool(f.get("has_patch"))), json.dumps(f["data"])) for f in findings])
            conn.execute("INSERT OR REPLACE INTO scan_details (scan_id, data) VALUES (?, ?)", (scan_id, json.dumps(details)))

    def get_details(self, scan_id: str) -> Optional[dict[str, Any]]:
        with self.db.read() as conn:
            row = conn.execute("SELECT data FROM scan_details WHERE scan_id = ?", (scan_id,)).fetchone()
        return json.loads(row["data"]) if row else None

    @staticmethod
    def _finding_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {"finding_id": row["finding_id"], "language": row["language"], "has_patch": bool(row["has_patch"]),
                "data": json.loads(row["data"])}

    def query_findings(self, scan_id: str, *, severities: Sequence[str] = (), categories: Sequence[str] = (),
                       sources: Sequence[str] = (), file: Optional[str] = None, min_confidence: Optional[float] = None,
                       max_confidence: Optional[float] = None, search: Optional[str] = None, page: int = 1,
                       page_size: int = 50, language: Optional[str] = None, sort: str = "severity") -> tuple[list[dict[str, Any]], int]:
        where, args = ["scan_id = ?"], [scan_id]
        for col, values in (("severity", severities), ("category", categories), ("source", sources)):
            if values:
                where.append(f"{col} IN ({', '.join('?' * len(values))})")
                args.extend(values)
        if file:
            where.append("file_path LIKE ? ESCAPE '\\'")
            args.append(_like(file))
        if min_confidence is not None:
            where.append("confidence >= ?")
            args.append(float(min_confidence))
        if max_confidence is not None:
            where.append("confidence <= ?")
            args.append(float(max_confidence))
        if search:
            like = _like(search)
            parts = ["title LIKE ? ESCAPE '\\'", "file_path LIKE ? ESCAPE '\\'"]
            args.extend([like, like])
            if self._json1:
                parts += ["json_extract(data, '$.explanation') LIKE ? ESCAPE '\\'", "json_extract(data, '$.rule_id') LIKE ? ESCAPE '\\'"]
                args.extend([like, like])
            where.append("(" + " OR ".join(parts) + ")")
        if language:
            where.append("language = ?")
            args.append(language)
        orders = {"severity": "severity_rank, file_path, start_line, finding_id",
                  "file": "file_path, start_line, severity_rank, finding_id",
                  "confidence": "confidence DESC, severity_rank, file_path, start_line, finding_id",
                  "title": "title COLLATE NOCASE, file_path, start_line, finding_id"}
        if sort not in orders:
            raise ValueError("unsupported finding sort")
        order = orders[sort]
        clause = " AND ".join(where)
        with self.db.read() as conn:
            total = conn.execute(f"SELECT count(*) FROM findings WHERE {clause}", args).fetchone()[0]
            rows = conn.execute(f"SELECT * FROM findings WHERE {clause} ORDER BY {order} "
                                "LIMIT ? OFFSET ?", [*args, int(page_size), int((page - 1) * page_size)]).fetchall()
        return [self._finding_dict(r) for r in rows], int(total)

    def get_finding(self, scan_id: str, finding_id: str) -> Optional[dict[str, Any]]:
        with self.db.read() as conn:
            row = conn.execute("SELECT * FROM findings WHERE scan_id = ? AND finding_id = ?", (scan_id, finding_id)).fetchone()
        return self._finding_dict(row) if row else None

    def all_findings(self, scan_id: str) -> list[dict[str, Any]]:
        with self.db.read() as conn:
            rows = conn.execute("SELECT * FROM findings WHERE scan_id = ? ORDER BY severity_rank, file_path, start_line, finding_id",
                                (scan_id,)).fetchall()
        return [self._finding_dict(r) for r in rows]

    def distinct_files(self, scan_id: str) -> list[str]:
        with self.db.read() as conn:
            return [r[0] for r in conn.execute("SELECT DISTINCT file_path FROM findings WHERE scan_id = ? ORDER BY file_path", (scan_id,))]

    # ------------------------------------------------------------------ settings
    def get_settings(self) -> dict[str, Any]:
        with self.db.read() as conn:
            return {r["key"]: json.loads(r["value"]) for r in conn.execute("SELECT key, value FROM settings")}

    def set_settings(self, values: dict[str, Any]) -> None:
        with self.db.transaction() as conn:
            conn.executemany("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
                             [(k, json.dumps(v)) for k, v in values.items()])

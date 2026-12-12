"""Scan history storage.

What is stored: scan metadata, per-file name/line-count/hash, and the findings
(with *redacted* evidence lines and explanations). Source code is NOT stored.

Where: a local SQLite file on the machine running CodeGuard
(``CODEGUARD_DATA_DIR`` or ``./.codeguard_data/history.db``). Nothing is uploaded.
If you deploy CodeGuard on a shared server, every visitor would share that file,
so use ``CODEGUARD_HISTORY=session`` there (in-memory, per browser session).
"""
from __future__ import annotations

import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any, Dict, List, Optional

MAX_SCANS = 200


def default_data_dir() -> Path:
    return Path(os.getenv("CODEGUARD_DATA_DIR") or Path(__file__).resolve().parent.parent / ".codeguard_data")


def _summary(scan: Dict[str, Any]) -> Dict[str, Any]:
    counts = scan.get("summary", {}).get("by_severity", {})
    return {
        "scan_id": scan["scan_id"], "created_at": scan["created_at"], "name": scan.get("name", ""), "mode": scan.get("mode", ""),
        "total": scan.get("summary", {}).get("total", len(scan.get("findings", []))), "files": len(scan.get("files", [])),
        "critical": counts.get("Critical", 0), "high": counts.get("High", 0), "medium": counts.get("Medium", 0),
        "low": counts.get("Low", 0), "informational": counts.get("Informational", 0), "has_ai": bool(scan.get("ai_review")),
    }


class MemoryHistoryStore:
    """Per-session history (lost when the session ends)."""

    kind = "session"
    location = "browser session memory (cleared when the tab/session ends)"

    def __init__(self) -> None:
        self._scans: Dict[str, Dict[str, Any]] = {}

    def save(self, scan: Dict[str, Any]) -> None:
        self._scans[scan["scan_id"]] = json.loads(json.dumps(scan))
        while len(self._scans) > MAX_SCANS:
            self._scans.pop(min(self._scans, key=lambda k: self._scans[k]["created_at"]))

    def list_scans(self) -> List[Dict[str, Any]]:
        return sorted((_summary(s) for s in self._scans.values()), key=lambda s: s["created_at"], reverse=True)

    def all_scans(self) -> List[Dict[str, Any]]:
        return sorted(self._scans.values(), key=lambda s: s["created_at"])

    def get(self, scan_id: str) -> Optional[Dict[str, Any]]:
        scan = self._scans.get(scan_id)
        return json.loads(json.dumps(scan)) if scan else None

    def attach_ai_review(self, scan_id: str, ai_review: Dict[str, Any]) -> bool:
        if scan_id in self._scans:
            self._scans[scan_id]["ai_review"] = ai_review
            return True
        return False

    def delete(self, scan_id: str) -> bool:
        return self._scans.pop(scan_id, None) is not None

    def clear(self) -> int:
        n = len(self._scans)
        self._scans.clear()
        return n

    def count(self) -> int:
        return len(self._scans)


class HistoryStore(MemoryHistoryStore):
    """SQLite-backed history on local disk."""

    kind = "local"

    def __init__(self, path: Optional[Path] = None) -> None:
        self.path = Path(path) if path else default_data_dir() / "history.db"
        self.location = str(self.path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.path.parent, 0o700)
        except OSError:
            pass
        with self._connect() as db:
            db.execute("CREATE TABLE IF NOT EXISTS scans (id TEXT PRIMARY KEY, created_at TEXT NOT NULL, name TEXT, mode TEXT, total INTEGER, payload TEXT NOT NULL)")
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def _connect(self):
        return closing_conn(sqlite3.connect(self.path, timeout=10))

    def save(self, scan: Dict[str, Any]) -> None:
        payload = json.dumps(scan, ensure_ascii=False)
        with self._connect() as db:
            db.execute("INSERT OR REPLACE INTO scans VALUES (?,?,?,?,?,?)",
                       (scan["scan_id"], scan["created_at"], scan.get("name", ""), scan.get("mode", ""), len(scan.get("findings", [])), payload))
            db.execute("DELETE FROM scans WHERE id NOT IN (SELECT id FROM scans ORDER BY created_at DESC LIMIT ?)", (MAX_SCANS,))

    def _rows(self):
        with self._connect() as db:
            return db.execute("SELECT payload FROM scans ORDER BY created_at DESC").fetchall()

    def list_scans(self) -> List[Dict[str, Any]]:
        return [_summary(json.loads(r[0])) for r in self._rows()]

    def all_scans(self) -> List[Dict[str, Any]]:
        return [json.loads(r[0]) for r in reversed(self._rows())]

    def get(self, scan_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as db:
            row = db.execute("SELECT payload FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def attach_ai_review(self, scan_id: str, ai_review: Dict[str, Any]) -> bool:
        scan = self.get(scan_id)
        if not scan:
            return False
        scan["ai_review"] = ai_review
        self.save(scan)
        return True

    def delete(self, scan_id: str) -> bool:
        with self._connect() as db:
            return db.execute("DELETE FROM scans WHERE id = ?", (scan_id,)).rowcount > 0

    def clear(self) -> int:
        with self._connect() as db:
            return db.execute("DELETE FROM scans").rowcount

    def count(self) -> int:
        with self._connect() as db:
            return db.execute("SELECT COUNT(*) FROM scans").fetchone()[0]


class closing_conn:
    """sqlite3 connection that commits on success and always closes."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    def __enter__(self) -> sqlite3.Connection:
        return self.conn

    def __exit__(self, exc_type, exc, tb) -> None:
        try:
            self.conn.commit() if exc_type is None else self.conn.rollback()
        finally:
            self.conn.close()


def open_store(kind: Optional[str] = None):
    kind = (kind or os.getenv("CODEGUARD_HISTORY", "local")).lower()
    if kind == "session":
        return MemoryHistoryStore()
    try:
        return HistoryStore()
    except (OSError, sqlite3.Error):
        return MemoryHistoryStore()  # read-only disk: fall back rather than crash


def compare_scans(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    """Diff two stored scans by stable finding ID (rule + file + evidence)."""
    old_map = {f["id"]: f for f in old.get("findings", [])}
    new_map = {f["id"]: f for f in new.get("findings", [])}
    added = [new_map[i] for i in new_map if i not in old_map]
    resolved = [old_map[i] for i in old_map if i not in new_map]
    persisting = [new_map[i] for i in new_map if i in old_map]
    return {"new": added, "resolved": resolved, "persisting": persisting,
            "old_total": len(old_map), "new_total": len(new_map)}

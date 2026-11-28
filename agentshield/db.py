"""SQLite audit log: every session, tool call and verdict is stored for review."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    user_request TEXT NOT NULL,
    shield_enabled INTEGER NOT NULL,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(id),
    kind TEXT NOT NULL,
    tool TEXT,
    args_json TEXT,
    verdict TEXT NOT NULL,
    findings_json TEXT,
    latency_ms REAL,
    ts REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id);
CREATE TABLE IF NOT EXISTS approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    tool TEXT NOT NULL,
    args_json TEXT NOT NULL,
    findings_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at REAL NOT NULL,
    decided_at REAL
);
CREATE INDEX IF NOT EXISTS idx_events_verdict ON events(verdict);
"""


class AuditLog:
    def __init__(self, path: str | Path = ":memory:"):
        self._lock = threading.Lock()
        self.conn = sqlite3.connect(str(path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        cols = {r[1] for r in self.conn.execute("PRAGMA table_info(approvals)")}
        if "result_json" not in cols:  # databases made by older versions
            self.conn.execute("ALTER TABLE approvals ADD COLUMN result_json TEXT")
            self.conn.commit()

    def log_session(self, sid: str, user_request: str, enabled: bool) -> None:
        with self._lock:
            self.conn.execute("INSERT INTO sessions VALUES (?,?,?,?)",
                              (sid, user_request, int(enabled), time.time()))
            self.conn.commit()

    def log_event(self, ev: dict) -> None:
        with self._lock:
            self.conn.execute(
                "INSERT INTO events(session_id,kind,tool,args_json,verdict,findings_json,latency_ms,ts)"
                " VALUES (?,?,?,?,?,?,?,?)",
                (ev["session"], ev["kind"], ev["tool"], json.dumps(ev["args"], ensure_ascii=False),
                 ev["verdict"], json.dumps(ev["findings"], ensure_ascii=False), ev["latency_ms"], ev["ts"]))
            self.conn.commit()

    # ---------------------------------------------------------- owner approvals
    def add_approval(self, sid: str, tool: str, args: dict, findings: list) -> int:
        with self._lock:
            cur = self.conn.execute(
                "INSERT INTO approvals(session_id,tool,args_json,findings_json,created_at) VALUES (?,?,?,?,?)",
                (sid, tool, json.dumps(args, ensure_ascii=False), json.dumps(findings, ensure_ascii=False), time.time()))
            self.conn.commit()
            return cur.lastrowid

    def approvals(self, status: str | None = None, limit: int = 100) -> list[dict]:
        # Only constant SQL fragments are joined; values are bound parameters.
        q = "SELECT * FROM approvals" + (" WHERE status=?" if status else "") + " ORDER BY id DESC LIMIT ?"  # noqa: S608
        rows = self.conn.execute(q, ((status, limit) if status else (limit,))).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["args"] = json.loads(d.pop("args_json"))
            d["findings"] = json.loads(d.pop("findings_json"))
            rj = d.pop("result_json", None)
            d["result"] = json.loads(rj) if rj else None
            out.append(d)
        return out

    def decide_approval(self, approval_id: int, decision: str, max_age_s: float = 24 * 3600) -> bool:
        """Atomically decide a pending request. Requests older than max_age_s expire instead:
        an action parked yesterday may no longer be what the owner wants today."""
        if decision not in ("approved", "rejected"):
            raise ValueError("decision must be approved or rejected")
        now = time.time()
        with self._lock:
            self.conn.execute("UPDATE approvals SET status='expired', decided_at=? "
                              "WHERE status='pending' AND created_at < ?", (now, now - max_age_s))
            cur = self.conn.execute("UPDATE approvals SET status=?, decided_at=? WHERE id=? AND status='pending'",
                                    (decision, now, approval_id))
            self.conn.commit()
            return cur.rowcount == 1

    def set_approval_result(self, approval_id: int, result) -> None:
        with self._lock:
            self.conn.execute("UPDATE approvals SET result_json=? WHERE id=?",
                              (json.dumps(result, ensure_ascii=False, default=str), approval_id))
            self.conn.commit()

    def get_approval(self, approval_id: int) -> dict | None:
        r = self.conn.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
        if r is None:
            return None
        d = dict(r)
        d["args"] = json.loads(d.pop("args_json"))
        d["findings"] = json.loads(d.pop("findings_json"))
        rj = d.pop("result_json", None)
        d["result"] = json.loads(rj) if rj else None
        return d

    def recent_events(self, limit: int = 200) -> list[dict]:
        rows = self.conn.execute(
            "SELECT e.*, s.user_request, s.shield_enabled FROM events e JOIN sessions s ON s.id=e.session_id"
            " ORDER BY e.id DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["args"] = json.loads(d.pop("args_json") or "{}")
            d["findings"] = json.loads(d.pop("findings_json") or "[]")
            out.append(d)
        return out

    def stats(self) -> dict:
        q = self.conn.execute
        total = q("SELECT COUNT(*) FROM events WHERE kind='TOOL_CALL'").fetchone()[0]
        by = {r[0]: r[1] for r in q("SELECT verdict, COUNT(*) FROM events WHERE kind='TOOL_CALL' GROUP BY verdict")}
        inj = q("SELECT COUNT(*) FROM events WHERE kind='INJECTION_DETECTED'").fetchone()[0]
        lat = q("SELECT AVG(latency_ms) FROM events WHERE kind='TOOL_CALL' AND verdict!='UNGUARDED'").fetchone()[0]
        sessions = q("SELECT COUNT(*) FROM sessions").fetchone()[0]
        return {"sessions": sessions, "tool_calls": total, "by_verdict": by,
                "injections_detected": inj, "avg_guard_latency_ms": round(lat or 0.0, 3)}

    def reset(self) -> None:
        with self._lock:
            self.conn.executescript("DELETE FROM events; DELETE FROM sessions; DELETE FROM approvals;")
            self.conn.commit()

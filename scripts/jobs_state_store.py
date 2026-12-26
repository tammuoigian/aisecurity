#!/usr/bin/env python3
"""
jobs_state_store.py — SQLite WAL Persistent Job State, Orphan Reaper & Human-Reaction Queue (v14.0)
Inspired by OrchestratorInc/agent-orchestrator's local SQLite daemon architecture:
  1. Atomic SQLite WAL persistence for portal JOBS (eliminates JSON overwrite races).
  2. Orphan Reaper: marks stale/orphaned RUNNING jobs as INTERRUPTED on restart or timeout.
  3. Structured Human-Input / Reaction Queue: tracks CRITICAL/KEV/RH:X items awaiting
     Quản trị An ninh / IT SecOps acknowledgement (zero autonomous risky actions).
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

DATA_DIR = Path(os.environ.get("AISEC_DATA_DIR", "/opt/acefoods-ai-secops/data"))
DB_PATH = DATA_DIR / "orchestrator_state.db"
_LOCK = threading.Lock()


def _connect(db_path: Path = DB_PATH) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=10)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.row_factory = sqlite3.Row
    return conn


def init_store(db_path: Path = DB_PATH) -> None:
    with _LOCK:
        conn = _connect(db_path)
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS jobs (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    status TEXT NOT NULL,
                    progress INTEGER DEFAULT 0,
                    step_label TEXT DEFAULT '',
                    started TEXT DEFAULT '',
                    started_ts REAL DEFAULT 0,
                    finished TEXT DEFAULT '',
                    finished_ts REAL,
                    rc INTEGER,
                    payload_json TEXT NOT NULL,
                    updated_ts REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status);

                CREATE TABLE IF NOT EXISTS reactions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    kind TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    target TEXT DEFAULT '',
                    details_json TEXT DEFAULT '{}',
                    status TEXT NOT NULL DEFAULT 'PENDING',
                    created_at TEXT NOT NULL,
                    resolved_at TEXT,
                    resolved_by TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_reactions_status ON reactions(status);
                """
            )
            conn.commit()
        finally:
            conn.close()


def upsert_job(job: Dict[str, Any], db_path: Path = DB_PATH) -> None:
    """Atomically persist a single job record to SQLite WAL."""
    init_store(db_path)
    jid = str(job.get("id") or "")
    if not jid:
        return
    with _LOCK:
        conn = _connect(db_path)
        try:
            conn.execute(
                """
                INSERT INTO jobs (id, title, status, progress, step_label, started, started_ts, finished, finished_ts, rc, payload_json, updated_ts)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    title=excluded.title,
                    status=excluded.status,
                    progress=excluded.progress,
                    step_label=excluded.step_label,
                    finished=excluded.finished,
                    finished_ts=excluded.finished_ts,
                    rc=excluded.rc,
                    payload_json=excluded.payload_json,
                    updated_ts=excluded.updated_ts
                """,
                (
                    jid,
                    str(job.get("title") or ""),
                    str(job.get("status") or "UNKNOWN"),
                    int(job.get("progress") or 0),
                    str(job.get("step_label") or ""),
                    str(job.get("started") or ""),
                    float(job.get("started_ts") or 0.0),
                    str(job.get("finished") or ""),
                    job.get("finished_ts"),
                    job.get("rc"),
                    json.dumps(job, ensure_ascii=False),
                    time.time(),
                ),
            )
            conn.commit()
        finally:
            conn.close()


def load_all_jobs_and_reap(db_path: Path = DB_PATH) -> Dict[str, Dict[str, Any]]:
    """Load persisted jobs on startup and reap any orphaned RUNNING jobs -> INTERRUPTED."""
    init_store(db_path)
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    now_ts = time.time()
    out: Dict[str, Dict[str, Any]] = {}
    with _LOCK:
        conn = _connect(db_path)
        try:
            rows = conn.execute("SELECT id, status, payload_json FROM jobs ORDER BY started_ts DESC LIMIT 200").fetchall()
            reaped_ids: List[str] = []
            for r in rows:
                try:
                    j = json.loads(r["payload_json"])
                except Exception:
                    continue
                if j.get("status") == "RUNNING":
                    j["status"] = "INTERRUPTED"
                    j["finished"] = j.get("finished") or now_str
                    j["finished_ts"] = j.get("finished_ts") or now_ts
                    j["step_label"] = "Reaped (service restarted)"
                    reaped_ids.append(r["id"])
                    conn.execute(
                        "UPDATE jobs SET status='INTERRUPTED', finished=?, finished_ts=?, step_label=?, payload_json=?, updated_ts=? WHERE id=?",
                        (j["finished"], j["finished_ts"], j["step_label"], json.dumps(j, ensure_ascii=False), now_ts, r["id"]),
                    )
                out[r["id"]] = j
            if reaped_ids:
                conn.commit()
        finally:
            conn.close()
    return out


def reap_stale_running_jobs(max_age_sec: int = 3600, active_pids: Optional[set] = None, db_path: Path = DB_PATH) -> int:
    """Reap jobs stuck in RUNNING longer than max_age_sec without an active subprocess."""
    init_store(db_path)
    cutoff = time.time() - max_age_sec
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    now_ts = time.time()
    active = active_pids or set()
    reaped = 0
    with _LOCK:
        conn = _connect(db_path)
        try:
            rows = conn.execute("SELECT id, payload_json FROM jobs WHERE status='RUNNING' AND started_ts < ?", (cutoff,)).fetchall()
            for r in rows:
                if r["id"] in active:
                    continue
                try:
                    j = json.loads(r["payload_json"])
                except Exception:
                    continue
                j["status"] = "INTERRUPTED"
                j["finished"] = now_str
                j["finished_ts"] = now_ts
                j["step_label"] = "Reaped (orphan timeout)"
                conn.execute(
                    "UPDATE jobs SET status='INTERRUPTED', finished=?, finished_ts=?, step_label=?, payload_json=?, updated_ts=? WHERE id=?",
                    (now_str, now_ts, j["step_label"], json.dumps(j, ensure_ascii=False), now_ts, r["id"]),
                )
                reaped += 1
            if reaped:
                conn.commit()
        finally:
            conn.close()
    return reaped


def add_reaction(kind: str, severity: str, title: str, target: str = "", details: Optional[Dict[str, Any]] = None, db_path: Path = DB_PATH) -> Dict[str, Any]:
    """Queue a structured event requiring human SecOps attention (e.g. CISA KEV, CRITICAL, RH:X)."""
    init_store(db_path)
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with _LOCK:
        conn = _connect(db_path)
        try:
            cur = conn.execute(
                "INSERT INTO reactions (kind, severity, title, target, details_json, status, created_at) VALUES (?, ?, ?, ?, ?, 'PENDING', ?)",
                (kind, severity.upper(), title, target, json.dumps(details or {}, ensure_ascii=False), now_str),
            )
            rid = cur.lastrowid
            conn.commit()
        finally:
            conn.close()
    return {"id": rid, "kind": kind, "severity": severity.upper(), "title": title, "target": target, "status": "PENDING", "created_at": now_str}


def resolve_reaction(reaction_id: int, actor: str = "admin", status: str = "ACKNOWLEDGED", db_path: Path = DB_PATH) -> Dict[str, Any]:
    init_store(db_path)
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    st = status.upper() if status.upper() in ("ACKNOWLEDGED", "RESOLVED", "DISMISSED") else "ACKNOWLEDGED"
    with _LOCK:
        conn = _connect(db_path)
        try:
            conn.execute(
                "UPDATE reactions SET status=?, resolved_at=?, resolved_by=? WHERE id=?",
                (st, now_str, actor, int(reaction_id)),
            )
            conn.commit()
        finally:
            conn.close()
    return {"ok": True, "id": int(reaction_id), "status": st, "resolved_by": actor, "resolved_at": now_str}


def get_orchestrator_state(db_path: Path = DB_PATH) -> Dict[str, Any]:
    """Return live summary of SQLite job state + pending human reactions."""
    init_store(db_path)
    with _LOCK:
        conn = _connect(db_path)
        try:
            job_counts = dict(conn.execute("SELECT status, COUNT(*) FROM jobs GROUP BY status").fetchall())
            total_jobs = sum(job_counts.values())
            rx_counts = dict(conn.execute("SELECT status, COUNT(*) FROM reactions GROUP BY status").fetchall())
            pending_rows = conn.execute(
                "SELECT id, kind, severity, title, target, status, created_at FROM reactions WHERE status='PENDING' ORDER BY id DESC LIMIT 20"
            ).fetchall()
        finally:
            conn.close()
    return {
        "ok": True,
        "db_path": str(db_path),
        "journal_mode": "WAL",
        "jobs_total": total_jobs,
        "jobs_by_status": job_counts,
        "reactions_by_status": rx_counts,
        "pending_reactions": [dict(r) for r in pending_rows],
    }

"""
ir_case_manager.py — AI Security Audit Platform v7.10.0
Lightweight Incident Response Case Manager (SQLite — 0 extra RAM) + TheHive 5 Alert Webhook Exporter.
Replaces the 8-12GB Cassandra/Elasticsearch stack of full TheHive 5 on single-node 32GB hosts,
while staying 100% API-compatible with TheHive 5 (/api/v1/alert) when you later connect a dedicated SOC server.
"""
import json
import sqlite3
import urllib.request
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

VALID_STATUSES = ("Open", "Investigating", "Contained", "Closed")
THEHIVE_SEV_MAP = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def init_ir_db(db_path: Path) -> None:
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ir_cases (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'HIGH',
                status TEXT NOT NULL DEFAULT 'Open',
                owner TEXT DEFAULT 'soc-admin',
                report_folder TEXT DEFAULT '',
                description TEXT DEFAULT '',
                observables_json TEXT DEFAULT '[]',
                evidence_sha256 TEXT DEFAULT '',
                thehive_exported_at TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ir_case_notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id TEXT NOT NULL,
                author TEXT NOT NULL,
                note TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


def _row_to_case(r: tuple) -> Dict[str, Any]:
    try:
        obs = json.loads(r[7] or "[]")
    except Exception:
        obs = []
    return {
        "id": r[0],
        "title": r[1],
        "severity": r[2],
        "status": r[3],
        "owner": r[4],
        "report_folder": r[5],
        "description": r[6],
        "observables": obs,
        "evidence_sha256": r[8],
        "thehive_exported_at": r[9],
        "created_at": r[10],
        "updated_at": r[11],
    }


def list_cases(db_path: Path, status: str = "") -> List[Dict[str, Any]]:
    init_ir_db(db_path)
    conn = sqlite3.connect(str(db_path))
    try:
        if status and status in VALID_STATUSES:
            rows = conn.execute("SELECT * FROM ir_cases WHERE status=? ORDER BY updated_at DESC LIMIT 100", (status,)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM ir_cases ORDER BY updated_at DESC LIMIT 100").fetchall()
        return [_row_to_case(r) for r in rows]
    finally:
        conn.close()


def get_case(db_path: Path, case_id: str) -> Optional[Dict[str, Any]]:
    init_ir_db(db_path)
    conn = sqlite3.connect(str(db_path))
    try:
        r = conn.execute("SELECT * FROM ir_cases WHERE id=?", (case_id,)).fetchone()
        if not r:
            return None
        case = _row_to_case(r)
        notes = conn.execute("SELECT author, note, created_at FROM ir_case_notes WHERE case_id=? ORDER BY id ASC", (case_id,)).fetchall()
        case["notes"] = [{"author": n[0], "note": n[1], "created_at": n[2]} for n in notes]
        return case
    finally:
        conn.close()


def create_case(
    db_path: Path,
    title: str,
    severity: str = "HIGH",
    owner: str = "soc-admin",
    report_folder: str = "",
    description: str = "",
    observables: Optional[List[Dict[str, str]]] = None,
    evidence_sha256: str = "",
) -> Dict[str, Any]:
    init_ir_db(db_path)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cid = f"CASE-{datetime.now().strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
    sev = (severity or "HIGH").upper()
    if sev not in THEHIVE_SEV_MAP:
        sev = "HIGH"
    obs_json = json.dumps(observables or [], ensure_ascii=False)
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            INSERT INTO ir_cases(id, title, severity, status, owner, report_folder, description, observables_json, evidence_sha256, created_at, updated_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?)
            """,
            (cid, title.strip(), sev, "Open", owner, report_folder, description, obs_json, evidence_sha256, now, now),
        )
        conn.execute(
            "INSERT INTO ir_case_notes(case_id, author, note, created_at) VALUES(?,?,?,?)",
            (cid, owner, f"Khởi tạo Case sự cố từ {report_folder or 'manual'}.", now),
        )
        conn.commit()
    finally:
        conn.close()
    return get_case(db_path, cid) or {"id": cid}


def update_case(
    db_path: Path,
    case_id: str,
    status: str = "",
    owner: str = "",
    note: str = "",
    author: str = "soc-admin",
) -> Optional[Dict[str, Any]]:
    init_ir_db(db_path)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = sqlite3.connect(str(db_path))
    try:
        cur = conn.execute("SELECT id FROM ir_cases WHERE id=?", (case_id,)).fetchone()
        if not cur:
            return None
        if status and status in VALID_STATUSES:
            conn.execute("UPDATE ir_cases SET status=?, updated_at=? WHERE id=?", (status, now, case_id))
        if owner:
            conn.execute("UPDATE ir_cases SET owner=?, updated_at=? WHERE id=?", (owner, now, case_id))
        if note.strip():
            conn.execute(
                "INSERT INTO ir_case_notes(case_id, author, note, created_at) VALUES(?,?,?,?)",
                (case_id, author, note.strip(), now),
            )
            conn.execute("UPDATE ir_cases SET updated_at=? WHERE id=?", (now, case_id))
        conn.commit()
    finally:
        conn.close()
    return get_case(db_path, case_id)


def build_thehive_alert_payload(case: Dict[str, Any]) -> Dict[str, Any]:
    """Build a standard TheHive 5 (/api/v1/alert) JSON payload from an IR Case."""
    observables = []
    for o in case.get("observables") or []:
        if isinstance(o, dict) and o.get("data"):
            observables.append({
                "dataType": o.get("dataType", "other"),
                "data": str(o["data"]),
                "tlp": 2,
                "pap": 2,
                "message": o.get("message", "Attached from AI Security Audit Platform v7.10.0"),
            })
        elif isinstance(o, str) and o.strip():
            observables.append({"dataType": "other", "data": o.strip(), "tlp": 2, "pap": 2})

    desc = case.get("description") or ""
    if case.get("report_folder"):
        desc += f"\n\n- **Report Folder (`2810`):** `{case['report_folder']}`"
    if case.get("evidence_sha256"):
        desc += f"\n- **Ed25519 Manifest SHA-256:** `{case['evidence_sha256']}`"

    return {
        "type": "aisec-audit",
        "source": "AI-Security-Audit-Platform-v7.10",
        "sourceRef": case["id"],
        "title": case["title"],
        "description": desc.strip() or case["title"],
        "severity": THEHIVE_SEV_MAP.get(case.get("severity", "HIGH"), 3),
        "tlp": 2,
        "pap": 2,
        "tags": ["aisec-2810", case.get("status", "Open").lower(), case.get("severity", "HIGH").lower()],
        "observables": observables,
    }


def export_case_to_thehive(
    db_path: Path,
    case_id: str,
    thehive_url: str = "",
    thehive_api_key: str = "",
) -> Dict[str, Any]:
    case = get_case(db_path, case_id)
    if not case:
        return {"ok": False, "error": f"Case not found: {case_id}"}
    payload = build_thehive_alert_payload(case)
    if not thehive_url.strip():
        return {
            "ok": True,
            "mode": "payload_preview",
            "message": "Đã tạo JSON Alert chuẩn TheHive 5 (/api/v1/alert). Cung cấp TheHive URL + API Key để đẩy tự động.",
            "thehive_payload": payload,
        }
    try:
        req = urllib.request.Request(
            f"{thehive_url.rstrip('/')}/api/v1/alert",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {thehive_api_key.strip()}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            resp_body = resp.read().decode("utf-8", errors="replace")
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute("UPDATE ir_cases SET thehive_exported_at=?, updated_at=? WHERE id=?", (now, now, case_id))
            conn.commit()
        finally:
            conn.close()
        return {"ok": True, "mode": "pushed", "thehive_response": resp_body[:400], "thehive_payload": payload}
    except Exception as e:
        return {"ok": False, "mode": "push_failed", "error": str(e), "thehive_payload": payload}

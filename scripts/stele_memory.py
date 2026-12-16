"""
stele_memory.py — AI Security Audit Platform v7.12.0
"The Stele" — Cross-Session 3-Layer Fact-Intent Working Memory Graph (Pure Python + SQLite).
Inspired by the layered memory architecture of N1nEmAn/nvwabase (100% Defensive Audit Adaptation):
  - Layer 1 (Title Index): ~15 tokens/entry so local 8GB VRAM models scan 100 facts in ~1.5k tokens.
  - Layer 2 (Verified Summary): concise verified conclusion, status (VERIFIED|BENIGN_EXPECTED|STALE|RESOLVED), confidence.
  - Layer 3 (Evidence Pointer): direct path to signed report artifact (opened ONLY on drill-down).

Eliminates cross-session amnesia across scheduled scans, model switches, and server restarts.
"""
import hashlib
import json
import re
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional


def init_stele_db(db_path: Path) -> None:
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS stele_facts (
                id TEXT PRIMARY KEY,
                target TEXT NOT NULL,
                category TEXT NOT NULL DEFAULT 'general',
                layer1_title TEXT NOT NULL,
                layer2_summary TEXT NOT NULL,
                layer3_evidence TEXT DEFAULT '',
                status TEXT NOT NULL DEFAULT 'VERIFIED',
                confidence REAL NOT NULL DEFAULT 0.95,
                source_report TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS stele_intents (
                id TEXT PRIMARY KEY,
                target TEXT NOT NULL,
                title TEXT NOT NULL,
                priority TEXT NOT NULL DEFAULT 'P1',
                status TEXT NOT NULL DEFAULT 'OPEN',
                linked_fact_id TEXT DEFAULT '',
                notes TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_stele_facts_target ON stele_facts(target)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_stele_intents_target ON stele_intents(target)")
        conn.commit()
    finally:
        conn.close()


def _stable_id(prefix: str, target: str, key: str) -> str:
    h = hashlib.sha256(f"{target.lower().strip()}:{key.lower().strip()}".encode("utf-8")).hexdigest()[:10].upper()
    return f"{prefix}-{h}"


def upsert_fact(
    db_path: Path,
    target: str,
    layer1_title: str,
    layer2_summary: str,
    layer3_evidence: str = "",
    category: str = "infra",
    status: str = "VERIFIED",
    confidence: float = 0.95,
    source_report: str = "",
    fact_key: str = "",
) -> Dict[str, Any]:
    init_stele_db(db_path)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    fid = _stable_id("FACT", target, fact_key or layer1_title)
    st = (status or "VERIFIED").upper()
    if st not in ("VERIFIED", "BENIGN_EXPECTED", "STALE", "RESOLVED"):
        st = "VERIFIED"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            INSERT INTO stele_facts(id, target, category, layer1_title, layer2_summary, layer3_evidence, status, confidence, source_report, created_at, updated_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(id) DO UPDATE SET
                category=excluded.category,
                layer1_title=excluded.layer1_title,
                layer2_summary=excluded.layer2_summary,
                layer3_evidence=COALESCE(NULLIF(excluded.layer3_evidence,''), stele_facts.layer3_evidence),
                status=excluded.status,
                confidence=excluded.confidence,
                source_report=COALESCE(NULLIF(excluded.source_report,''), stele_facts.source_report),
                updated_at=excluded.updated_at
            """,
            (fid, target.strip(), category, layer1_title.strip()[:140], layer2_summary.strip()[:600], layer3_evidence.strip(), st, float(confidence), source_report.strip(), now, now),
        )
        conn.commit()
    finally:
        conn.close()
    return {"ok": True, "id": fid, "target": target, "layer1_title": layer1_title, "status": st}


def upsert_intent(
    db_path: Path,
    target: str,
    title: str,
    priority: str = "P1",
    status: str = "OPEN",
    linked_fact_id: str = "",
    notes: str = "",
    intent_key: str = "",
) -> Dict[str, Any]:
    init_stele_db(db_path)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    iid = _stable_id("INTENT", target, intent_key or title)
    st = (status or "OPEN").upper()
    if st not in ("OPEN", "IN_PROGRESS", "DONE"):
        st = "OPEN"
    prio = (priority or "P1").upper()
    if prio not in ("P0", "P1", "P2"):
        prio = "P1"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            INSERT INTO stele_intents(id, target, title, priority, status, linked_fact_id, notes, created_at, updated_at)
            VALUES(?,?,?,?,?,?,?,?,?)
            ON CONFLICT(id) DO UPDATE SET
                title=excluded.title,
                priority=excluded.priority,
                status=excluded.status,
                linked_fact_id=COALESCE(NULLIF(excluded.linked_fact_id,''), stele_intents.linked_fact_id),
                notes=COALESCE(NULLIF(excluded.notes,''), stele_intents.notes),
                updated_at=excluded.updated_at
            """,
            (iid, target.strip(), title.strip()[:180], prio, st, linked_fact_id.strip(), notes.strip()[:500], now, now),
        )
        conn.commit()
    finally:
        conn.close()
    return {"ok": True, "id": iid, "target": target, "title": title, "priority": prio, "status": st}


def recall_stele(db_path: Path, target: str = "", max_facts: int = 40) -> Dict[str, Any]:
    """Recall Layer 1 (Title Index) + Layer 2 (Verified Summaries) + Open Intents in token-efficient format."""
    init_stele_db(db_path)
    conn = sqlite3.connect(str(db_path))
    try:
        if target.strip():
            like = f"%{target.strip()}%"
            f_rows = conn.execute(
                "SELECT id, target, category, layer1_title, layer2_summary, layer3_evidence, status, confidence, source_report, updated_at "
                "FROM stele_facts WHERE target LIKE ? OR layer1_title LIKE ? ORDER BY updated_at DESC LIMIT ?",
                (like, like, max_facts),
            ).fetchall()
            i_rows = conn.execute(
                "SELECT id, target, title, priority, status, linked_fact_id, notes, updated_at "
                "FROM stele_intents WHERE target LIKE ? OR title LIKE ? ORDER BY CASE priority WHEN 'P0' THEN 0 WHEN 'P1' THEN 1 ELSE 2 END, updated_at DESC LIMIT 30",
                (like, like),
            ).fetchall()
        else:
            f_rows = conn.execute(
                "SELECT id, target, category, layer1_title, layer2_summary, layer3_evidence, status, confidence, source_report, updated_at "
                "FROM stele_facts ORDER BY updated_at DESC LIMIT ?",
                (max_facts,),
            ).fetchall()
            i_rows = conn.execute(
                "SELECT id, target, title, priority, status, linked_fact_id, notes, updated_at "
                "FROM stele_intents ORDER BY CASE priority WHEN 'P0' THEN 0 WHEN 'P1' THEN 1 ELSE 2 END, updated_at DESC LIMIT 30",
            ).fetchall()
        total_facts = conn.execute("SELECT COUNT(*) FROM stele_facts").fetchone()[0]
        total_intents = conn.execute("SELECT COUNT(*) FROM stele_intents").fetchone()[0]
    finally:
        conn.close()

    facts = [
        {
            "id": r[0],
            "target": r[1],
            "category": r[2],
            "layer1_title": r[3],
            "layer2_summary": r[4],
            "layer3_evidence": r[5],
            "status": r[6],
            "confidence": r[7],
            "source_report": r[8],
            "updated_at": r[9],
        }
        for r in f_rows
    ]
    intents = [
        {
            "id": r[0],
            "target": r[1],
            "title": r[2],
            "priority": r[3],
            "status": r[4],
            "linked_fact_id": r[5],
            "notes": r[6],
            "updated_at": r[7],
        }
        for r in i_rows
    ]

    # Build compact Layer-1/2 context block (~15-35 tokens per fact) for LLM prompt injection
    prompt_lines = ["[THE STELE — VERIFIED CROSS-SESSION MEMORY (L1/L2)]"]
    for f in facts[:25]:
        prompt_lines.append(f"- [{f['status']}] ({f['target']}) {f['layer1_title']} :: {f['layer2_summary'][:140]}")
    if intents:
        prompt_lines.append("[OPEN HARDENING INTENTS]")
        for it in [x for x in intents if x["status"] != "DONE"][:15]:
            prompt_lines.append(f"- [{it['priority']}/{it['status']}] ({it['target']}) {it['title']}")
    compact_prompt = "\n".join(prompt_lines)

    return {
        "ok": True,
        "total_facts": total_facts,
        "total_intents": total_intents,
        "facts": facts,
        "intents": intents,
        "compact_prompt_block": compact_prompt,
        "estimated_tokens": max(1, len(compact_prompt) // 4),
    }


def auto_ingest_report_folder(db_path: Path, report_dir: Path) -> Dict[str, Any]:
    """Automatically extract verified Facts & Intents from an existing 2810 report folder into The Stele."""
    init_stele_db(db_path)
    folder = report_dir.name
    ingested_facts = 0
    ingested_intents = 0

    # Infer primary target name from folder
    target = re.sub(r"^\d{4}-\d{2}-\d{2}_\d{4}_", "", folder) or folder

    # 1. Live System Audit (Linux/Windows OS, Kernel, Reboot, SSH)
    live_md = report_dir / "00_live_system_audit.md"
    if live_md.exists():
        txt = live_md.read_text(encoding="utf-8", errors="replace")
        m_host = re.search(r"\*\*Hostname\*\*\s*\|\s*`([^`]+)`", txt)
        if m_host:
            target = m_host.group(1).strip()
        m_os = re.search(r"\*\*Hệ điều hành\*\*\s*\|\s*([^\n|]+)", txt)
        m_kern = re.search(r"\*\*Kernel\*\*\s*\|\s*`([^`]+)`", txt)
        if m_os or m_kern:
            upsert_fact(
                db_path,
                target=target,
                category="os",
                layer1_title=f"OS & Kernel: {(m_os.group(1).strip() if m_os else '')} / {(m_kern.group(1).strip() if m_kern else '')}",
                layer2_summary=f"Xác minh từ White-Box audit ({folder}): OS={(m_os.group(1).strip() if m_os else 'N/A')}, Kernel={(m_kern.group(1).strip() if m_kern else 'N/A')}.",
                layer3_evidence=f"{folder}/00_live_system_audit.md",
                source_report=folder,
                fact_key="os_kernel",
            )
            ingested_facts += 1
        if "CẦN REBOOT (YES)" in txt:
            f_reb = upsert_fact(
                db_path,
                target=target,
                category="patch",
                layer1_title="Hệ thống có bản vá Kernel đang chờ Reboot",
                layer2_summary="CIS-LNX-06: Máy chủ cần reboot trong khung giờ bảo trì để nạp Kernel mới và dọn binary cũ khỏi RAM.",
                layer3_evidence=f"{folder}/00_live_system_audit.md",
                source_report=folder,
                fact_key="pending_reboot",
            )
            ingested_facts += 1
            upsert_intent(
                db_path,
                target=target,
                title=f"Lên lịch Reboot bảo trì áp dụng Kernel mới trên {target}",
                priority="P1",
                linked_fact_id=f_reb["id"],
                intent_key="reboot_kernel",
            )
            ingested_intents += 1
        if "PasswordAuthentication yes" in txt:
            upsert_intent(
                db_path,
                target=target,
                title=f"Tắt SSH PasswordAuthentication yes (chuyển sang SSH Key) trên {target}",
                priority="P1",
                notes="CIS-LNX-03: Kiểm tra đăng nhập SSH Key thành công trước khi áp dụng 99-hardening.conf.",
                intent_key="ssh_disable_password",
            )
            ingested_intents += 1

    # 2. OSINT TLS Cross-Chain Hygiene
    tls_md = report_dir / "07c_osint_domain_tls_hygiene.md"
    if tls_md.exists():
        txt = tls_md.read_text(encoding="utf-8", errors="replace")
        m_st = re.search(r"\*\*Trạng thái:\*\*\s*\*\*`([^`]+)`\*\*", txt)
        if m_st:
            upsert_fact(
                db_path,
                target=target,
                category="tls",
                layer1_title=f"TLS Cross-Chain Check: {m_st.group(1)}",
                layer2_summary=f"Kiểm tra chuỗi chứng chỉ TLS & tương thích Android: {m_st.group(1)} (từ {folder}).",
                layer3_evidence=f"{folder}/07c_osint_domain_tls_hygiene.md",
                source_report=folder,
                fact_key="tls_chain",
            )
            ingested_facts += 1

    # 3. Threat Intel MISP IOC Match
    ioc_json = report_dir / "15_threat_intel_ioc_match.json"
    if ioc_json.exists():
        try:
            d = json.loads(ioc_json.read_text(encoding="utf-8", errors="replace"))
            mc = int(d.get("matches_count", 0))
            upsert_fact(
                db_path,
                target=target,
                category="threat_intel",
                layer1_title=f"MISP/Threat Intel IOC Match: {mc} khớp",
                layer2_summary=f"Đối chiếu kho Feodo/IPsum/CISA KEV/MISP tại {d.get('timestamp', '')}: phát hiện {mc} IOC khớp.",
                layer3_evidence=f"{folder}/15_threat_intel_ioc_match.md",
                source_report=folder,
                fact_key="misp_ioc_match",
            )
            ingested_facts += 1
        except Exception:
            pass

    # 4. SMB / AD Posture Audit
    smb_json = report_dir / "16_smb_ad_posture_audit.json"
    if smb_json.exists():
        try:
            d = json.loads(smb_json.read_text(encoding="utf-8", errors="replace"))
            fc = len(d.get("findings") or [])
            upsert_fact(
                db_path,
                target=d.get("target") or target,
                category="smb_ad",
                layer1_title=f"Read-Only SMB/LDAP Posture: {fc} phát hiện",
                layer2_summary=f"Kiểm tra chỉ-đọc SMBv1/SMB Signing/LDAP/RDP trên {d.get('target')}: {len(d.get('hosts') or [])} host, {fc} phát hiện.",
                layer3_evidence=f"{folder}/16_smb_ad_posture_audit.md",
                source_report=folder,
                fact_key="smb_ad_posture",
            )
            ingested_facts += 1
        except Exception:
            pass

    return {
        "ok": True,
        "report_folder": folder,
        "target": target,
        "ingested_facts": ingested_facts,
        "ingested_intents": ingested_intents,
    }

"""
roe_att_store.py — AI Security Audit Platform v7.5.0 (Pha 1)
RoE Policy Gate (Decepticon-inspired) + Audit Task Tree (ATT — PentestGPT-inspired)
SQLite-backed scope enforcement, audit log, and OWASP ASVS / CIS / NIST task tree state.

100% Defensive-Only | Zero Source-Code Leakage | Zero External Dependencies (stdlib sqlite3).
"""
import ipaddress
import json
import re
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse


class RoEViolation(Exception):
    """Raised when a scan target or mode violates the active Rules of Engagement (RoE) policy."""
    def __init__(self, reason: str, target: str = "", mode: str = ""):
        super().__init__(reason)
        self.reason = reason
        self.target = target
        self.mode = mode


HARDCODED_DENY_HOSTS = {
    "169.254.169.254",
    "metadata.google.internal",
    "metadata.goog",
    "100.100.100.200",
}

ALL_AUDIT_MODES = ["sast", "passive", "web_surface", "mail", "osint", "opplan", "patch_diff"]

# OWASP ASVS 4.0.3 L2 Audit Task Tree Blueprint (14 Chapters)
ASVS_TEMPLATE = [
    {
        "id": "V1", "title": "V1: Architecture, Design & Threat Modeling",
        "controls": [
            {"id": "V1.1", "title": "Kiến trúc bảo mật & phân tách tầng (Nginx/WAF/App/DB)", "sources": ["live", "opplan"], "status": "PENDING"},
            {"id": "V1.2", "title": "Phân tích bề mặt tấn công & Storyline Dual-Graph", "sources": ["storyline", "web_surface"], "status": "PENDING"},
        ],
    },
    {
        "id": "V2", "title": "V2: Authentication & Credential Hygiene",
        "controls": [
            {"id": "V2.1", "title": "Không hardcode mật khẩu / API key / JWT secret trong mã nguồn", "sources": ["gitleaks", "sast"], "status": "PENDING"},
            {"id": "V2.2", "title": "Chống Brute-Force SSH/RDP/Login & khóa tài khoản", "sources": ["live", "sast"], "status": "PENDING"},
            {"id": "V2.3", "title": "Không rò rỉ Token / JWT / Session trong HTTP traffic", "sources": ["passive", "sast"], "status": "PENDING"},
        ],
    },
    {
        "id": "V3", "title": "V3: Session Management & Cookies",
        "controls": [
            {"id": "V3.1", "title": "Cookie phiên bắt buộc có HttpOnly, Secure, SameSite", "sources": ["passive", "dast", "web_surface"], "status": "PENDING"},
            {"id": "V3.2", "title": "Cơ chế ký & hết hạn JWT/Session an toàn", "sources": ["sast", "passive"], "status": "PENDING"},
        ],
    },
    {
        "id": "V4", "title": "V4: Access Control (IDOR / BOLA / RBAC)",
        "controls": [
            {"id": "V4.1", "title": "Kiểm tra phân quyền trên mọi API endpoint (chống BOLA/IDOR)", "sources": ["sast", "passive"], "status": "PENDING"},
            {"id": "V4.2", "title": "Bảo vệ endpoint quản trị & Shadow API không khai báo", "sources": ["web_surface", "passive"], "status": "PENDING"},
        ],
    },
    {
        "id": "V5", "title": "V5: Validation, Sanitization & Encoding (SQLi / XSS / CmdI)",
        "controls": [
            {"id": "V5.1", "title": "Truy vấn DB dùng Parameterized Query (chống SQLi/NoSQLi)", "sources": ["sast"], "status": "PENDING"},
            {"id": "V5.2", "title": "Encode đầu ra chống XSS / Template Injection", "sources": ["sast", "passive"], "status": "PENDING"},
            {"id": "V5.3", "title": "Chống Command Injection, SSRF & Path Traversal", "sources": ["sast"], "status": "PENDING"},
        ],
    },
    {
        "id": "V6", "title": "V6: Stored Cryptography & Secrets",
        "controls": [
            {"id": "V6.1", "title": "Không dùng thuật toán băm/mã hóa yếu (MD5/SHA1/DES/ECB)", "sources": ["sast"], "status": "PENDING"},
            {"id": "V6.2", "title": "Quản lý khóa bí mật & chứng chỉ an toàn", "sources": ["gitleaks", "live"], "status": "PENDING"},
        ],
    },
    {
        "id": "V7", "title": "V7: Error Handling, Logging & PII Protection",
        "controls": [
            {"id": "V7.1", "title": "Không rò rỉ Stack Trace (IIS/.NET/Spring/Django) ra client", "sources": ["passive", "web_surface"], "status": "PENDING"},
            {"id": "V7.2", "title": "Không lộ PII (CCCD/Email/SĐT/Secret) trong response/log", "sources": ["passive", "gitleaks"], "status": "PENDING"},
        ],
    },
    {
        "id": "V8", "title": "V8: Data Protection & Email Security",
        "controls": [
            {"id": "V8.1", "title": "Cấu hình SPF / DKIM / DMARC / MTA-STS chống giả mạo email", "sources": ["mail", "osint"], "status": "PENDING"},
            {"id": "V8.2", "title": "Bảo vệ dữ liệu nhạy cảm trên đường truyền & cache headers", "sources": ["passive", "web_surface"], "status": "PENDING"},
        ],
    },
    {
        "id": "V9", "title": "V9: Communication & TLS Hygiene",
        "controls": [
            {"id": "V9.1", "title": "TLS >= 1.2, tắt cipher yếu & chuỗi chứng chỉ Android Cross-Chain hợp lệ", "sources": ["osint", "web_surface"], "status": "PENDING"},
            {"id": "V9.2", "title": "Bật HSTS & ép chuyển hướng HTTPS", "sources": ["passive", "web_surface", "dast"], "status": "PENDING"},
        ],
    },
    {
        "id": "V10", "title": "V10: Malicious Code & Threat Hunting (YARA / DFIR)",
        "controls": [
            {"id": "V10.1", "title": "Quét Webshell (PHP/ASPX/JSP) & mã độc bằng YARA", "sources": ["yara", "live"], "status": "PENDING"},
            {"id": "V10.2", "title": "Kiểm tra dấu hiệu xâm nhập DFIR (Persistence, Deleted Binaries)", "sources": ["live", "dfir"], "status": "PENDING"},
        ],
    },
    {
        "id": "V12", "title": "V12: Files, Resources & Supply Chain (SCA / CVE)",
        "controls": [
            {"id": "V12.1", "title": "Không tồn tại CVE CRITICAL / CISA KEV trong thư viện & OS packages", "sources": ["trivy"], "status": "PENDING"},
            {"id": "V12.2", "title": "Kiểm soát tải tệp tin an toàn & không lộ /.env, /.git", "sources": ["sast", "dast", "web_surface"], "status": "PENDING"},
        ],
    },
    {
        "id": "V13", "title": "V13: API, Web Service & AI/MCP Security",
        "controls": [
            {"id": "V13.1", "title": "Đối chiếu OpenAPI/Swagger — không tồn tại Shadow/Zombie API", "sources": ["passive", "web_surface"], "status": "PENDING"},
            {"id": "V13.2", "title": "Tuân thủ OWASP LLM & MCP Security (chống Prompt/Tool Injection)", "sources": ["sast"], "status": "PENDING"},
        ],
    },
    {
        "id": "V14", "title": "V14: Configuration, Headers, CORS & Infrastructure",
        "controls": [
            {"id": "V14.1", "title": "Đầy đủ Security Headers (CSP, X-Frame-Options, X-Content-Type-Options)", "sources": ["passive", "web_surface", "dast"], "status": "PENDING"},
            {"id": "V14.2", "title": "Cấu hình CORS chặt chẽ (không wildcard + credentials)", "sources": ["passive", "dast", "sast"], "status": "PENDING"},
            {"id": "V14.3", "title": "Ẩn phiên bản Server/Framework & Hardening Docker/Nginx/OS", "sources": ["trivy", "passive", "live"], "status": "PENDING"},
        ],
    },
]


def _now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


@contextmanager
def _connect(db_path: Path):
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=15)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def init_db(db_path: Path) -> None:
    """Create SQLite tables roe_policies, roe_audit_log, and audit_task_trees if not present."""
    with _connect(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS roe_policies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE NOT NULL,
                allowed_targets TEXT NOT NULL DEFAULT '[]',
                denied_targets TEXT NOT NULL DEFAULT '[]',
                allowed_modes TEXT NOT NULL DEFAULT '["sast","passive","web_surface","mail","osint","opplan","patch_diff"]',
                enforce_strict INTEGER NOT NULL DEFAULT 0,
                is_active INTEGER NOT NULL DEFAULT 1,
                notes TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS roe_audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                mode TEXT NOT NULL,
                decision TEXT NOT NULL,
                reason TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_task_trees (
                id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL DEFAULT '',
                name TEXT NOT NULL,
                framework TEXT NOT NULL DEFAULT 'OWASP-ASVS-4.0',
                target TEXT NOT NULL DEFAULT '',
                report_folder TEXT NOT NULL DEFAULT '',
                tree_json TEXT NOT NULL,
                coverage_pct REAL NOT NULL DEFAULT 0.0,
                pass_count INTEGER NOT NULL DEFAULT 0,
                fail_count INTEGER NOT NULL DEFAULT 0,
                pending_count INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            """
        )
        # Seed default policy if empty
        cur = conn.execute("SELECT COUNT(*) AS c FROM roe_policies")
        if cur.fetchone()["c"] == 0:
            now = _now_str()
            conn.execute(
                """
                INSERT INTO roe_policies
                (name, allowed_targets, denied_targets, allowed_modes, enforce_strict, is_active, notes, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "default-enterprise-roe",
                    json.dumps([]),
                    json.dumps(sorted(HARDCODED_DENY_HOSTS)),
                    json.dumps(ALL_AUDIT_MODES),
                    0,
                    1,
                    "Chính sách RoE mặc định (v7.5.0). Thêm domain/IP/CIDR vào allowed_targets và bật enforce_strict=1 để khóa cứng phạm vi.",
                    now,
                    now,
                ),
            )
        conn.commit()


# ---------------------------------------------------------------------------
# RoE Policy CRUD & Enforcement
# ---------------------------------------------------------------------------

def _row_to_policy(row: sqlite3.Row) -> dict:
    return {
        "id": row["id"],
        "name": row["name"],
        "allowed_targets": json.loads(row["allowed_targets"] or "[]"),
        "denied_targets": json.loads(row["denied_targets"] or "[]"),
        "allowed_modes": json.loads(row["allowed_modes"] or "[]"),
        "enforce_strict": bool(row["enforce_strict"]),
        "is_active": bool(row["is_active"]),
        "notes": row["notes"] or "",
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def list_roe_policies(db_path: Path) -> List[dict]:
    init_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute("SELECT * FROM roe_policies ORDER BY is_active DESC, id ASC").fetchall()
        return [_row_to_policy(r) for r in rows]


def get_active_roe_policy(db_path: Path) -> Optional[dict]:
    init_db(db_path)
    with _connect(db_path) as conn:
        row = conn.execute("SELECT * FROM roe_policies WHERE is_active = 1 ORDER BY id DESC LIMIT 1").fetchone()
        return _row_to_policy(row) if row else None


def upsert_roe_policy(
    db_path: Path,
    name: str,
    allowed_targets: List[str],
    denied_targets: Optional[List[str]] = None,
    allowed_modes: Optional[List[str]] = None,
    enforce_strict: bool = False,
    is_active: bool = True,
    notes: str = "",
) -> dict:
    init_db(db_path)
    name = re.sub(r"[^a-zA-Z0-9._-]+", "-", (name or "default-enterprise-roe").strip())[:64] or "default-enterprise-roe"
    clean_allow = sorted({str(x).strip().lower() for x in (allowed_targets or []) if str(x).strip()})
    clean_deny = sorted({str(x).strip().lower() for x in (denied_targets or []) if str(x).strip()} | HARDCODED_DENY_HOSTS)
    clean_modes = [str(m).strip().lower() for m in (allowed_modes or ALL_AUDIT_MODES) if str(m).strip()]
    now = _now_str()
    with _connect(db_path) as conn:
        if is_active:
            conn.execute("UPDATE roe_policies SET is_active = 0")
        existing = conn.execute("SELECT id FROM roe_policies WHERE name = ?", (name,)).fetchone()
        if existing:
            conn.execute(
                """
                UPDATE roe_policies
                SET allowed_targets=?, denied_targets=?, allowed_modes=?, enforce_strict=?, is_active=?, notes=?, updated_at=?
                WHERE name=?
                """,
                (
                    json.dumps(clean_allow, ensure_ascii=False),
                    json.dumps(clean_deny, ensure_ascii=False),
                    json.dumps(clean_modes, ensure_ascii=False),
                    1 if enforce_strict else 0,
                    1 if is_active else 0,
                    notes[:500],
                    now,
                    name,
                ),
            )
        else:
            conn.execute(
                """
                INSERT INTO roe_policies
                (name, allowed_targets, denied_targets, allowed_modes, enforce_strict, is_active, notes, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    name,
                    json.dumps(clean_allow, ensure_ascii=False),
                    json.dumps(clean_deny, ensure_ascii=False),
                    json.dumps(clean_modes, ensure_ascii=False),
                    1 if enforce_strict else 0,
                    1 if is_active else 0,
                    notes[:500],
                    now,
                    now,
                ),
            )
        conn.commit()
        row = conn.execute("SELECT * FROM roe_policies WHERE name = ?", (name,)).fetchone()
        return _row_to_policy(row)


def extract_host(target: str) -> str:
    """Normalize a URL, host:port, email domain, or IP into a lowercase host/token."""
    t = (target or "").strip().lower()
    if not t:
        return ""
    if "://" in t:
        try:
            parsed = urlparse(t)
            return (parsed.hostname or "").lower()
        except Exception:
            pass
    # Strip path & port
    t = t.split("/")[0]
    if "@" in t:
        t = t.split("@")[-1]
    if ":" in t and not t.startswith("["):
        t = t.split(":")[0]
    return t.strip("[] ")


def _target_matches_rule(target_host: str, raw_target: str, rule: str) -> bool:
    rule = (rule or "").strip().lower()
    if not rule:
        return False
    if rule == "*":
        return True
    raw_low = (raw_target or "").strip().lower()
    if target_host == rule or raw_low == rule:
        return True
    # Wildcard domain: *.example.com
    if rule.startswith("*."):
        base = rule[2:]
        return target_host == base or target_host.endswith("." + base)
    # Domain suffix: example.com matches sub.example.com
    if "." in rule and "/" not in rule:
        if target_host.endswith("." + rule):
            return True
    # CIDR match for IPv4/IPv6
    if "/" in rule:
        try:
            net = ipaddress.ip_network(rule, strict=False)
            ip = ipaddress.ip_address(target_host)
            return ip in net
        except ValueError:
            pass
    return False


def _log_roe_decision(db_path: Path, actor: str, action: str, target: str, mode: str, decision: str, reason: str) -> None:
    try:
        with _connect(db_path) as conn:
            conn.execute(
                "INSERT INTO roe_audit_log (ts, actor, action, target, mode, decision, reason) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (_now_str(), actor[:64], action[:64], target[:256], mode[:32], decision, reason[:400]),
            )
            conn.commit()
    except Exception:
        pass


def list_roe_audit_log(db_path: Path, limit: int = 50) -> List[dict]:
    init_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM roe_audit_log ORDER BY id DESC LIMIT ?", (max(1, min(500, int(limit))),)
        ).fetchall()
        return [dict(r) for r in rows]


def check_roe_policy(
    db_path: Path,
    target: str,
    mode: str = "web_surface",
    actor: str = "web",
    action: str = "scan",
    legacy_scope_file: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Evaluate target + mode against active RoE Policy (Deny-Wins).
    Returns {"allowed": bool, "decision": "ALLOW"|"DENY", "reason": str, "host": str, "policy": str}.
    """
    init_db(db_path)
    policy = get_active_roe_policy(db_path)
    host = extract_host(target)
    mode_low = (mode or "web_surface").strip().lower()

    if not policy:
        res = {"allowed": True, "decision": "ALLOW", "reason": "No active RoE policy configured", "host": host, "policy": "none"}
        _log_roe_decision(db_path, actor, action, target, mode_low, "ALLOW", res["reason"])
        return res

    # 1. Hardcoded & policy Deny-Wins check
    denied_list = set(policy.get("denied_targets") or []) | HARDCODED_DENY_HOSTS
    for rule in denied_list:
        if _target_matches_rule(host, target, rule):
            reason = f"RoE DENY-WINS: Mục tiêu '{host or target}' nằm trong danh sách cấm ({rule})"
            _log_roe_decision(db_path, actor, action, target, mode_low, "DENY", reason)
            return {"allowed": False, "decision": "DENY", "reason": reason, "host": host, "policy": policy["name"]}

    # 2. Mode check
    allowed_modes = [m.lower() for m in (policy.get("allowed_modes") or [])]
    if allowed_modes and mode_low not in allowed_modes:
        reason = f"RoE DENY: Chế độ '{mode_low}' không được cấp phép trong chính sách '{policy['name']}' (chỉ cho phép: {', '.join(allowed_modes)})"
        _log_roe_decision(db_path, actor, action, target, mode_low, "DENY", reason)
        return {"allowed": False, "decision": "DENY", "reason": reason, "host": host, "policy": policy["name"]}

    # 3. Merge allowed targets with legacy scope.json for backward compatibility
    allowed_targets = list(policy.get("allowed_targets") or [])
    if legacy_scope_file and Path(legacy_scope_file).exists():
        try:
            legacy = json.loads(Path(legacy_scope_file).read_text(encoding="utf-8")).get("allowed") or []
            for item in legacy:
                s = str(item).strip().lower()
                if s and s not in allowed_targets:
                    allowed_targets.append(s)
        except Exception:
            pass

    # Local/passive/patch_diff modes without external host target are allowed unless strict + target outside whitelist
    if not allowed_targets:
        if policy.get("enforce_strict"):
            reason = f"RoE STRICT DENY: Chính sách '{policy['name']}' bật chế độ chặt nhưng chưa có mục tiêu nào trong allowed_targets."
            _log_roe_decision(db_path, actor, action, target, mode_low, "DENY", reason)
            return {"allowed": False, "decision": "DENY", "reason": reason, "host": host, "policy": policy["name"]}
        reason = "Allowed (chưa giới hạn allowed_targets, chế độ không strict)"
        _log_roe_decision(db_path, actor, action, target, mode_low, "ALLOW", reason)
        return {"allowed": True, "decision": "ALLOW", "reason": reason, "host": host, "policy": policy["name"]}

    # If allowed_targets is non-empty, require match for network/external targets (and all targets when strict)
    if mode_low in ("web_surface", "mail", "osint", "opplan") or policy.get("enforce_strict"):
        matched = any(_target_matches_rule(host, target, rule) for rule in allowed_targets)
        if not matched:
            reason = f"RoE OUT-OF-SCOPE: Mục tiêu '{host or target}' không nằm trong phạm vi được phép ({', '.join(allowed_targets[:8])})"
            _log_roe_decision(db_path, actor, action, target, mode_low, "DENY", reason)
            return {"allowed": False, "decision": "DENY", "reason": reason, "host": host, "policy": policy["name"]}

    reason = f"RoE ALLOW: Mục tiêu '{host or target}' hợp lệ theo chính sách '{policy['name']}'"
    _log_roe_decision(db_path, actor, action, target, mode_low, "ALLOW", reason)
    return {"allowed": True, "decision": "ALLOW", "reason": reason, "host": host, "policy": policy["name"]}


def enforce_roe_policy(
    db_path: Path,
    target: str,
    mode: str = "web_surface",
    actor: str = "web",
    action: str = "scan",
    legacy_scope_file: Optional[Path] = None,
) -> Dict[str, Any]:
    res = check_roe_policy(db_path, target, mode=mode, actor=actor, action=action, legacy_scope_file=legacy_scope_file)
    if not res["allowed"]:
        raise RoEViolation(res["reason"], target=target, mode=mode)
    return res


# ---------------------------------------------------------------------------
# Audit Task Tree (ATT — PentestGPT-inspired Long-Term Audit Memory)
# ---------------------------------------------------------------------------

def _calc_tree_stats(tree: List[dict]) -> Dict[str, Any]:
    total = 0
    passed = 0
    failed = 0
    pending = 0
    in_prog = 0
    na = 0
    for ch in tree:
        for ctrl in ch.get("controls", []):
            total += 1
            st = (ctrl.get("status") or "PENDING").upper()
            if st == "PASS":
                passed += 1
            elif st == "FAIL":
                failed += 1
            elif st == "IN_PROGRESS":
                in_prog += 1
            elif st == "NA":
                na += 1
            else:
                pending += 1
    evaluated = passed + failed + na
    coverage_pct = round((evaluated / total) * 100.0, 1) if total else 0.0
    return {
        "total": total,
        "pass_count": passed,
        "fail_count": failed,
        "pending_count": pending,
        "in_progress_count": in_prog,
        "na_count": na,
        "coverage_pct": coverage_pct,
    }


def _fresh_asvs_tree() -> List[dict]:
    tree = json.loads(json.dumps(ASVS_TEMPLATE))
    for ch in tree:
        for ctrl in ch["controls"]:
            ctrl.setdefault("evidence", [])
            ctrl.setdefault("notes", "")
            ctrl.setdefault("updated_at", "")
    return tree


def _row_to_att(row: sqlite3.Row) -> dict:
    tree = json.loads(row["tree_json"] or "[]")
    stats = _calc_tree_stats(tree)
    return {
        "id": row["id"],
        "project_id": row["project_id"],
        "name": row["name"],
        "framework": row["framework"],
        "target": row["target"],
        "report_folder": row["report_folder"],
        "tree": tree,
        "stats": stats,
        "coverage_pct": stats["coverage_pct"],
        "pass_count": stats["pass_count"],
        "fail_count": stats["fail_count"],
        "pending_count": stats["pending_count"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def create_att(
    db_path: Path,
    name: str,
    project_id: str = "",
    target: str = "",
    framework: str = "OWASP-ASVS-4.0",
    report_folder: str = "",
) -> dict:
    init_db(db_path)
    att_id = "att-" + datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(2)
    tree = _fresh_asvs_tree()
    stats = _calc_tree_stats(tree)
    now = _now_str()
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO audit_task_trees
            (id, project_id, name, framework, target, report_folder, tree_json, coverage_pct, pass_count, fail_count, pending_count, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                att_id,
                project_id,
                name.strip()[:120] or f"Audit Task Tree {att_id}",
                framework,
                target,
                report_folder,
                json.dumps(tree, ensure_ascii=False),
                stats["coverage_pct"],
                stats["pass_count"],
                stats["fail_count"],
                stats["pending_count"],
                now,
                now,
            ),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM audit_task_trees WHERE id = ?", (att_id,)).fetchone()
        return _row_to_att(row)


def list_atts(db_path: Path) -> List[dict]:
    init_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute("SELECT * FROM audit_task_trees ORDER BY updated_at DESC").fetchall()
        out = []
        for r in rows:
            item = _row_to_att(r)
            # Lightweight summary for list view
            item["chapter_count"] = len(item["tree"])
            out.append(item)
        return out


def get_att(db_path: Path, att_id: str) -> Optional[dict]:
    init_db(db_path)
    with _connect(db_path) as conn:
        row = conn.execute("SELECT * FROM audit_task_trees WHERE id = ?", (att_id,)).fetchone()
        return _row_to_att(row) if row else None


def delete_att(db_path: Path, att_id: str) -> bool:
    init_db(db_path)
    with _connect(db_path) as conn:
        cur = conn.execute("DELETE FROM audit_task_trees WHERE id = ?", (att_id,))
        conn.commit()
        return cur.rowcount > 0


def update_att_control(
    db_path: Path,
    att_id: str,
    control_id: str,
    status: str,
    notes: Optional[str] = None,
    evidence: Optional[List[str]] = None,
) -> Optional[dict]:
    init_db(db_path)
    att = get_att(db_path, att_id)
    if not att:
        return None
    status = status.strip().upper()
    if status not in ("PENDING", "IN_PROGRESS", "PASS", "FAIL", "NA"):
        raise ValueError(f"Invalid control status: {status}")
    now = _now_str()
    found = False
    for ch in att["tree"]:
        for ctrl in ch.get("controls", []):
            if ctrl["id"] == control_id:
                ctrl["status"] = status
                if notes is not None:
                    ctrl["notes"] = str(notes)[:500]
                if evidence is not None:
                    ctrl["evidence"] = list(evidence)[:20]
                ctrl["updated_at"] = now
                found = True
                break
        if found:
            break
    if not found:
        return None
    stats = _calc_tree_stats(att["tree"])
    with _connect(db_path) as conn:
        conn.execute(
            """
            UPDATE audit_task_trees
            SET tree_json=?, coverage_pct=?, pass_count=?, fail_count=?, pending_count=?, updated_at=?
            WHERE id=?
            """,
            (
                json.dumps(att["tree"], ensure_ascii=False),
                stats["coverage_pct"],
                stats["pass_count"],
                stats["fail_count"],
                stats["pending_count"],
                now,
                att_id,
            ),
        )
        conn.commit()
    return get_att(db_path, att_id)


def sync_att_from_evidence(db_path: Path, att_id: str, evidence_pack: Dict[str, Any], report_folder: str = "") -> Optional[dict]:
    """
    Automatically update an Audit Task Tree from a normalized Evidence Pack
    (produced by evidence_parser.parse_report_folder).
    """
    init_db(db_path)
    att = get_att(db_path, att_id)
    if not att:
        return None
    signals = evidence_pack.get("asvs_signals") or {}
    sources_present = set(evidence_pack.get("sources_scanned") or [])
    now = _now_str()

    for ch in att["tree"]:
        ch_id = ch["id"]
        ch_sig = signals.get(ch_id) or {}
        ch_findings = ch_sig.get("findings") or []
        for ctrl in ch.get("controls", []):
            ctrl_sources = set(ctrl.get("sources") or [])
            matched_findings = [
                f for f in ch_findings
                if (f.get("control_id") == ctrl["id"]) or (not f.get("control_id") and f.get("source") in ctrl_sources)
            ]
            if matched_findings:
                ctrl["status"] = "FAIL"
                ctrl["evidence"] = [
                    f"[{f['severity']}] {f['title']} @ {f['location']}" for f in matched_findings[:8]
                ]
                ctrl["notes"] = f"Tự động phát hiện {len(matched_findings)} bằng chứng từ {report_folder or 'Evidence Pack'}"
                ctrl["updated_at"] = now
            elif ctrl_sources & sources_present:
                # Source was scanned and produced 0 failures for this control -> PASS
                if ctrl.get("status") in ("PENDING", "IN_PROGRESS"):
                    ctrl["status"] = "PASS"
                    ctrl["notes"] = f"Đã quét nguồn {', '.join(sorted(ctrl_sources & sources_present))} — 0 phát hiện lỗi."
                    ctrl["updated_at"] = now

    stats = _calc_tree_stats(att["tree"])
    with _connect(db_path) as conn:
        conn.execute(
            """
            UPDATE audit_task_trees
            SET report_folder=?, tree_json=?, coverage_pct=?, pass_count=?, fail_count=?, pending_count=?, updated_at=?
            WHERE id=?
            """,
            (
                report_folder or att.get("report_folder", ""),
                json.dumps(att["tree"], ensure_ascii=False),
                stats["coverage_pct"],
                stats["pass_count"],
                stats["fail_count"],
                stats["pending_count"],
                now,
                att_id,
            ),
        )
        conn.commit()
    return get_att(db_path, att_id)

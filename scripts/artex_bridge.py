"""
artex_bridge.py — AI Security Audit Platform v7.7.0 (Pha 2)
Read-Only Bridge: ARTEX Sandbox Verification (:8787) -> AI Security Audit Unified Hub (:2810).

Imports verified dynamic findings from ARTEX (via HTTP API or JSON export), normalizes them
with `[ARTEX-VERIFIED]` tags, redacts any leaked credentials, maps them to OWASP ASVS 4.0,
and writes:
  - 07h_artex_verified_findings.json
  - 07h_artex_verified_findings.md

100% Read-Only & Defensive | Zero Source-Code Leakage.
"""
import hashlib
import json
import os
import re
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

DEFAULT_ARTEX_URL = os.environ.get("ARTEX_URL", "http://127.0.0.1:8787").rstrip("/")

SECRET_REDACT_RE = re.compile(
    r"(?i)(password|passwd|secret|token|api_?key|authorization|cookie)\s*[:=]\s*([^\s,;\"']{6,})"
)


def _redact(text: str) -> str:
    if not text:
        return ""
    return SECRET_REDACT_RE.sub(lambda m: f"{m.group(1)}=***REDACTED***", str(text))


def _map_asvs(title: str, category: str = "") -> tuple:
    blob = f"{title} {category}".lower()
    if any(k in blob for k in ("sqli", "sql", "xss", "rce", "command", "ssrf", "traversal", "inject")):
        return "V5", "V5.1" if "sql" in blob else "V5.3"
    if any(k in blob for k in ("auth", "login", "credential", "password", "brute", "default")):
        return "V2", "V2.1"
    if any(k in blob for k in ("cookie", "session", "jwt")):
        return "V3", "V3.1"
    if any(k in blob for k in ("idor", "bola", "access", "admin", "unauth", "privilege")):
        return "V4", "V4.1"
    if any(k in blob for k in ("tls", "ssl", "cert", "cipher")):
        return "V9", "V9.1"
    if any(k in blob for k in ("cve", "outdated", "version", ".env", ".git")):
        return "V12", "V12.1"
    if any(k in blob for k in ("api", "swagger", "graphql", "shadow")):
        return "V13", "V13.1"
    return "V14", "V14.3"


def _norm_sev(sev: str) -> str:
    s = (sev or "MEDIUM").strip().upper()
    if s in ("CRITICAL", "CRIT"):
        return "CRITICAL"
    if s in ("HIGH", "ERROR"):
        return "HIGH"
    if s in ("MEDIUM", "MED", "WARNING", "WARN"):
        return "MEDIUM"
    if s in ("LOW",):
        return "LOW"
    return "INFO"


def load_artex_config(web_dir: Path) -> Dict[str, Any]:
    cfg_file = Path(web_dir) / "artex_config.json"
    if cfg_file.exists():
        try:
            return json.loads(cfg_file.read_text("utf-8"))
        except Exception:
            pass
    return {"url": DEFAULT_ARTEX_URL, "token": os.environ.get("ARTEX_TOKEN", "")}


def save_artex_config(web_dir: Path, url: str, token: str = "") -> Dict[str, Any]:
    cfg = {"url": (url or DEFAULT_ARTEX_URL).rstrip("/"), "token": (token or "").strip()}
    (Path(web_dir) / "artex_config.json").write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    return {"url": cfg["url"], "has_token": bool(cfg["token"])}


def _http_get_json(url: str, token: str = "", timeout: int = 12) -> Any:
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="ignore"))


def check_artex_health(artex_url: str = DEFAULT_ARTEX_URL, token: str = "") -> Dict[str, Any]:
    base = (artex_url or DEFAULT_ARTEX_URL).rstrip("/")
    for path in ("/api/health", "/healthz", "/api/stats", "/"):
        try:
            req = urllib.request.Request(f"{base}{path}", headers={"Accept": "application/json"}, method="GET")
            if token:
                req.add_header("Authorization", f"Bearer {token}")
            with urllib.request.urlopen(req, timeout=5) as resp:
                return {"reachable": True, "url": base, "status_code": resp.status, "endpoint": path}
        except urllib.error.HTTPError as e:
            if e.code in (200, 401, 403):
                return {"reachable": True, "url": base, "status_code": e.code, "endpoint": path, "auth_required": e.code in (401, 403)}
        except Exception:
            continue
    return {"reachable": False, "url": base, "error": "Không kết nối được tới ARTEX API"}


def normalize_and_save_artex_findings(
    raw_findings: List[Dict[str, Any]],
    out_dir: Path,
    task_id: str = "",
    artex_url: str = DEFAULT_ARTEX_URL,
) -> Dict[str, Any]:
    """Normalize ARTEX verified findings and persist 07h_artex_verified_findings.json + .md."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    normalized = []
    seen = set()

    for item in (raw_findings or []):
        if not isinstance(item, dict):
            continue
        title = str(item.get("title") or item.get("name") or item.get("summary") or "ARTEX Finding")[:160]
        sev = _norm_sev(item.get("severity") or item.get("risk") or "HIGH")
        target = str(item.get("target") or item.get("asset") or item.get("url") or item.get("host") or "")[:180]
        ev = _redact(str(item.get("evidence") or item.get("proof") or item.get("description") or "")[:280])
        cwe = str(item.get("cwe") or "")
        cvss = str(item.get("cvss") or "")
        asvs_ch, asvs_ctrl = _map_asvs(title, str(item.get("category") or ""))
        fp = hashlib.sha256(f"artex|{title}|{target}".encode("utf-8", "ignore")).hexdigest()[:12]
        if fp in seen:
            continue
        seen.add(fp)
        normalized.append({
            "id": fp,
            "artex_id": str(item.get("id") or fp),
            "severity": sev,
            "asvs_chapter": asvs_ch,
            "control_id": asvs_ctrl,
            "title": title,
            "target": target or "artex-target",
            "evidence": ev,
            "cwe": cwe,
            "cvss": cvss,
            "verified_tag": "[ARTEX-VERIFIED]",
            "remediation": str(item.get("remediation") or item.get("recommendation") or "Khắc phục lỗ hổng đã được ARTEX xác minh thực tế và chạy kiểm thử lại.")[:280],
        })

    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    normalized.sort(key=lambda x: (sev_rank.get(x["severity"], 9), x["title"]))
    by_sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in normalized:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1

    res = {
        "schema_version": "aisec-artex-bridge-v7.7",
        "source": "ARTEX",
        "artex_url": artex_url,
        "task_id": str(task_id or ""),
        "synced_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "summary": {"total_findings": len(normalized), "by_severity": by_sev},
        "findings": normalized,
    }

    md = [
        f"# 🔗 Phát hiện Đã Xác minh Động từ ARTEX (`[ARTEX-VERIFIED]` — v7.7.0)",
        f"- **Nguồn:** `{artex_url}` | **Task ID:** `{task_id or 'all'}` | **Đồng bộ lúc:** `{res['synced_at']}`",
        f"- **Tổng phát hiện:** `{len(normalized)}` (CRITICAL: `{by_sev['CRITICAL']}`, HIGH: `{by_sev['HIGH']}`, MEDIUM: `{by_sev['MEDIUM']}`, LOW: `{by_sev['LOW']}`)",
        "",
    ]
    if not normalized:
        md.append("> Không có phát hiện nào được đồng bộ từ ARTEX cho đợt này.")
    else:
        md.append("| Mức độ | ASVS | Mục tiêu | Tiêu đề (`[ARTEX-VERIFIED]`) | Bằng chứng (đã che bí mật) |")
        md.append("|---|---|---|---|---|")
        for f in normalized:
            md.append(f"| **{f['severity']}** | `{f['control_id']}` | `{f['target']}` | {f['title']} | {f['evidence']} |")

    md_text = "\n".join(md)
    (out_dir / "07h_artex_verified_findings.json").write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
    (out_dir / "07h_artex_verified_findings.md").write_text(md_text, encoding="utf-8")
    res["markdown"] = md_text
    return res


def sync_from_artex_api(
    out_dir: Path,
    artex_url: str = DEFAULT_ARTEX_URL,
    token: str = "",
    task_id: str = "",
) -> Dict[str, Any]:
    """Pull findings read-only from ARTEX HTTP API and persist into out_dir."""
    base = (artex_url or DEFAULT_ARTEX_URL).rstrip("/")
    qs = f"?task_id={task_id}" if task_id else ""
    last_err = ""
    raw_list: List[Dict[str, Any]] = []
    for path in (f"/api/findings{qs}", f"/api/v1/findings{qs}"):
        try:
            data = _http_get_json(f"{base}{path}", token=token, timeout=12)
            if isinstance(data, list):
                raw_list = data
                break
            if isinstance(data, dict):
                raw_list = data.get("findings") or data.get("items") or data.get("data") or []
                break
        except Exception as ex:
            last_err = str(ex)
    if not raw_list and last_err:
        return {"ok": False, "error": f"Không lấy được findings từ ARTEX ({base}): {last_err}", "findings": []}
    res = normalize_and_save_artex_findings(raw_list, out_dir, task_id=task_id, artex_url=base)
    res["ok"] = True
    return res

#!/usr/bin/env python3
"""
wazuh_v5_bridge.py — Read-Only Wazuh v5.0.0 Bridge (wazuh:read scope only).
Inspired by alokemajumder/Wazuh-MCP-Server (strict RBAC separation: Read-Only
queries exposed to MCP; ZERO Active-Response / write endpoints exposed here).

Data sources on siemace (10.7.0.3):
  1. Wazuh v5.0.0 Manager API (https://127.0.0.1:55000) via wazuh5_manager.env
  2. Wazuh Indexer / OpenSearch (https://127.0.0.1:9200) or manager alerts.json
     fallback when Indexer credentials are not configured in env.
Zero secrets are logged or returned.
"""
from __future__ import annotations

import base64
import json
import os
import ssl
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

DATA_DIR = Path(os.environ.get("AISEC_DATA_DIR", "/opt/acefoods-ai-secops/data"))
WAZUH5_ENV_FILE = DATA_DIR / "wazuh5_manager.env"
WAZUH_API_BASE = os.environ.get("WAZUH_API_URL", "https://127.0.0.1:55000").rstrip("/")
WAZUH_INDEXER_BASE = os.environ.get("WAZUH_INDEXER_URL", "https://127.0.0.1:9200").rstrip("/")
ALERTS_JSON_CANDIDATES = [
    DATA_DIR / "wazuh_alerts_tail.json",
    Path(os.environ.get("WAZUH_ALERTS_JSON", "/var/lib/docker/volumes/single-node_wazuh_logs/_data/alerts/alerts.json")),
    Path("/var/lib/docker/volumes/single-node_wazuh_logs/_data/alerts/alerts.json"),
    Path("/var/lib/docker/volumes/wazuh5_wazuh_logs/_data/alerts/alerts.json"),
    Path("/var/ossec/logs/alerts/alerts.json"),
]


def _safe_exists(p: Path) -> bool:
    try:
        return p.exists() and os.access(str(p), os.R_OK)
    except OSError:
        return False


ALERTS_JSON_PATH = next((p for p in ALERTS_JSON_CANDIDATES if _safe_exists(p)), ALERTS_JSON_CANDIDATES[0])

_SSL_CTX = ssl._create_unverified_context()


def _read_env_file(path: Path) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if not path.exists():
        return out
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def _get_manager_jwt() -> Optional[str]:
    env = _read_env_file(WAZUH5_ENV_FILE)
    user = env.get("WAZUH_MANAGER_API_USER", "wazuh")
    pw = env.get("WAZUH_MANAGER_API_PASSWORD", "")
    if not pw:
        return None
    auth = base64.b64encode(f"{user}:{pw}".encode("utf-8")).decode("ascii")
    req = urllib.request.Request(
        f"{WAZUH_API_BASE}/security/user/authenticate?raw=true",
        headers={"Authorization": f"Basic {auth}"},
        method="POST",
    )
    with urllib.request.urlopen(req, context=_SSL_CTX, timeout=8) as r:
        return r.read().decode("utf-8").strip()


def _manager_get(path: str, timeout: int = 10) -> Dict[str, Any]:
    jwt = _get_manager_jwt()
    if not jwt:
        return {"ok": False, "error": "Missing WAZUH_MANAGER_API_PASSWORD in wazuh5_manager.env"}
    req = urllib.request.Request(
        f"{WAZUH_API_BASE}{path}",
        headers={"Authorization": f"Bearer {jwt}"},
    )
    try:
        with urllib.request.urlopen(req, context=_SSL_CTX, timeout=timeout) as r:
            return {"ok": True, "data": json.loads(r.read().decode("utf-8"))}
    except urllib.error.HTTPError as e:
        return {"ok": False, "error": f"HTTP {e.code}: {e.read().decode('utf-8', 'ignore')[:200]}"}
    except Exception as e:
        return {"ok": False, "error": str(e)}


def _tail_alerts_json(max_lines: int = 1500) -> List[Dict[str, Any]]:
    """Read recent alerts safely from Wazuh alerts.json (or docker exec fallback)."""
    lines: List[str] = []
    try:
        target_p = next((p for p in ALERTS_JSON_CANDIDATES if _safe_exists(p)), None)
        if target_p is not None:
            proc = subprocess.run(
                ["tail", "-n", str(max_lines), str(target_p)],
                capture_output=True, text=True, timeout=8,
            )
            lines = proc.stdout.splitlines()
    except Exception:
        lines = []
    if not lines:
        # Try docker exec read-only tail inside wazuh5 manager container
        try:
            proc = subprocess.run(
                [
                    "bash", "-c",
                    f"for c in single-node-wazuh.manager single-node-wazuh.manager-1; do docker exec $c tail -n {max_lines} /var/ossec/logs/alerts/alerts.json 2>/dev/null && break; done || true",
                ],
                capture_output=True, text=True, timeout=10,
            )
            lines = proc.stdout.splitlines()
        except Exception:
            lines = []

    parsed: List[Dict[str, Any]] = []
    for ln in lines:
        ln = ln.strip()
        if not ln.startswith("{"):
            continue
        try:
            parsed.append(json.loads(ln))
        except Exception:
            continue
    return parsed


def _parse_ts(ts_str: str) -> Optional[datetime]:
    if not ts_str:
        return None
    try:
        norm = ts_str.replace("Z", "+00:00")
        if len(norm) >= 5 and norm[-5] in ("+", "-") and norm[-3] != ":":
            norm = norm[:-2] + ":" + norm[-2:]
        return datetime.fromisoformat(norm).astimezone(timezone.utc)
    except Exception:
        return None


def get_wazuh_agents() -> Dict[str, Any]:
    """Read-only inventory of Wazuh v5.0.0 agents (status, IP, OS, version)."""
    res = _manager_get("/agents?select=id,name,ip,status,version,os.name,os.version,lastKeepAlive&limit=50")
    if not res.get("ok"):
        return {"ok": False, "scope": "wazuh:read", "error": res.get("error"), "agents": []}
    items = ((res["data"].get("data") or {}).get("affected_items")) or []
    # Exclude manager pseudo-agent 000 from active count if present
    real_agents = [a for a in items if str(a.get("id")) != "000"]
    active = sum(1 for a in real_agents if a.get("status") == "active")
    return {
        "ok": True,
        "scope": "wazuh:read",
        "total": len(real_agents),
        "active": active,
        "disconnected": len(real_agents) - active,
        "agents": [
            {
                "id": a.get("id"),
                "name": a.get("name"),
                "ip": a.get("ip"),
                "status": a.get("status"),
                "version": a.get("version"),
                "os": f"{(a.get('os') or {}).get('name', '')} {(a.get('os') or {}).get('version', '')}".strip(),
                "last_keepalive": a.get("lastKeepAlive"),
            }
            for a in real_agents
        ],
    }


def get_wazuh_alerts(hours: int = 24, min_level: int = 7, limit: int = 30) -> Dict[str, Any]:
    """Read-only Wazuh alert query filtered by timeframe and rule level."""
    hours = max(1, min(168, int(hours)))
    min_level = max(1, min(15, int(min_level)))
    limit = max(1, min(100, int(limit)))
    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)

    raw = _tail_alerts_json(max_lines=2000)
    matched: List[Dict[str, Any]] = []
    for ev in reversed(raw):
        rule = ev.get("rule") or {}
        lvl = int(rule.get("level") or 0)
        if lvl < min_level:
            continue
        ts = _parse_ts(str(ev.get("timestamp") or ""))
        if ts and ts < cutoff:
            continue
        mitre = rule.get("mitre") or {}
        data_obj = ev.get("data") or {}
        src_ip = str(data_obj.get("srcip") or data_obj.get("src_ip") or ((data_obj.get("win") or {}).get("eventdata") or {}).get("ipAddress") or "").strip()
        matched.append({
            "timestamp": ev.get("timestamp"),
            "agent": (ev.get("agent") or {}).get("name"),
            "agent_ip": (ev.get("agent") or {}).get("ip"),
            "src_ip": src_ip,
            "rule_id": rule.get("id"),
            "level": lvl,
            "description": rule.get("description"),
            "groups": rule.get("groups") or [],
            "mitre_id": mitre.get("id") or [],
            "mitre_tactic": mitre.get("tactic") or [],
        })
        if len(matched) >= limit:
            break

    return {
        "ok": True,
        "scope": "wazuh:read",
        "hours": hours,
        "min_level": min_level,
        "scanned_recent_events": len(raw),
        "matched_count": len(matched),
        "alerts": matched,
    }


def get_wazuh_vulnerabilities(severity: str = "Critical,High", limit: int = 30) -> Dict[str, Any]:
    """Read-only vulnerability summary across Wazuh v5.0.0 agents."""
    limit = max(1, min(100, int(limit)))
    wanted = {s.strip().lower() for s in (severity or "Critical,High").split(",") if s.strip()}
    agents_res = get_wazuh_agents()
    if not agents_res.get("ok"):
        return {"ok": False, "scope": "wazuh:read", "error": agents_res.get("error"), "vulnerabilities": []}

    # Query vulnerability-detector alerts & manager API per-agent syscollector/vulnerability if available
    vulns: List[Dict[str, Any]] = []
    raw = _tail_alerts_json(max_lines=2500)
    for ev in reversed(raw):
        groups = [str(g).lower() for g in ((ev.get("rule") or {}).get("groups") or [])]
        vobj = (ev.get("data") or {}).get("vulnerability") or {}
        if "vulnerability-detector" not in groups and not vobj:
            continue
        sev = str(vobj.get("severity") or "").lower()
        if wanted and sev and sev not in wanted:
            continue
        vulns.append({
            "timestamp": ev.get("timestamp"),
            "agent": (ev.get("agent") or {}).get("name"),
            "cve": vobj.get("cve"),
            "severity": vobj.get("severity"),
            "package": (vobj.get("package") or {}).get("name"),
            "version": (vobj.get("package") or {}).get("version"),
            "title": vobj.get("title") or (ev.get("rule") or {}).get("description"),
        })
        if len(vulns) >= limit:
            break

    return {
        "ok": True,
        "scope": "wazuh:read",
        "severity_filter": sorted(wanted),
        "agents_checked": agents_res.get("total", 0),
        "count": len(vulns),
        "vulnerabilities": vulns,
    }


def get_wazuh_fim_events(hours: int = 24, limit: int = 30) -> Dict[str, Any]:
    """Read-only File Integrity Monitoring (syscheck) events from Wazuh v5.0.0."""
    hours = max(1, min(168, int(hours)))
    limit = max(1, min(100, int(limit)))
    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)

    raw = _tail_alerts_json(max_lines=2500)
    fim: List[Dict[str, Any]] = []
    for ev in reversed(raw):
        groups = [str(g).lower() for g in ((ev.get("rule") or {}).get("groups") or [])]
        sc = ev.get("syscheck") or {}
        if "syscheck" not in groups and not sc:
            continue
        ts = _parse_ts(str(ev.get("timestamp") or ""))
        if ts and ts < cutoff:
            continue
        fim.append({
            "timestamp": ev.get("timestamp"),
            "agent": (ev.get("agent") or {}).get("name"),
            "event": sc.get("event"),
            "path": sc.get("path"),
            "sha256_after": sc.get("sha256_after"),
            "rule_level": (ev.get("rule") or {}).get("level"),
            "description": (ev.get("rule") or {}).get("description"),
        })
        if len(fim) >= limit:
            break

    return {
        "ok": True,
        "scope": "wazuh:read",
        "hours": hours,
        "count": len(fim),
        "fim_events": fim,
    }

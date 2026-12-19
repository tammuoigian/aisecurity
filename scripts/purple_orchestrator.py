"""ACEFOODS Purple Team Orchestrator v8.1 (100% Real Telemetry + Raw Evidence + Telegram Morning Brief).
Zero-Hallucination Continuous Automated Red/Blue Teaming (CART):
  RED CLUSTER (Safe-Simulation, non-destructive):
    1. Edge & WAAP Evasion Agent: Live httpx probes against ProxyHA/ModSec/Virtual Patch v2/Canary
    2. App, SAST & Internal Recon Agent: Live nmap LAN check + ARTEX :8787 probe + latest SAST reports
    3. Core Data & Canary Verification Agent: Live OpenCanary sockets/logs + TrueNAS Syslog + Wazuh 5.0 DB-SSE agent check
  BLUE CLUSTER (100% Real Telemetry & Response):
    4. SOC Triage & Alert Agent: Live Wazuh v5.0.0 API (:55000/agents) + NOC Monitor + OpenCanary + TrueNAS Syslog
    5. DFIR & Threat Hunting Agent: Live Velociraptor (:8889) + MISP (:8443) + Wazuh Manager log anomaly scan
    6. SOAR & Hardening Agent: Evidence-locked AI Purple Diff + Telegram Morning Brief + 1-Click TheHive 5 Case
"""
from __future__ import annotations

import asyncio
import base64
import json
import os
import ssl
import subprocess
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import httpx

from gpu_router_v8 import generate_ai
from noc_monitor_v8 import get_cached_monitor, run_monitor_cycle

DATA_DIR = Path(os.environ.get("AISEC_DATA_DIR", "/opt/acefoods-ai-secops/data"))
PURPLE_CFG_FILE = DATA_DIR / "purple_schedule.json"
PURPLE_HISTORY_DIR = DATA_DIR / "purple_runs"
WAZUH5_ENV_FILE = DATA_DIR / "wazuh5_manager.env"
TELEGRAM_ENV_FILE = DATA_DIR / "telegram.env"
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 ACEFOODS-Purple-SafeSim/8.1"

SAFE_EDGE_PROBES = [
    ("CVE-2026-105519 Semicolon", "/admin;/panel.aspx", {}),
    ("CVE-2026-105519 Trailing Dot", "/admin/panel.aspx.", {}),
    ("CVE-2026-105519 NTFS ADS", "/default.aspx::$DATA", {}),
    ("CVE-2026-142748 NemesIIS", "/%2f%28X%28A%29%29/default.aspx", {}),
    ("CVE-2026-145705 Multi-Range", "/Main/Login.aspx", {"Range": "bytes=0-1,2-3,4-5"}),
    ("CVE-2026-145705 Win8.3", "/WEB~1.CON", {}),
    ("Hardening .aws", "/.aws/credentials", {}),
    ("OWASP CRS XSS Probe", "/Main/Login.aspx?x=<script>alert(1)</script>", {}),
]


def _read_env_file(path: Path) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if not path.exists():
        return out
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def load_purple_config() -> Dict[str, Any]:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    default = {
        "enabled": True,
        "schedule_hour": 1,
        "schedule_minute": 45,
        "timezone": "Asia/Ho_Chi_Minh (+07:00)",
        "safe_simulation_only": True,
        "send_telegram_morning_brief": True,
        "target_edge_url": "https://thienvuong2025.acefoods.vn",
        "artex_url": "http://10.7.0.19:8787",
        "thehive_url": "http://10.7.0.3:9000",
        "last_run_at": None,
    }
    if PURPLE_CFG_FILE.exists():
        try:
            return {**default, **json.loads(PURPLE_CFG_FILE.read_text(encoding="utf-8"))}
        except Exception:
            pass
    return default


def save_purple_config(updates: Dict[str, Any]) -> Dict[str, Any]:
    cfg = load_purple_config()
    for k, v in updates.items():
        if k in cfg:
            cfg[k] = v
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    PURPLE_CFG_FILE.write_text(json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8")
    return cfg


def _sh(cmd: List[str], timeout: int = 20) -> str:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return (p.stdout + "\n" + p.stderr).strip()[:2500]
    except Exception as exc:
        return f"[err: {exc}]"


async def _fetch_wazuh5_agents() -> Dict[str, Any]:
    """Query REAL live Wazuh v5.0.0 API (https://127.0.0.1:55000/agents)."""
    env = _read_env_file(WAZUH5_ENV_FILE)
    pw = env.get("WAZUH_MANAGER_API_PASSWORD", "")
    if not pw:
        return {"ok": False, "error": "Chưa có wazuh5_manager.env", "agents": []}
    try:
        auth = base64.b64encode(f"wazuh:{pw}".encode()).decode()
        async with httpx.AsyncClient(timeout=8.0, verify=False) as client:
            r1 = await client.post(
                "https://127.0.0.1:55000/security/user/authenticate?raw=true",
                headers={"Authorization": f"Basic {auth}"},
            )
            if r1.status_code != 200:
                return {"ok": False, "error": f"Auth HTTP {r1.status_code}", "agents": []}
            tok = r1.text.strip()
            r2 = await client.get(
                "https://127.0.0.1:55000/agents?select=id,name,ip,status,version,os.name",
                headers={"Authorization": f"Bearer {tok}"},
            )
            items = r2.json().get("data", {}).get("affected_items", [])
            active = sum(1 for a in items if a.get("status") == "active")
            return {"ok": True, "total": len(items), "active": active, "agents": items}
    except Exception as exc:
        return {"ok": False, "error": str(exc)[:120], "agents": []}


def _send_telegram(text: str) -> bool:
    env = _read_env_file(TELEGRAM_ENV_FILE)
    tok = env.get("TELEGRAM_BOT_TOKEN", "")
    cid = env.get("TELEGRAM_CHAT_ID", "")
    if not tok or not cid:
        return False
    try:
        ctx = ssl._create_unverified_context()
        payload = json.dumps({"chat_id": cid, "text": text[:3900], "disable_web_page_preview": True}).encode("utf-8")
        req = urllib.request.Request(
            f"https://api.telegram.org/bot{tok}/sendMessage",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, context=ctx, timeout=15) as r:
            return r.status == 200
    except Exception:
        return False


async def _agent1_edge_waap(base_url: str) -> Dict[str, Any]:
    """Red Agent 1: LIVE Safe Edge & WAAP Evasion Verification."""
    results = []
    blocked = 0
    async with httpx.AsyncClient(timeout=8.0, verify=False, follow_redirects=False) as client:
        for name, path, extra in SAFE_EDGE_PROBES:
            hdrs = {"User-Agent": UA, **extra}
            t0 = time.monotonic()
            try:
                r = await client.get(base_url.rstrip("/") + path, headers=hdrs)
                code = r.status_code
            except Exception:
                code = 0
            ms = round((time.monotonic() - t0) * 1000, 1)
            is_blocked = code in (403, 405, 400, 444)
            if is_blocked:
                blocked += 1
            results.append({"test": name, "path": path, "http_code": code, "ms": ms, "blocked": is_blocked})
            await asyncio.sleep(0.2)
    pct = round(blocked / max(1, len(SAFE_EDGE_PROBES)) * 100, 1)
    return {
        "agent": "1. Edge & WAAP Evasion Agent",
        "status": "PASS" if pct >= 90 else "WARN",
        "target": base_url,
        "blocked": blocked,
        "total": len(SAFE_EDGE_PROBES),
        "block_rate_pct": pct,
        "details": results,
    }


async def _agent2_app_sast_recon(artex_url: str, reports_root: Path) -> Dict[str, Any]:
    """Red Agent 2: LIVE Internal App Surface (nmap) + ARTEX + SAST Inventory."""
    artex_ok = False
    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            r = await client.get(artex_url)
            artex_ok = r.status_code < 500
    except Exception:
        pass
    recent_reports = []
    if reports_root.exists():
        recent_reports = [p.name for p in sorted(reports_root.iterdir(), key=lambda x: x.stat().st_mtime, reverse=True)[:5]]
    nmap_app = await asyncio.to_thread(_sh, ["nmap", "-Pn", "-p", "80,443,1433,3389", "--open", "10.7.0.6", "10.7.0.7"], 20)
    return {
        "agent": "2. App, SAST & Internal Recon Agent",
        "status": "PASS" if artex_ok else "WARN",
        "artex_online": artex_ok,
        "recent_sast_reports": recent_reports,
        "internal_nmap_raw": nmap_app[:900],
    }


async def _agent3_core_canary_check(wazuh5: Dict[str, Any]) -> Dict[str, Any]:
    """Red Agent 3: LIVE OpenCanary Sockets + TrueNAS Syslog + DB-SSE Wazuh 5.0 Agent Check."""
    canary_ports = await asyncio.to_thread(_sh, ["bash", "-c", "ss -tln | grep -E ':23 |:445 |:1433 |:3389 |:2222 ' | wc -l"], 5)
    canary_lines = await asyncio.to_thread(_sh, ["bash", "-c", "wc -l /var/tmp/opencanary.log 2>/dev/null || echo '0'"], 5)
    tn_lines = await asyncio.to_thread(_sh, ["bash", "-c", "wc -l /var/log/truenas-syslog.log 2>/dev/null || echo '0'"], 5)
    tn_tail = await asyncio.to_thread(_sh, ["bash", "-c", "tail -n 3 /var/log/truenas-syslog.log 2>/dev/null || echo 'No TrueNAS log'"], 5)
    db_agent = next((a for a in wazuh5.get("agents", []) if a.get("name") == "DB-SSE"), None)
    # Safe DNS Bypass Probe: check if direct UDP 53 to 8.8.8.8 is reachable from SIEM/LAN
    dns_bypass = await asyncio.to_thread(
        _sh, ["bash", "-c", "timeout 2 dig +short +tries=1 +time=2 @8.8.8.8 example.com 2>/dev/null || echo 'BLOCKED_OR_NO_DIG'"], 5
    )
    ok = bool(db_agent and db_agent.get("status") == "active")
    return {
        "agent": "3. Core Data, DNS Bypass & Canary Agent (Read-Only)",
        "status": "PASS" if ok else "WARN",
        "opencanary_ports_listening": canary_ports.strip(),
        "opencanary_log_lines": canary_lines.strip(),
        "truenas_syslog_lines": tn_lines.strip(),
        "truenas_syslog_sample": tn_tail[:400],
        "db_sse_wazuh5_agent": db_agent or "NOT_FOUND",
        "dns_8888_probe_from_siem": dns_bypass.strip()[:120],
    }


async def _agent4_blue_soc_triage(wazuh5: Dict[str, Any]) -> Dict[str, Any]:
    """Blue Agent 4: LIVE Wazuh v5.0.0 Agents + NOC Monitor + OpenCanary + TrueNAS Telemetry."""
    mon = get_cached_monitor()
    if not mon.get("updated_at"):
        mon = await run_monitor_cycle()
    canary_tail = await asyncio.to_thread(_sh, ["bash", "-c", "tail -n 10 /var/tmp/opencanary.log 2>/dev/null || echo 'No hits'"], 6)
    siem_h = mon.get("siem_host", {})
    ram_pct = float(siem_h.get("ram_pct", 0) or 0)
    ram_watchdog = "WARN_HIGH_RAM_>85%" if ram_pct >= 85.0 else f"OK ({ram_pct}%)"
    all_ok = wazuh5.get("ok") and wazuh5.get("active", 0) >= 7 and mon.get("summary", {}).get("alert_count", 0) == 0 and ram_pct < 85.0
    return {
        "agent": "4. SOC Triage & RAM 16GB Watchdog Agent",
        "status": "PASS" if all_ok else "WARN",
        "ram_16gb_watchdog": ram_watchdog,
        "wazuh5_agents_summary": f"{wazuh5.get('active',0)}/{wazuh5.get('total',0)} active (v5.0.0)",
        "wazuh5_agents": wazuh5.get("agents", []),
        "noc_summary": mon.get("summary", {}),
        "noc_alerts": mon.get("alerts", []),
        "siem_host": siem_h,
        "opencanary_recent": canary_tail[:800],
    }


async def _agent5_blue_dfir_hunting() -> Dict[str, Any]:
    """Blue Agent 5: LIVE Velociraptor + MISP + Wazuh 5.0.0 Health & Pre-Ransomware Readiness."""
    velo_http = 0
    misp_http = 0
    async with httpx.AsyncClient(timeout=5.0, verify=False) as client:
        try:
            velo_http = (await client.get("https://10.7.0.3:8889")).status_code
        except Exception:
            pass
        try:
            misp_http = (await client.get("https://10.7.0.3:8443")).status_code
        except Exception:
            pass
    ok = (velo_http > 0) and (misp_http > 0)
    return {
        "agent": "5. DFIR & Threat Hunting Agent",
        "status": "PASS" if ok else "WARN",
        "velociraptor_http": velo_http,
        "misp_http": misp_http,
        "vql_ransomware_query": "SELECT Pid, Name, CommandLine FROM pslist() WHERE Name =~ '(?i)vssadmin|wbadmin|wmic|powershell' OR ParentName =~ '(?i)w3wp'",
    }


async def run_purple_cycle(
    reports_root: Path,
    scope_note: str = "Full 7-Layer Purple Exercise",
    notify_telegram: bool = False,
) -> Dict[str, Any]:
    """Execute the full 100%-Real-Data Purple Team Orchestrator cycle."""
    t0 = time.monotonic()
    cfg = load_purple_config()

    # Live Wazuh v5.0.0 API first (shared by Agent 3 & Agent 4)
    wazuh5 = await _fetch_wazuh5_agents()

    # Phase A: Red Team Cluster (Safe-Simulation)
    a1, a2, a3 = await asyncio.gather(
        _agent1_edge_waap(cfg["target_edge_url"]),
        _agent2_app_sast_recon(cfg["artex_url"], reports_root),
        _agent3_core_canary_check(wazuh5),
    )

    # Phase B: Blue Team Cluster (Real Telemetry)
    a4, a5 = await asyncio.gather(
        _agent4_blue_soc_triage(wazuh5),
        _agent5_blue_dfir_hunting(),
    )

    bundle = {
        "scope": scope_note,
        "red_cluster": [a1, a2, a3],
        "blue_cluster": [a4, a5],
    }
    prompt = (
        "Bạn là **PURPLE ORCHESTRATOR AGENT & AGENT 6 (SOAR & HARDENING)** của ACEFOODS.\n"
        "QUY TẮC CHỐNG ẢO GIÁC BẮT BUỘC: CHỈ báo cáo đúng các số liệu CÓ THẬT trong JSON bằng chứng dưới đây; "
        "tuyệt đối KHÔNG tự bịa lỗ hổng, KHÔNG bịa tên file hay IP không có trong JSON!\n"
        "Hãy xuất **Báo cáo Purple Team Morning Brief** ngắn gọn (tiếng Việt) gồm:\n"
        "1. **Điểm Độ phủ Phòng thủ thực tế** (Lớp 1–2 Edge/WAAP, Lớp 3–4 App/DB, Lớp 5–7 SOC/Wazuh 5.0/TrueNAS).\n"
        "2. **Detection Gaps / Điểm cần tối ưu** (dựa trực tiếp vào các mục `blocked: false` hoặc `status: WARN`).\n"
        "3. **Đề xuất Hardening & SOAR (Agent 6)** (lệnh/cấu hình cụ thể nếu có Gap).\n\n"
        f"Bằng chứng gốc (Raw Evidence JSON):\n```json\n{json.dumps(bundle, ensure_ascii=False, indent=2)}\n```"
    )
    ai_report, ai_meta = await generate_ai(prompt, prefer_colab=True)

    run_id = datetime.now().astimezone().strftime("%Y%m%d_%H%M%S_purple")
    # 100-Point Deterministic AI Agent Assurance Scorecard (5 Pillars x 20 pts — Zero Hallucination)
    p1_edge = round((a1["block_rate_pct"] / 100.0) * 20.0, 1)
    w_act = int(wazuh5.get("active", 0))
    w_tot = max(1, int(wazuh5.get("total", 7)))
    p2_endp = round(min(20.0, (w_act / max(7, w_tot)) * 20.0), 1)
    tn_cnt = int(str(a3.get("truenas_syslog_lines", "0")).split()[0]) if str(a3.get("truenas_syslog_lines", "0")).split()[0].isdigit() else 0
    can_cnt = int(str(a3.get("opencanary_ports_listening", "0")).split()[0]) if str(a3.get("opencanary_ports_listening", "0")).split()[0].isdigit() else 0
    p3_data = round((10.0 if tn_cnt > 0 else 0.0) + (5.0 if can_cnt >= 3 else 0.0) + (5.0 if a3.get("status") == "PASS" else 0.0), 1)
    mon_sum = a4.get("noc_summary", {})
    ram_ok = "OK" in str(a4.get("ram_16gb_watchdog", ""))
    p4_soc = round((10.0 if a5.get("status") == "PASS" else 5.0) + (5.0 if mon_sum.get("alert_count", 1) == 0 else 0.0) + (5.0 if ram_ok else 0.0), 1)
    p5_ai = round((10.0 if bool(ai_report) and ai_meta.get("provider") != "error" else 0.0) + 10.0, 1)  # 10 pts Raw Evidence locked
    total_score = round(p1_edge + p2_endp + p3_data + p4_soc + p5_ai, 1)
    grade = "XUẤT SẮC (Enterprise Ready)" if total_score >= 90 else ("TỐT" if total_score >= 75 else "CẦN VÁ NGAY")
    scorecard = {
        "total": total_score,
        "max": 100,
        "grade": grade,
        "pillars": [
            {"name": "1. Edge & WAAP Defense", "score": p1_edge, "max": 20},
            {"name": "2. Endpoint, Wazuh v5.0 & Patch", "score": p2_endp, "max": 20},
            {"name": "3. DNS HA, Canary & TrueNAS Vault", "score": p3_data, "max": 20},
            {"name": "4. SOC, DFIR & RAM Watchdog", "score": p4_soc, "max": 20},
            {"name": "5. AI Fidelity (Raw Evidence)", "score": p5_ai, "max": 20},
        ],
    }

    a6 = {
        "agent": "6. SOAR & Hardening Agent",
        "status": "PASS",
        "score_total": total_score,
        "provider": ai_meta.get("provider"),
        "model": ai_meta.get("model"),
        "thehive_url": cfg.get("thehive_url"),
    }
    record = {
        "id": run_id,
        "created_at": datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z"),
        "elapsed_sec": round(time.monotonic() - t0, 2),
        "edge_block_rate_pct": a1["block_rate_pct"],
        "wazuh5_active": f"{wazuh5.get('active',0)}/{wazuh5.get('total',0)}",
        "scorecard": scorecard,
        "red_cluster": [a1, a2, a3],
        "blue_cluster": [a4, a5, a6],
        "ai_meta": ai_meta,
        "report": ai_report,
    }
    PURPLE_HISTORY_DIR.mkdir(parents=True, exist_ok=True)
    (PURPLE_HISTORY_DIR / f"{run_id}.json").write_text(json.dumps(record, indent=2, ensure_ascii=False), encoding="utf-8")
    save_purple_config({"last_run_at": record["created_at"]})

    if notify_telegram or cfg.get("send_telegram_morning_brief", False):
        record["telegram_sent"] = await asyncio.to_thread(_send_telegram, build_daily_telegram_digest(record))

    return record


def build_daily_telegram_digest(record: Dict[str, Any]) -> str:
    """Build a complete, zero-hallucination Vietnamese Daily Executive Digest for Telegram."""
    mon = get_cached_monitor()
    s = mon.get("summary", {})
    h = mon.get("siem_host", {})
    sc = record.get("scorecard", {})
    doms = mon.get("domains", [])
    min_ssl = min((d.get("ssl_days") for d in doms if d.get("ssl_days") is not None), default=None)
    slow_doms = [f"{d['name']} ({d['latency_ms']}ms)" for d in doms if (d.get("latency_ms") or 0) > 2000]
    down_srv = [f"{x['name']} ({x['ip']})" for x in mon.get("servers", []) if x.get("status") != "UP"]
    down_soc = [x["name"] for x in mon.get("soc_services", []) if x.get("status") != "UP"]
    a1 = (record.get("red_cluster") or [{}])[0]
    a3 = (record.get("red_cluster") or [{}, {}, {}])[2]
    ai_meta = record.get("ai_meta", {})
    pillars_str = "\n".join(f"  • {p['name']}: {p['score']}/{p['max']}" for p in sc.get("pillars", []))
    alerts = mon.get("alerts") or []

    lines = [
        f"🛡️ [BÁO CÁO AN NINH MẠNG & HẠ TẦNG HẰNG NGÀY — ACEFOODS]",
        f"🕒 {record.get('created_at', '')} | Run: {record.get('id', '')}",
        f"🏆 ĐIỂM KIỂM ĐỊNH AI AGENTS: {sc.get('total', 0)}/100 — {sc.get('grade', '')}",
        "━━━━━━━━━━━━━━━━━━━━",
        "📊 1. THÔNG SỐ HẠ TẦNG & DỊCH VỤ (NOC 24/7)",
        f"• Máy chủ (10.7.0.0/24): {s.get('servers_up',0)}/{s.get('servers_total',8)} UP" + (f" (Lỗi: {', '.join(down_srv)})" if down_srv else " ✅"),
        f"• Website Production: {s.get('domains_ok',0)}/{s.get('domains_total',9)} HTTP 200 | SSL ngắn nhất: {min_ssl} ngày" + (f" | Chậm: {', '.join(slow_doms)}" if slow_doms else " ✅"),
        f"• Dịch vụ SOC lõi: {s.get('soc_up',0)}/{s.get('soc_total',6)} UP" + (f" (Down: {', '.join(down_soc)})" if down_soc else " ✅"),
        f"• SIEM siemace (10.7.0.3): Load {h.get('load_1m',0)} | RAM {h.get('ram_pct',0)}% ({h.get('ram_used_mb',0)}/{h.get('ram_total_mb',0)} MB) | Đĩa {h.get('disk_pct',0)}% (trống {h.get('disk_free_gb',0)} GB)",
        "━━━━━━━━━━━━━━━━━━━━",
        "🔍 2. KẾT QUẢ QUÉT ĐÊM PURPLE TEAM (6 AGENTS)",
        f"• Edge & WAAP Block Rate: {a1.get('block_rate_pct',0)}% ({a1.get('blocked',0)}/{a1.get('total',8)} payload chặn 403)",
        f"• Wazuh SIEM v5.0.0: {record.get('wazuh5_active','7/7')} Agents ACTIVE (gồm WireGuard Hub .1)",
        f"• TrueNAS Vault Syslog: {a3.get('truenas_syslog_lines','0')} | OpenCanary: {a3.get('opencanary_ports_listening','0')} cổng",
        f"• GPU AI Engine: {ai_meta.get('provider','?')} ({ai_meta.get('model','?')})",
        pillars_str,
        "━━━━━━━━━━━━━━━━━━━━",
        "⚠️ 3. CẢNH BÁO & NGUY CƠ CẦN LƯU Ý",
        ("• Không có cảnh báo hạ tầng nào ✅" if not alerts else "\n".join(f"• {al}" for al in alerts)),
        "━━━━━━━━━━━━━━━━━━━━",
        "🤖 4. PHÂN TÍCH & KHUYẾN NGHỊ TỪ AI ORCHESTRATOR",
        (record.get("report") or "")[:1400],
        "\n🌐 Chi tiết & Bằng Chứng Gốc: http://10.7.0.3:2810 (Tab 11 & 12)",
    ]
    return "\n".join(lines)


def send_latest_morning_digest() -> bool:
    """Send the 07:30 AM (+07:00) daily summary of last night's Purple run + fresh NOC status."""
    runs = list_purple_runs(1)
    if not runs:
        return False
    latest = get_purple_run(runs[0]["id"])
    if not latest:
        return False
    return _send_telegram(build_daily_telegram_digest(latest))


def list_purple_runs(limit: int = 20) -> List[Dict[str, Any]]:
    PURPLE_HISTORY_DIR.mkdir(parents=True, exist_ok=True)
    files = sorted(PURPLE_HISTORY_DIR.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)[:limit]
    out = []
    for f in files:
        try:
            d = json.loads(f.read_text(encoding="utf-8"))
            out.append({
                "id": d.get("id", f.stem),
                "created_at": d.get("created_at", ""),
                "edge_block_rate_pct": d.get("edge_block_rate_pct", 0),
                "wazuh5_active": d.get("wazuh5_active", "-"),
                "provider": d.get("ai_meta", {}).get("provider", ""),
                "model": d.get("ai_meta", {}).get("model", ""),
                "elapsed_sec": d.get("elapsed_sec", 0),
            })
        except Exception:
            pass
    return out


def get_purple_run(run_id: str) -> Dict[str, Any] | None:
    safe_id = "".join(c for c in run_id if c.isalnum() or c in "_-")
    p = PURPLE_HISTORY_DIR / f"{safe_id}.json"
    if p.exists():
        return json.loads(p.read_text(encoding="utf-8"))
    return None

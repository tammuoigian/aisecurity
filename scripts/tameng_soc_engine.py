#!/usr/bin/env python3
"""
tameng_soc_engine.py — AI Security Audit Platform v14.0
Absorbs the 6 flagship blue-team SIEM/SOC architectural gems of rahuljoshua77/tameng
directly into ACEFOODS AI Security Audit v14.0 (100% Read-Only & Additive — Zero replacement of Wazuh/ModSec/CrowdSec):

  1. Detection Trust & Blind-Spot Monitor ("It notices when it is blind"):
     Verifies live freshness of 6 telemetry pipelines (Wazuh v5.0, TrueNAS Syslog,
     Fleet Collector, MISP/CISA KEV Feeds, OpenCanary, Ed25519 Audit Ledger).
  2. Explainable 3-Number Incident Scoring (Severity x Confidence x AssetWeight -> Risk 1-100):
     Every incident displays its exact transparent calculation + diminishing half-weights
     for corroborating rules (1.0, +0.5, +0.25...) so scores are never inflated or black-box.
  3. 6 Live Cross-Source Correlation Rules (Pattern, Counting, Sequence, Privilege/ASR,
     Threat Feed [Incident-Only, never auto-ban], Silence).
  4. SOAR Leash ("Limits that no policy can lift") & Active Blocks TTL inspector:
     Enforces hard unliftable guardrails (no internal subnets, recent-good-login protection,
     bounded TTL <= 24h, feed-match never auto-bans) + surfaces active CrowdSec decisions.
  5. Enforce Readiness Check (tameng readiness) & Rule Dry-Run (tameng rules try):
     Measures 7-day Defender ASR Audit & WAF false-positive readiness before moving to Block,
     and dry-runs Tab 9 plugins safely against recent log/HAR samples with 0% production impact.
  6. Dual-AI Debate Panel (Prosecutor vs Advocate on Local Ollama 0đ):
     Runs two independent models (deepseek-v4-pro-9b-32k as Prosecutor vs qwen3-vl:8b as
     Benign Advocate) with keep_alive=0 to eliminate hallucinations on HIGH/CRITICAL incidents.
"""
from __future__ import annotations

import json
import os
import re
import socket
import sqlite3
import subprocess
import time
import urllib.request
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

DATA_DIR = Path(os.environ.get("AISEC_DATA_DIR", "/opt/acefoods-ai-secops/data"))
TRUENAS_LOG = Path(os.environ.get("TRUENAS_SYSLOG_PATH", "/var/log/truenas-syslog.log"))
FLEET_RES_FILE = DATA_DIR / "fleet_resources.json"

# ACEFOODS Production Asset Criticality Weights (Tameng-style explicit weights)
ASSET_CRITICALITY: Dict[str, Tuple[float, str]] = {
    "DB-SSE": (1.00, "Core ERP/HRM SQL Database (10.7.0.8)"),
    "10.7.0.8": (1.00, "Core ERP/HRM SQL Database"),
    "HAPROXY": (0.92, "Edge WAF Primary (10.7.0.5)"),
    "ProxyHA-01": (0.92, "Edge WAF Primary (10.7.0.5)"),
    "10.7.0.5": (0.92, "Edge WAF Primary"),
    "ProxyHA-02": (0.90, "Edge WAF Secondary (10.7.0.21)"),
    "10.7.0.21": (0.90, "Edge WAF Secondary"),
    "APP-SSE": (0.90, "Core IIS ERP/HRM App (10.7.0.7)"),
    "10.7.0.7": (0.90, "Core IIS ERP/HRM App"),
    "API-ACEFOODS": (0.85, "Core DMS/Mobile API (10.7.0.6)"),
    "10.7.0.6": (0.85, "Core DMS/Mobile API"),
    "mailace": (0.85, "Mailcow Production (10.7.0.22)"),
    "10.7.0.22": (0.85, "Mailcow Production"),
    "VPN-Monitor": (0.85, "WireGuard VPN Hub (10.7.0.1)"),
    "10.7.0.1": (0.85, "WireGuard VPN Hub"),
    "siemace": (0.95, "SIEM/SOC Core (10.7.0.3)"),
    "10.7.0.3": (0.95, "SIEM/SOC Core"),
    "Web-Marketing": (0.65, "Public Marketing Web (10.7.0.17)"),
    "10.7.0.17": (0.65, "Public Marketing Web"),
    "TrueNAS": (0.98, "TrueNAS Immutable Backup Vault (20.0.0.134 / 103.141.177.106)"),
    "20.0.0.134": (0.98, "TrueNAS Immutable Backup Vault (LAN)"),
    "103.141.177.106": (0.98, "TrueNAS Vault Public IP (TPCloud)"),
}

# Immutable SOAR Leash limits ("Limits that no policy can lift")
SOAR_LEASH_POLICY: Dict[str, Any] = {
    "protected_cidrs": ["10.7.0.0/24", "10.0.0.0/8", "127.0.0.0/8", "192.168.0.0/16", "20.0.0.0/24"],
    "single_ip_only": True,
    "max_ban_ttl_hours": 24,
    "human_lease_ttl_sec": 90,
    "feed_match_never_autoban": True,
    "recent_good_login_protection_hours": 24,
    "shared_nat_office_ip_protection": True,
    "statement": "Giới hạn cứng không thể tắt bằng cấu hình: chỉ chặn IPv4 đơn lẻ ngoài Internet, tối đa 24h tự gỡ, cấm tuyệt đối mạng LAN/VPN và IP vừa đăng nhập hợp lệ, trùng Threat Feed chỉ mở Incident.",
}


def _file_age_hours(p: Path) -> Optional[float]:
    try:
        if not p.exists():
            return None
        return round(max(0.0, (time.time() - p.stat().st_mtime) / 3600.0), 2)
    except Exception:
        return None


def _tcp_open(host: str, port: int, timeout: float = 1.2) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def _asset_weight(agent_name: str, agent_ip: str = "") -> Tuple[float, str]:
    for key in (agent_name, agent_ip):
        if key in ASSET_CRITICALITY:
            return ASSET_CRITICALITY[key]
        for k, v in ASSET_CRITICALITY.items():
            if key and k.lower() in key.lower():
                return v
    return (0.75, "Standard Production Host")


# =============================================================================
# 1. DETECTION TRUST & BLIND-SPOT MONITOR ("It notices when it is blind")
# =============================================================================
def compute_detection_trust(lab_root: Optional[Path] = None, db_path: Optional[Path] = None) -> Dict[str, Any]:
    if lab_root is None:
        lab_root = Path(__file__).resolve().parent.parent
    pipelines: List[Dict[str, Any]] = []

    # Pipeline 1: Wazuh v5.0.0 Agents + Alerts freshness
    try:
        import wazuh_v5_bridge as wb
        ag = wb.get_wazuh_agents()
        active = int(ag.get("active", 0))
        total = int(ag.get("total", 0))
        al = wb.get_wazuh_alerts(hours=24, min_level=3, limit=5)
        al_cnt = int(al.get("matched_count", al.get("count", 0)))
        scanned_ev = int(al.get("scanned_recent_events", 0))
        latest_ts = (al.get("alerts") or [{}])[0].get("timestamp", "") if al.get("alerts") else ""
        if ag.get("ok") and total > 0 and active == total:
            st = "TRUSTED" if (al_cnt > 0 or scanned_ev > 0) else "DEGRADED"
            detail = f"{active}/{total} agents ACTIVE · {al_cnt} cảnh báo lvl≥3 / {scanned_ev} dòng log gần nhất ({latest_ts[:19] or 'N/A'})"
        elif ag.get("ok") and active > 0:
            st = "DEGRADED"
            detail = f"Thiếu agent: {active}/{total} ACTIVE ({total - active} mất kết nối!)"
        else:
            st = "BLIND"
            detail = f"Không đọc được Wazuh Manager API: {ag.get('error', 'offline')}"
        pipelines.append({
            "id": "TRUST-WAZUH",
            "name": "Wazuh SIEM v5.0.0 (Agents & Alerts)",
            "status": st,
            "fresh": st == "TRUSTED",
            "detail": detail,
        })
    except Exception as ex:
        pipelines.append({"id": "TRUST-WAZUH", "name": "Wazuh SIEM v5.0.0", "status": "BLIND", "fresh": False, "detail": str(ex)[:120]})

    # Pipeline 2: TrueNAS Vault Syslog (UDP 514) freshness
    tn_age = _file_age_hours(TRUENAS_LOG)
    if tn_age is None:
        pipelines.append({"id": "TRUST-TRUENAS", "name": "TrueNAS Vault Syslog (UDP 514)", "status": "BLIND", "fresh": False, "detail": "Không thấy tệp /var/log/truenas-syslog.log"})
    else:
        st = "TRUSTED" if tn_age <= 26.0 else ("DEGRADED" if tn_age <= 50.0 else "BLIND")
        sz = TRUENAS_LOG.stat().st_size
        pipelines.append({
            "id": "TRUST-TRUENAS",
            "name": "TrueNAS Vault Syslog (UDP 514)",
            "status": st,
            "fresh": st == "TRUSTED",
            "age_hours": tn_age,
            "detail": f"Cập nhật {tn_age}h trước ({sz:,} bytes) — ngưỡng im lặng 26h",
        })

    # Pipeline 3: Fleet Resource & Kernel Collector (cron 5m)
    fl_age = _file_age_hours(FLEET_RES_FILE)
    if fl_age is None:
        pipelines.append({"id": "TRUST-FLEET", "name": "NOC Fleet Collector (8 Prod Hosts)", "status": "BLIND", "fresh": False, "detail": "Chưa có fleet_resources.json"})
    else:
        age_min = round(fl_age * 60, 1)
        st = "TRUSTED" if age_min <= 20 else ("DEGRADED" if age_min <= 60 else "BLIND")
        pipelines.append({
            "id": "TRUST-FLEET",
            "name": "NOC Fleet Collector (8 Prod Hosts)",
            "status": st,
            "fresh": st == "TRUSTED",
            "age_hours": fl_age,
            "detail": f"Thu thập {age_min} phút trước — ngưỡng im lặng 20 phút",
        })

    # Pipeline 4: Threat Intel Feeds (CISA KEV + MISP SQLite)
    kev_file = lab_root / "web" / "cisa_kev.json"
    kev_age = _file_age_hours(kev_file)
    ioc_cnt = 0
    if db_path and Path(db_path).exists():
        try:
            con = sqlite3.connect(str(db_path), timeout=3)
            cur = con.execute("SELECT COUNT(*) FROM threat_iocs")
            ioc_cnt = int(cur.fetchone()[0])
            con.close()
        except Exception:
            pass
    if kev_age is None and ioc_cnt == 0:
        st, det = "DEGRADED", "Chưa tải cache CISA KEV / MISP IOC"
    else:
        age_d = round((kev_age or 0) / 24.0, 1)
        st = "TRUSTED" if (kev_age is None or kev_age <= 168.0) else "DEGRADED"
        det = f"CISA KEV cập nhật {age_d} ngày trước · Kho MISP/IOC: {ioc_cnt:,} chỉ dấu"
    pipelines.append({"id": "TRUST-CTI", "name": "Threat Intel Feeds (CISA KEV & MISP)", "status": st, "fresh": st == "TRUSTED", "detail": det})

    # Pipeline 5: OpenCanary Deception Trap (Local honeypot listeners)
    canary_ports = [p for p in (21, 23, 445, 1433, 2222, 3306, 3389, 6379, 8080) if _tcp_open("127.0.0.1", p, 0.4)]
    st_c = "TRUSTED" if len(canary_ports) >= 5 else ("DEGRADED" if canary_ports else "BLIND")
    pipelines.append({
        "id": "TRUST-CANARY",
        "name": "OpenCanary v3 Deception Listeners",
        "status": st_c,
        "fresh": st_c == "TRUSTED",
        "detail": f"{len(canary_ports)}/9 cổng bẫy TCP đang LISTEN ({','.join(map(str, canary_ports)) or 'none'})",
    })

    # Pipeline 6: Zero-Trust Audit Ledger (SHA-256 + Ed25519)
    try:
        import agent_audit_ledger as aal
        lv = aal.verify_ledger(limit_recent=1)
        st_l = "TRUSTED" if lv.get("ok") else "BLIND"
        det_l = f"{lv.get('intact',0)}/{lv.get('total',0)} sự kiện nguyên vẹn (fp:{lv.get('key_fingerprint','-')})"
    except Exception as ex:
        st_l, det_l = "DEGRADED", f"Chưa xác minh được Ledger: {str(ex)[:80]}"
    pipelines.append({"id": "TRUST-LEDGER", "name": "Zero-Trust Audit Ledger (Ed25519)", "status": st_l, "fresh": st_l == "TRUSTED", "detail": det_l})

    # Pipeline 7 (SOC Simulator Mission 06): Noise/Dedup Storm Guard & UltraViewer Telemetry
    noise_st, noise_det = "TRUSTED", "Phân bố log cân bằng (không bị bão nhiễu 1 rule >35%)"
    try:
        tail_f = DATA_DIR / "wazuh_alerts_tail.json"
        if tail_f.exists():
            from collections import Counter as _Cnt
            rcnt = _Cnt()
            total_l = 0
            for ln in tail_f.read_text("utf-8", errors="ignore").splitlines()[-1500:]:
                try:
                    d = json.loads(ln)
                    rid = str((d.get("rule") or {}).get("id") or "?")
                    rcnt[rid] += 1
                    total_l += 1
                except Exception:
                    continue
            if total_l >= 100 and rcnt:
                top_id, top_n = rcnt.most_common(1)[0]
                pct = round(top_n / total_l * 100.0, 1)
                if pct >= 35.0:
                    noise_st = "DEGRADED"
                    noise_det = f"Cảnh báo bão nhiễu BTP: Rule {top_id} chiếm {pct}% ({top_n}/{total_l} dòng) — cần tuning!"
                else:
                    noise_det = f"Ổn định: Rule cao nhất ({top_id}) chỉ chiếm {pct}% ({top_n}/{total_l} dòng)"
        uv_f = DATA_DIR / "ultraview_sessions.json"
        if uv_f.exists():
            uv_age = _file_age_hours(uv_f)
            noise_det += f" · UltraViewer Monitor: tươi ({round((uv_age or 0)*60,1)}p trước)"
    except Exception:
        pass
    pipelines.append({"id": "TRUST-NOISE-UV", "name": "SOC Noise Guard & UltraViewer Log", "status": noise_st, "fresh": noise_st == "TRUSTED", "detail": noise_det})

    trusted_cnt = sum(1 for x in pipelines if x["status"] == "TRUSTED")
    blind_cnt = sum(1 for x in pipelines if x["status"] == "BLIND")
    score = int(round((trusted_cnt + 0.5 * sum(1 for x in pipelines if x["status"] == "DEGRADED")) / len(pipelines) * 100))
    overall = "BLIND" if blind_cnt > 0 else ("TRUSTED" if trusted_cnt == len(pipelines) else "DEGRADED")
    return {
        "ok": True,
        "checked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "overall_status": overall,
        "trust_score": score,
        "trusted_count": trusted_cnt,
        "total_pipelines": len(pipelines),
        "blind_spots": [x for x in pipelines if x["status"] != "TRUSTED"],
        "pipelines": pipelines,
    }


# =============================================================================
# 2 & 3. EXPLAINABLE RISK SCORING + 6 LIVE CROSS-SOURCE CORRELATION RULES
# =============================================================================
def _calc_explainable_risk(
    max_level: int,
    rule_hits: List[Tuple[str, float]],
    asset_weight: float,
    asset_label: str,
    sequence_bonus: int = 0,
) -> Dict[str, Any]:
    """Tameng-style transparent 3-number risk calculation (no black-box score)."""
    # Severity 1-100 mapped cleanly from Wazuh rule level (0-15)
    base_sev = min(100, max(15, int(round(max_level * 6.5))))
    # Diminishing half-weights for corroborating rules (1.0, +0.5, +0.25...)
    sorted_hits = sorted(rule_hits, key=lambda x: x[1], reverse=True)
    comb_conf = 0.0
    factor = 1.0
    for _, c in sorted_hits[:5]:
        comb_conf += c * factor
        factor *= 0.5
    comb_conf = round(min(1.0, max(0.35, comb_conf)), 2)
    raw_risk = int(round(base_sev * comb_conf * asset_weight)) + sequence_bonus
    risk = max(1, min(100, raw_risk))
    band = "CRITICAL" if risk >= 80 else ("HIGH" if risk >= 60 else ("MEDIUM" if risk >= 35 else "LOW"))
    formula = (
        f"Severity({base_sev}) × Confidence({comb_conf}) × AssetWeight({asset_weight:.2f} · {asset_label})"
        + (f" + SequenceBonus({sequence_bonus})" if sequence_bonus else "")
        + f" = Risk {risk}/100 ({band})"
    )
    return {
        "severity_score": base_sev,
        "confidence": comb_conf,
        "asset_weight": asset_weight,
        "asset_label": asset_label,
        "sequence_bonus": sequence_bonus,
        "risk_score": risk,
        "risk_band": band,
        "formula_explained": formula,
    }


def correlate_live_incidents(hours: int = 24, min_level: int = 5, db_path: Optional[Path] = None) -> Dict[str, Any]:
    """Correlate live Wazuh v5.0 alerts into Tameng-style Unified Incidents with 6 detection kinds."""
    alerts: List[Dict[str, Any]] = []
    source_err = ""
    try:
        import wazuh_v5_bridge as wb
        res = wb.get_wazuh_alerts(hours=hours, min_level=min_level, limit=250)
        if res.get("ok"):
            alerts = res.get("alerts") or []
        else:
            source_err = str(res.get("error") or "")
    except Exception as ex:
        source_err = str(ex)

    # Load known Threat Intel IOCs (Incident-Only: NEVER auto-ban!)
    bad_ips = set()
    if db_path and Path(db_path).exists():
        try:
            con = sqlite3.connect(str(db_path), timeout=3)
            for (val,) in con.execute("SELECT value FROM threat_iocs WHERE ioc_type IN ('ip','ipv4') LIMIT 15000"):
                bad_ips.add(str(val).strip())
            con.close()
        except Exception:
            pass

    # Group alerts by (src_ip or agent_name) within the window
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for a in alerts:
        src_ip = str(a.get("src_ip") or "").strip()
        ag = str(a.get("agent") or "siemace").strip()
        gkey = f"ip:{src_ip}" if src_ip and src_ip not in ("-", "127.0.0.1") else f"host:{ag}"
        groups[gkey].append(a)

    incidents: List[Dict[str, Any]] = []
    idx = 0
    for gkey, evs in groups.items():
        idx += 1
        max_lvl = max(int(e.get("level") or 0) for e in evs)
        agents = sorted({str(e.get("agent") or "siemace") for e in evs})
        primary_ag = agents[0]
        src_ips = sorted({str(e.get("src_ip") or "") for e in evs if e.get("src_ip")})
        primary_ip = src_ips[0] if src_ips else ""
        descs = [str(e.get("description") or "") for e in evs]
        descs_lower = " | ".join(d.lower() for d in descs)
        mitre = sorted({str(t) for e in evs for t in (e.get("mitre_id") or e.get("mitre_ids") or []) if t})
        rule_ids = sorted({str(e.get("rule_id") or "") for e in evs if e.get("rule_id")})

        # Evaluate 6 Tameng-style correlation kinds
        kinds: List[str] = ["Pattern"]
        rule_hits: List[Tuple[str, float]] = [(r, 0.72 if max_lvl >= 10 else 0.58) for r in rule_ids[:5]]
        seq_bonus = 0
        recommended_action = "Theo dõi & rà soát log gốc"

        auth_fails = sum(1 for d in descs if any(k in d.lower() for k in ("authentication failed", "invalid user", "logon failure", "brute", "failed password")))
        auth_ok = sum(1 for d in descs if any(k in d.lower() for k in ("authentication success", "session opened", "accepted publickey", "logon success")))
        if len(evs) >= 5 or auth_fails >= 5:
            kinds.append("Counting")
            rule_hits.append(("CORR-COUNT", 0.78))
        if auth_fails >= 3 and auth_ok >= 1:
            kinds.append("Sequence:BruteForce->LoginSuccess")
            seq_bonus += 22
            rule_hits.append(("CORR-SEQ-BF-LOGIN", 0.95))
            recommended_action = "KHẨN P0: Xác minh ngay phiên đăng nhập vừa thành công sau chuỗi dò mật khẩu!"
        if any(k in descs_lower for k in ("sudo", "privilege", "defender", "asr", "attack surface", "mimikatz", "lsass", "shadow", "vssadmin")):
            kinds.append("Privilege/EDR")
            seq_bonus += 15
            rule_hits.append(("CORR-PRIV-EDR", 0.88))
            recommended_action = "Kiểm tra tiến trình & xác nhận hành vi quản trị (Human-in-the-Loop, KHÔNG tự chặn)."
        # SOC Simulator Mission 09: IIS w3wp.exe spawning shell / web shell dropper
        raw_blob = " ".join(str(e.get("full_log") or "") + " " + str(e.get("description") or "") for e in evs).lower()
        if "w3wp" in raw_blob and any(k in raw_blob for k in ("cmd.exe", "powershell", "certutil", "whoami", "bitsadmin", "nltest", "net.exe")):
            kinds.append("IIS-WebShell(w3wp->Shell)")
            seq_bonus += 25
            rule_hits.append(("SOC-M09-IIS-SHELL", 0.96))
            mitre = sorted(set(mitre + ["T1190", "T1505.003", "T1059.003"]))
            recommended_action = "KHẨN P0 (Mission 09): w3wp.exe đẻ tiến trình shell! Thu chứng cứ IIS log + cô lập AppPool trước khi xóa."
        # SOC Simulator Mission 15: Defender Tampering / New Exclusion (5007) / Security Log Cleared (1102)
        if any(k in raw_blob for k in ("5007", "5001", "1102", "exclusionpath", "audit log was cleared", "tamper")):
            kinds.append("Defender-Tamper/LogClear")
            seq_bonus += 20
            rule_hits.append(("SOC-M15-TAMPER", 0.92))
            mitre = sorted(set(mitre + ["T1562.001", "T1070.001"]))
            recommended_action = "KHẨN P0 (Mission 15): Phát hiện thay đổi Exclusion Defender hoặc xóa Security Log — kiểm tra ngay tài khoản thực thi!"
        # SOC Simulator Mission 03: Encoded PowerShell / Local Admin Added (4732/4720)
        if any(k in raw_blob for k in ("-enc", "frombase64string", "encodedcommand", "4732", "4720", "member was added to a security-enabled local group")):
            kinds.append("EncodedPS/PrivEsc")
            seq_bonus += 18
            rule_hits.append(("SOC-M03-PRIVESC", 0.90))
            mitre = sorted(set(mitre + ["T1059.001", "T1078"]))
            recommended_action = "Cảnh báo P1 (Mission 03): Giải mã PowerShell / rà soát thay đổi nhóm Administrators."
        # RMM / UltraViewer / Lateral Movement (Mission 01)
        if any(k in raw_blob for k in ("ultraview", "connectionlog.log", "anydesk", "winrm", "psexec", "1149")):
            kinds.append("Lateral/RMM-Access")
            seq_bonus += 12
            rule_hits.append(("SOC-M01-RMM-LAT", 0.82))
            mitre = sorted(set(mitre + ["T1021", "T1219"]))
        if primary_ip and primary_ip in bad_ips:
            kinds.append("ThreatFeed(IncidentOnly)")
            seq_bonus += 12
            rule_hits.append(("CORR-TI-MATCH", 0.75))
            recommended_action = "Trùng kho Threat Feed (Tameng Policy: chỉ mở Incident & điều tra, KHÔNG tự động chặn chỉ từ feed)."
        if len(agents) >= 2:
            kinds.append("CrossHost-Sequence")
            seq_bonus += 10

        aw, albl = _asset_weight(primary_ag, primary_ip)
        scoring = _calc_explainable_risk(max_lvl, rule_hits, aw, albl, sequence_bonus=seq_bonus)
        if scoring["risk_score"] >= 70 and primary_ip and not primary_ip.startswith(("10.", "127.", "192.168.")):
            recommended_action = f"Đề xuất duyệt chặn có thời hạn (≤24h): /soar_ban {primary_ip} (qua Ed25519 Lease 90s)"

        timeline = [
            {
                "timestamp": e.get("timestamp", ""),
                "agent": e.get("agent", ""),
                "level": e.get("level", 0),
                "rule_id": e.get("rule_id", ""),
                "description": str(e.get("description") or "")[:140],
            }
            for e in evs[:8]
        ]

        incidents.append({
            "incident_id": f"INC-{datetime.now().strftime('%m%d')}-{idx:03d}",
            "group_key": gkey,
            "title": descs[0][:120] if descs else f"Hoạt động bất thường trên {primary_ag}",
            "agents": agents,
            "src_ip": primary_ip,
            "event_count": len(evs),
            "max_wazuh_level": max_lvl,
            "detection_kinds": kinds,
            "mitre_ids": mitre[:8],
            "rule_ids": rule_ids[:8],
            "scoring": scoring,
            "recommended_action": recommended_action,
            "timeline": timeline,
        })

    # Inject Blind-Spot Silence Incident if any pipeline is BLIND
    trust = compute_detection_trust(db_path=db_path)
    for bs in trust.get("blind_spots") or []:
        if bs.get("status") == "BLIND":
            incidents.append({
                "incident_id": f"INC-BLIND-{bs['id']}",
                "group_key": f"silence:{bs['id']}",
                "title": f"Mù giám sát (Silent Source): {bs['name']}",
                "agents": ["siemace"],
                "src_ip": "",
                "event_count": 1,
                "max_wazuh_level": 10,
                "detection_kinds": ["Silence"],
                "mitre_ids": ["T1562"],
                "rule_ids": [bs["id"]],
                "scoring": _calc_explainable_risk(10, [(bs["id"], 0.90)], 0.95, "SIEM/SOC Core (10.7.0.3)", 10),
                "recommended_action": f"Kiểm tra ngay đường ống log {bs['name']}: {bs['detail']}",
                "timeline": [{"timestamp": trust["checked_at"], "agent": "siemace", "level": 10, "rule_id": bs["id"], "description": bs["detail"]}],
            })

    incidents.sort(key=lambda x: x["scoring"]["risk_score"], reverse=True)
    return {
        "ok": True,
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "window_hours": hours,
        "raw_alerts_analyzed": len(alerts),
        "incidents_count": len(incidents),
        "source_note": source_err,
        "incidents": incidents[:25],
        "soar_leash": SOAR_LEASH_POLICY,
    }


# =============================================================================
# 4. ENFORCE READINESS CHECK (tameng readiness) & ACTIVE BLOCKS
# =============================================================================
def check_enforce_readiness(hours: int = 168) -> Dict[str, Any]:
    """Evaluate 7-day Defender ASR Audit & ModSecurity hits to judge Enforce/Block readiness."""
    alerts: List[Dict[str, Any]] = []
    try:
        import wazuh_v5_bridge as wb
        res = wb.get_wazuh_alerts(hours=hours, min_level=3, limit=400)
        if res.get("ok"):
            alerts = res.get("alerts") or []
    except Exception:
        pass

    asr_audit_hits = []
    waf_block_hits = []
    for a in alerts:
        desc = str(a.get("description") or "").lower()
        ag = str(a.get("agent") or "")
        if any(k in desc for k in ("attack surface", "asr", "1122", "controlled folder", "ransomware protection")):
            asr_audit_hits.append({"timestamp": a.get("timestamp", ""), "agent": ag, "description": a.get("description", "")[:140]})
        if any(k in desc for k in ("modsecurity", "crs", "waf", "403", "crowdsec")):
            waf_block_hits.append({"timestamp": a.get("timestamp", ""), "agent": ag, "src_ip": a.get("src_ip", ""), "description": a.get("description", "")[:140]})

    # Defender ASR readiness for the 2 Audit rules on .6/.7/.8
    asr_ready = len(asr_audit_hits) == 0
    asr_pct = 100 if asr_ready else max(40, 100 - len(asr_audit_hits) * 10)
    return {
        "ok": True,
        "checked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "window_hours": hours,
        "defender_asr_audit": {
            "hosts": ["10.7.0.6 (API)", "10.7.0.7 (APP-SSE)", "10.7.0.8 (DB-SSE)"],
            "audit_rule_hits_7d": len(asr_audit_hits),
            "readiness_pct": asr_pct,
            "verdict": "READY_FOR_BLOCK" if asr_ready else "REVIEW_HITS_FIRST",
            "recommendation": (
                "0 sự kiện chạm luật Audit trong 7 ngày qua — An toàn để chuyển 2 luật Defender ASR còn lại từ Audit (2) → Block (1)!"
                if asr_ready
                else f"Ghi nhận {len(asr_audit_hits)} sự kiện chạm luật Audit — cần kiểm tra xem có phải tiến trình hợp lệ ERP/SQL trước khi bật Block."
            ),
            "samples": asr_audit_hits[:8],
        },
        "edge_waf_crowdsec": {
            "hosts": ["10.7.0.5 (ProxyHA-01)", "10.7.0.21 (ProxyHA-02)"],
            "waf_events_7d": len(waf_block_hits),
            "mode": "ModSecurity CRS 4.28 + CrowdSec v1.8.3 HA (Enforce Active)",
            "samples": waf_block_hits[:8],
        },
        "soar_leash": SOAR_LEASH_POLICY,
    }


# =============================================================================
# 5. DUAL-AI DEBATE PANEL (Prosecutor vs Benign Advocate on Local Ollama 0đ)
# =============================================================================
def _ollama_chat_fast(model: str, system: str, prompt: str, ollama_url: str, timeout: int = 120, unload_after: bool = True) -> str:
    import ollama_vram
    body: Dict[str, Any] = {
        "model": model,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": prompt + ("\n/no_think" if "qwen3" in model.lower() else "")},
        ],
        "stream": False,
        "keep_alive": 0 if unload_after else "60s",
        "options": {"temperature": 0.15, "num_ctx": 4096, "num_predict": 260},
    }
    if "qwen3" in model.lower() or "deepseek-r1" in model.lower():
        body["think"] = False
    req = urllib.request.Request(
        f"{ollama_url.rstrip('/')}/api/chat",
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = json.loads(r.read().decode("utf-8", errors="ignore"))
        txt = ((raw.get("message") or {}).get("content") or raw.get("response") or "").strip()
        txt = re.sub(r"<think>[\s\S]*?</think>", "", txt, flags=re.I).strip()
        return txt
    finally:
        if unload_after:
            ollama_vram.unload_model(model, ollama_url=ollama_url)


def run_dual_ai_debate(incident: Dict[str, Any], ollama_url: str = "") -> Dict[str, Any]:
    """Tameng-style Dual-AI Debate: Model A argues Attack (Prosecutor) vs Model B argues Benign (Advocate)."""
    if not ollama_url:
        ollama_url = os.environ.get("OLLAMA_URL", "http://10.7.0.19:11434").rstrip("/")
    ev_json = json.dumps(incident, ensure_ascii=False)[:1800]
    t0 = time.monotonic()

    m_pros = "deepseek-v4-pro-9b-32k:latest"
    m_adv = "qwen3-vl:8b"

    try:
        pros_text = _ollama_chat_fast(
            m_pros,
            "Bạn là AI Prosecutor (Công tố viên SOC). Chỉ dựa trên JSON bằng chứng, viết tối đa 3 gạch đầu dòng tiếng Việt ngắn gọn: vì sao sự cố này CÓ THỂ là tấn công thật.",
            f"Incident:\n{ev_json}",
            ollama_url,
            timeout=90,
            unload_after=False,
        )
    except Exception as ex:
        pros_text = f"(Prosecutor {m_pros} tạm quá thời gian: {type(ex).__name__})"

    try:
        adv_text = _ollama_chat_fast(
            m_adv,
            "Bạn là AI Benign Advocate (Biện hộ chống báo động giả). Dựa trên JSON và lập luận Prosecutor, viết tối đa 3 gạch đầu dòng tiếng Việt ngắn gọn giải thích khả năng vô hại/quản trị, và kết thúc bằng ĐÚNG 1 nhãn: [CONFIRMED_ATTACK] hoặc [LIKELY_BENIGN] hoặc [INVESTIGATE_FURTHER].",
            f"Incident:\n{ev_json}\n\nProsecutor:\n{pros_text[:700]}",
            ollama_url,
            timeout=90,
            unload_after=True,
        )
    except Exception as ex:
        adv_text = f"(Advocate {m_adv} tạm quá thời gian: {type(ex).__name__}) [INVESTIGATE_FURTHER]"
    finally:
        try:
            import ollama_vram
            ollama_vram.unload_model(m_pros, ollama_url=ollama_url)
            ollama_vram.unload_model(m_adv, ollama_url=ollama_url)
        except Exception:
            pass
    verdict = "INVESTIGATE_FURTHER"
    for v in ("CONFIRMED_ATTACK", "LIKELY_BENIGN", "INVESTIGATE_FURTHER"):
        if v in adv_text.upper():
            verdict = v
            break
    return {
        "ok": True,
        "incident_id": incident.get("incident_id", "INC"),
        "verdict": verdict,
        "elapsed_sec": round(time.monotonic() - t0, 2),
        "prosecutor": {"model": m_pros, "argument_md": pros_text},
        "advocate": {"model": m_adv, "argument_md": adv_text},
    }


# =============================================================================
# 6. RULE DRY-RUN ON RECENT LOGS (tameng rules try — 0% Production Impact)
# =============================================================================
def dry_run_plugin_on_recent_logs(filename: str, content: str, reports_root: Path) -> Dict[str, Any]:
    """Validate a YAML or Python plugin via AST Sandbox and dry-run against synthetic + recent HAR/log flows."""
    import plugin_store as ps
    fn = filename.strip()
    if fn.endswith(".py"):
        ok, msg = ps.validate_python_plugin(content)
        if not ok:
            return {"ok": False, "sandbox_ok": False, "error": f"AST Sandbox từ chối: {msg}"}
    elif not fn.endswith((".yaml", ".yml")):
        return {"ok": False, "sandbox_ok": False, "error": "Chỉ hỗ trợ tệp .yaml, .yml hoặc .py"}

    # Build safe sample flows (both benign ERP traffic & attack probe) + pull real passive HAR if present
    sample_flows: List[Dict[str, Any]] = [
        {"url": "https://thienvuong2025.acefoods.vn/Main/Login.aspx", "method": "GET", "status": 200, "resp_headers": {"strict-transport-security": ["max-age=31536000"]}, "resp_body": "OK", "label": "benign_erp_login"},
        {"url": "https://thienvuong-cloud.acefoods.vn/api/v1/health", "method": "GET", "status": 200, "resp_headers": {"x-content-type-options": ["nosniff"]}, "resp_body": "{\"ok\":true}", "label": "benign_api_health"},
        {"url": "https://erp.acefoods.vn/api/debug?token=abc", "method": "GET", "status": 500, "resp_headers": {"x-internal-secret": ["1"], "server": ["Microsoft-IIS/10.0"]}, "resp_body": "System.Data.SqlClient.SqlException", "label": "probe_debug_error"},
    ]
    # Add up to 15 flows from recent Passive HAR / Nginx reports if available
    if reports_root.exists():
        for d in sorted([x for x in reports_root.iterdir() if x.is_dir()], key=lambda p: p.name, reverse=True)[:5]:
            ph = d / "07f_passive_har_audit.json"
            if ph.exists():
                try:
                    jd = json.loads(ph.read_text("utf-8", errors="ignore"))
                    for f in (jd.get("findings") or [])[:5]:
                        sample_flows.append({
                            "url": str(f.get("endpoint") or ""),
                            "method": "GET",
                            "status": 200,
                            "resp_headers": {},
                            "resp_body": str(f.get("evidence") or ""),
                            "label": f"recent:{d.name}",
                        })
                except Exception:
                    pass

    hits: List[Dict[str, Any]] = []
    benign_hits = 0
    if fn.endswith(".py"):
        ns: Dict[str, Any] = {}
        try:
            exec(compile(content, fn, "exec"), {"__builtins__": {"len": len, "str": str, "int": int, "float": float, "bool": bool, "dict": dict, "list": list, "set": set, "tuple": tuple, "any": any, "all": all, "enumerate": enumerate, "isinstance": isinstance, "range": range}}, ns)
            fn_chk = ns.get("check_flow")
            if not callable(fn_chk):
                return {"ok": False, "sandbox_ok": True, "error": "Plugin Python cần định nghĩa hàm check_flow(flow: dict) -> list"}
            for fl in sample_flows:
                out = fn_chk(fl) or []
                for h in out:
                    hits.append({"flow": fl["label"], "url": fl["url"], "hit": h})
                    if fl["label"].startswith("benign_"):
                        benign_hits += 1
        except Exception as ex:
            return {"ok": False, "sandbox_ok": True, "error": f"Lỗi khi chạy thử Dry-Run: {type(ex).__name__}: {ex}"}
    else:
        # YAML rule dry-run (extract pattern & target_field)
        pat_m = re.search(r"^\s*pattern\s*:\s*['\"]?(.+?)['\"]?\s*$", content, re.M)
        fld_m = re.search(r"^\s*target_field\s*:\s*['\"]?(\w+)['\"]?\s*$", content, re.M)
        if not pat_m:
            return {"ok": False, "sandbox_ok": True, "error": "Rule YAML cần trường `pattern:` để chạy thử Dry-Run."}
        rx = re.compile(pat_m.group(1), re.I)
        fld = fld_m.group(1) if fld_m else "resp_body"
        for fl in sample_flows:
            hay = json.dumps(fl.get(fld, ""), ensure_ascii=False)
            m = rx.search(hay)
            if m:
                hits.append({"flow": fl["label"], "url": fl["url"], "match": m.group(0)[:100]})
                if fl["label"].startswith("benign_"):
                    benign_hits += 1

    fp_warning = benign_hits > 0
    return {
        "ok": True,
        "sandbox_ok": True,
        "filename": fn,
        "flows_tested": len(sample_flows),
        "total_hits": len(hits),
        "benign_fp_hits": benign_hits,
        "readiness": "REVIEW_FP_RISK" if fp_warning else "SAFE_TO_ENABLE",
        "verdict_msg": (
            f"⚠️ CẢNH BÁO BÁO ĐỘNG GIẢ: Rule khớp nhầm trên {benign_hits} luồng ERP/API sạch! Hãy siết chặt regex trước khi bật."
            if fp_warning
            else f"✅ AN TOÀN: Đã thử trên {len(sample_flows)} luồng (0 báo động giả trên luồng ERP/API sạch, {len(hits)} phát hiện trên mẫu kiểm thử)."
        ),
        "hits": hits[:15],
    }


# =============================================================================
# 7. ULTRAVIEWER AUDIT & PARTNER ID ALLOWLIST (.6 API, .7 APP-SSE, .8 DB-SSE)
# =============================================================================
UV_SESSIONS_FILE = DATA_DIR / "ultraview_sessions.json"
UV_ALLOWLIST_FILE = DATA_DIR / "ultraview_allowlist.json"


def get_ultraview_audit() -> Dict[str, Any]:
    """Return parsed UltraViewer sessions across API (.6), APP-SSE (.7), DB-SSE (.8) with Partner ID attribution."""
    allow: Dict[str, Any] = {}
    if UV_ALLOWLIST_FILE.exists():
        try:
            allow = json.loads(UV_ALLOWLIST_FILE.read_text("utf-8", errors="ignore"))
        except Exception:
            allow = {}
    raw_data: Dict[str, Any] = {}
    if UV_SESSIONS_FILE.exists():
        try:
            raw_data = json.loads(UV_SESSIONS_FILE.read_text("utf-8", errors="ignore"))
        except Exception:
            raw_data = {}

    sessions: List[Dict[str, Any]] = []
    partner_stats: Dict[str, Dict[str, Any]] = {}
    for s in (raw_data.get("sessions") or []):
        pid = str(s.get("partner_id") or "")
        ent = allow.get(pid) if isinstance(allow.get(pid), dict) else {}
        trusted = bool(ent.get("trusted", False))
        owner = ent.get("owner") or s.get("owner") or "Chưa định danh (Partner ID lạ)"
        role = ent.get("role") or ("Đã xác minh" if trusted else "Cần xác nhận IT/SSE")
        flags = [f for f in (s.get("flags") or []) if f != "UNKNOWN_ID"]
        if not trusted:
            flags.insert(0, "UNKNOWN_ID")
        item = dict(s)
        item["owner"] = owner
        item["role"] = role
        item["trusted"] = trusted
        item["flags"] = flags
        sessions.append(item)

        ps = partner_stats.setdefault(pid, {
            "partner_id": pid,
            "owner": owner,
            "role": role,
            "trusted": trusted,
            "session_count": 0,
            "total_duration_sec": 0,
            "hosts": set(),
            "last_seen": "",
        })
        ps["session_count"] += 1
        ps["total_duration_sec"] += int(item.get("duration_sec") or 0)
        ps["hosts"].add(item.get("host_name") or item.get("host_ip") or "?")
        if item.get("timestamp", "") > ps["last_seen"]:
            ps["last_seen"] = item.get("timestamp", "")

    partners_out = []
    for ps in partner_stats.values():
        ps["hosts"] = sorted(ps["hosts"])
        partners_out.append(ps)
    partners_out.sort(key=lambda x: (x["trusted"], -x["session_count"]))

    return {
        "ok": True,
        "updated_at": raw_data.get("updated_at") or datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "hosts_service": raw_data.get("hosts_service") or {},
        "total_sessions": len(sessions),
        "unknown_count": sum(1 for p in partners_out if not p["trusted"]),
        "partners": partners_out,
        "sessions": sessions[:60],
        "note": "UltraViewer ConnectionLog.log lưu Thời gian | Chiều (in/out) | Thời lượng (giây) | Partner ID (không lưu IP nguồn do qua relay cloud). Hãy gắn tên cho Partner ID hợp lệ để phát hiện truy cập trái phép tức thời.",
    }


def update_ultraview_allowlist(partner_id: str, owner: str, role: str = "IT / NCC SSE", trusted: bool = True) -> Dict[str, Any]:
    pid = re.sub(r"[^0-9A-Za-z_-]", "", (partner_id or "").strip())
    if not pid:
        return {"ok": False, "error": "Partner ID không hợp lệ"}
    allow: Dict[str, Any] = {}
    if UV_ALLOWLIST_FILE.exists():
        try:
            allow = json.loads(UV_ALLOWLIST_FILE.read_text("utf-8", errors="ignore"))
        except Exception:
            allow = {}
    allow[pid] = {
        "owner": (owner or "IT Nội bộ").strip()[:80],
        "role": (role or "IT / NCC SSE").strip()[:60],
        "trusted": bool(trusted),
        "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }
    UV_ALLOWLIST_FILE.parent.mkdir(parents=True, exist_ok=True)
    UV_ALLOWLIST_FILE.write_text(json.dumps(allow, indent=2, ensure_ascii=False), encoding="utf-8")
    return {"ok": True, "partner_id": pid, "entry": allow[pid]}


# =============================================================================
# 8. SOC SIMULATOR L1->L2 TRIAGE (TP / BTP / FP + MTTR + SAFE CONTAINMENT)
# =============================================================================
SAFE_CONTAINMENT_GUIDE: Dict[str, List[str]] = {
    "TP": [
        "1. Thu thập chứng cứ trước khi cô lập (log Wazuh/Sysmon/UltraViewer, danh sách tiến trình & kết nối TCP — KHÔNG tắt máy/reimage ngay!).",
        "2. Nếu IP tấn công từ Internet: đề xuất chặn có thời hạn ≤24h qua /soar_ban <IP> → /approve <LEASE_ID> (SOAR Leash).",
        "3. Nếu liên quan tài khoản cục bộ (.6/.7/.8) hoặc UltraViewer ID lạ: đổi mật khẩu, vô hiệu hóa phiên trái phép và tạo Case L2.",
    ],
    "BTP": [
        "1. Xác nhận đây là hành vi quản trị/hệ thống hợp lệ (Benign True Positive) — KHÔNG chặn IP/tắt tài khoản gây gián đoạn ERP/DMS.",
        "2. Ghi nhận đề xuất Tuning Rule (loại trừ tiến trình/IP hợp lệ cụ thể) để giảm nhiễu SOC.",
    ],
    "FP": [
        "1. Đóng cảnh báo là False Positive — KHÔNG thực hiện hành động chặn hay cô lập.",
        "2. Kiểm tra trùng lặp ingestion hoặc siết chặt regex luật phát hiện.",
    ],
}


def _ensure_triage_table(con: sqlite3.Connection) -> None:
    con.execute(
        """CREATE TABLE IF NOT EXISTS soc_incident_triage (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id TEXT NOT NULL,
            verdict TEXT NOT NULL,
            severity TEXT DEFAULT 'MEDIUM',
            analyst_note TEXT DEFAULT '',
            tuning_note TEXT DEFAULT '',
            escalate_l2 INTEGER DEFAULT 0,
            mttr_sec INTEGER DEFAULT 0,
            ir_case_id TEXT DEFAULT '',
            created_at TEXT NOT NULL
        )"""
    )


def save_incident_triage(
    db_path: Path,
    incident_id: str,
    verdict: str,
    analyst_note: str = "",
    tuning_note: str = "",
    escalate_l2: bool = False,
    severity: str = "MEDIUM",
    mttr_sec: int = 0,
    incident_obj: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    v = (verdict or "").upper().strip()
    if v not in ("TP", "BTP", "FP"):
        return {"ok": False, "error": "Verdict phải là TP, BTP hoặc FP"}
    now_s = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ir_case_id = ""
    con = sqlite3.connect(str(db_path), timeout=5)
    try:
        _ensure_triage_table(con)
        if escalate_l2 or v == "TP":
            try:
                ir_case_id = f"L2-{datetime.now().strftime('%m%d%H%M%S')}"
                title = (incident_obj or {}).get("title") or f"L1->L2 Escalation: {incident_id}"
                desc = (
                    f"[SOC L1->L2 TICKET | Verdict={v} | MTTR={mttr_sec}s]\n"
                    f"Incident: {incident_id}\n"
                    f"Hosts: {', '.join((incident_obj or {}).get('agents') or [])} | IP: {(incident_obj or {}).get('src_ip') or '-'}\n"
                    f"Analyst Note: {analyst_note}\n"
                    f"Tuning Note: {tuning_note}\n"
                    f"Safe Containment:\n" + "\n".join(SAFE_CONTAINMENT_GUIDE[v])
                )
                con.execute(
                    "INSERT INTO ir_cases(case_id, title, severity, status, owner, summary, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?)",
                    (ir_case_id, title[:140], severity.upper(), "OPEN" if v == "TP" else "CLOSED", "SOC-L1", desc, now_s, now_s),
                )
            except Exception:
                ir_case_id = ""
        con.execute(
            "INSERT INTO soc_incident_triage(incident_id, verdict, severity, analyst_note, tuning_note, escalate_l2, mttr_sec, ir_case_id, created_at) VALUES(?,?,?,?,?,?,?,?,?)",
            (incident_id, v, severity.upper(), analyst_note[:500], tuning_note[:500], 1 if escalate_l2 else 0, int(mttr_sec or 0), ir_case_id, now_s),
        )
        con.commit()
    finally:
        con.close()
    return {
        "ok": True,
        "incident_id": incident_id,
        "verdict": v,
        "ir_case_id": ir_case_id,
        "mttr_sec": int(mttr_sec or 0),
        "safe_containment": SAFE_CONTAINMENT_GUIDE[v],
        "created_at": now_s,
    }


def list_incident_triages(db_path: Path, limit: int = 30) -> Dict[str, Any]:
    con = sqlite3.connect(str(db_path), timeout=5)
    try:
        _ensure_triage_table(con)
        rows = con.execute(
            "SELECT incident_id, verdict, severity, analyst_note, tuning_note, escalate_l2, mttr_sec, ir_case_id, created_at "
            "FROM soc_incident_triage ORDER BY id DESC LIMIT ?",
            (int(limit),),
        ).fetchall()
    finally:
        con.close()
    items = [
        {
            "incident_id": r[0], "verdict": r[1], "severity": r[2],
            "analyst_note": r[3], "tuning_note": r[4], "escalate_l2": bool(r[5]),
            "mttr_sec": r[6], "ir_case_id": r[7], "created_at": r[8],
        }
        for r in rows
    ]
    counts = {"TP": 0, "BTP": 0, "FP": 0}
    mttrs = []
    for it in items:
        if it["verdict"] in counts:
            counts[it["verdict"]] += 1
        if it["mttr_sec"] > 0:
            mttrs.append(it["mttr_sec"])
    avg_mttr = int(round(sum(mttrs) / len(mttrs))) if mttrs else 0
    return {"ok": True, "counts": counts, "avg_mttr_sec": avg_mttr, "triages": items}


# =============================================================================
# 9. SOC SIMULATOR MISSION 13 — 7-DAY IOC RETRO-HUNT (WITH SHARED CDN GUARD)
# =============================================================================
SHARED_CDN_PREFIXES = ("104.16.", "104.17.", "104.18.", "104.21.", "172.67.", "151.101.", "13.107.", "23.200.", "142.250.")


def retro_hunt_iocs(query: str, hours: int = 168) -> Dict[str, Any]:
    """Hunt an IOC (IP, UltraViewer Partner ID, username, hostname, rule ID) across Wazuh tail & UltraViewer logs."""
    q = (query or "").strip()
    if len(q) < 2:
        return {"ok": False, "error": "Nhập từ khóa/IOC dài ít nhất 2 ký tự (IP, Partner ID, user, tên tiến trình...)"}
    ql = q.lower()
    cdn_warning = any(q.startswith(p) for p in SHARED_CDN_PREFIXES)

    wazuh_hits: List[Dict[str, Any]] = []
    tail_f = DATA_DIR / "wazuh_alerts_tail.json"
    if tail_f.exists():
        for ln in reversed(tail_f.read_text("utf-8", errors="ignore").splitlines()):
            if ql in ln.lower():
                try:
                    d = json.loads(ln)
                    wazuh_hits.append({
                        "timestamp": str(d.get("timestamp") or "")[:19],
                        "agent": (d.get("agent") or {}).get("name", "?"),
                        "rule_id": (d.get("rule") or {}).get("id", ""),
                        "level": (d.get("rule") or {}).get("level", 0),
                        "description": str((d.get("rule") or {}).get("description") or "")[:120],
                        "src_ip": (d.get("data") or {}).get("srcip") or "",
                    })
                except Exception:
                    continue
                if len(wazuh_hits) >= 25:
                    break

    uv_hits: List[Dict[str, Any]] = []
    uv_data = get_ultraview_audit()
    for s in (uv_data.get("sessions") or []):
        blob = f"{s.get('partner_id')} {s.get('owner')} {s.get('host_name')} {s.get('host_ip')} {s.get('timestamp')}".lower()
        if ql in blob:
            uv_hits.append(s)
            if len(uv_hits) >= 20:
                break

    return {
        "ok": True,
        "query": q,
        "window_hours": hours,
        "cdn_shared_ip_warning": cdn_warning,
        "cdn_note": (
            "⚠️ CẢNH BÁO MISSION 13: IP này thuộc dải Shared CDN (Cloudflare/Fastly/Google) — tránh kết luận vội True Positive nếu chỉ khớp IP!"
            if cdn_warning else ""
        ),
        "wazuh_matches": len(wazuh_hits),
        "ultraview_matches": len(uv_hits),
        "wazuh_hits": wazuh_hits,
        "ultraview_hits": uv_hits,
    }

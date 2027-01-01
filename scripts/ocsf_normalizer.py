#!/usr/bin/env python3
"""ocsf_normalizer.py — CrowdStrike Next-Gen SIEM-inspired OCSF-lite Event Normalizer.

Normalizes heterogeneous logs from Wazuh v5.0, CrowdSec, TrueNAS Syslog, Falco eBPF,
and OpenCanary into one uniform OCSF-lite v1.3 schema for accurate AI correlation & SOAR.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List

SEVERITY_MAP = {
    "CRITICAL": (5, "Critical"),
    "EMERGENCY": (5, "Critical"),
    "ALERT": (5, "Critical"),
    "HIGH": (4, "High"),
    "ERROR": (4, "High"),
    "WARNING": (3, "Medium"),
    "WARN": (3, "Medium"),
    "MEDIUM": (3, "Medium"),
    "NOTICE": (2, "Low"),
    "LOW": (2, "Low"),
    "INFO": (1, "Informational"),
    "INFORMATIONAL": (1, "Informational"),
    "DEBUG": (1, "Informational"),
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def _level_to_ocsf(level: Any) -> tuple[int, str]:
    if isinstance(level, str):
        u = level.upper()
        if u in SEVERITY_MAP:
            return SEVERITY_MAP[u]
        if level.isdigit():
            level = int(level)
    try:
        n = int(level)
    except Exception:
        return (1, "Informational")
    if n >= 12:
        return (5, "Critical")
    if n >= 9:
        return (4, "High")
    if n >= 6:
        return (3, "Medium")
    if n >= 3:
        return (2, "Low")
    return (1, "Informational")


def normalize_event(source: str, raw: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize a raw event dict from Wazuh/CrowdSec/Falco/TrueNAS/OpenCanary to OCSF-lite."""
    src = (source or "generic").lower().strip()
    sev_id, sev_name = (1, "Informational")
    class_name = "Security Finding"
    category_name = "Findings"
    src_ip = ""
    dst_host = ""
    dst_port = None
    mitre_ids: List[str] = []
    message = ""
    ts = _now_iso()

    if src == "wazuh":
        rule = raw.get("rule") or {}
        agent = raw.get("agent") or {}
        data = raw.get("data") or {}
        sev_id, sev_name = _level_to_ocsf(rule.get("level", 1))
        class_name = "Detection Finding"
        mitre_ids = list((rule.get("mitre") or {}).get("id") or [])
        src_ip = str(data.get("srcip") or data.get("win", {}).get("eventdata", {}).get("ipAddress") or "")
        dst_host = str(agent.get("name") or agent.get("ip") or "")
        message = str(rule.get("description") or raw.get("full_log") or "")[:300]
        ts = str(raw.get("timestamp") or ts)

    elif src == "crowdsec":
        sev_id, sev_name = _level_to_ocsf(raw.get("severity") or "HIGH")
        class_name = "Network Activity"
        category_name = "Network"
        src_ip = str(raw.get("value") or raw.get("src_ip") or "")
        dst_host = str(raw.get("host") or "ProxyHA")
        message = f"CrowdSec {raw.get('type', 'ban')}: {raw.get('scenario') or raw.get('reason', '')}"[:300]
        mitre_ids = ["T1595.002"] if "probing" in message.lower() or "scan" in message.lower() else ["T1190"]

    elif src == "falco":
        sev_id, sev_name = _level_to_ocsf(raw.get("priority") or "MEDIUM")
        class_name = "Process Activity"
        category_name = "System Activity"
        fields = raw.get("output_fields") or {}
        dst_host = str(fields.get("container.name") or raw.get("hostname") or "Web-Marketing")
        message = str(raw.get("output") or raw.get("rule") or "")[:300]
        mitre_ids = ["T1059.004"] if "shell" in message.lower() else ["T1611"]

    elif src == "opencanary":
        sev_id, sev_name = (4, "High")
        class_name = "Detection Finding"
        src_ip = str(raw.get("src_host") or raw.get("src_ip") or "")
        dst_host = str(raw.get("dst_host") or "siemace-canary")
        dst_port = raw.get("dst_port")
        message = f"OpenCanary hit on port {dst_port} from {src_ip}"
        mitre_ids = ["T1046", "T1021"]

    elif src == "truenas":
        sev_id, sev_name = _level_to_ocsf(raw.get("severity") or "INFO")
        class_name = "System Activity"
        category_name = "System Activity"
        dst_host = str(raw.get("host") or "truenas-20.0.0.134")
        message = str(raw.get("message") or raw.get("line") or "")[:300]
        if "destroy" in message.lower() or "delete" in message.lower():
            sev_id, sev_name = (5, "Critical")
            mitre_ids = ["T1490"]

    else:
        sev_id, sev_name = _level_to_ocsf(raw.get("severity") or "INFO")
        src_ip = str(raw.get("src_ip") or "")
        dst_host = str(raw.get("dst_host") or raw.get("host") or "")
        message = str(raw.get("message") or "")[:300]
        mitre_ids = list(raw.get("mitre_ids") or [])

    observables = []
    if src_ip:
        observables.append({"name": "src_ip", "type": "IP Address", "value": src_ip})
    if dst_host:
        observables.append({"name": "dst_host", "type": "Hostname", "value": dst_host})

    return {
        "schema_version": "ocsf-lite-1.3",
        "time": ts,
        "raw_source": src,
        "category_name": category_name,
        "class_name": class_name,
        "severity_id": sev_id,
        "severity": sev_name,
        "src_ip": src_ip,
        "dst_host": dst_host,
        "dst_port": dst_port,
        "mitre_ids": mitre_ids,
        "message": message,
        "observables": observables,
    }


def normalize_batch(source: str, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [normalize_event(source, ev) for ev in (events or [])]

"""ACEFOODS 24/7 Unified NOC & Security Monitor (Zero GPU / Zero CU).
Monitors LAN/VPN servers (10.7.0.0/24), 9 Production HTTPS domains + SSL expiry,
core SOC services on 10.7.0.3, and correlates performance anomalies with security telemetry.
"""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import socket
import ssl
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

import httpx

DATA_DIR = Path(os.environ.get("AISEC_DATA_DIR", "/opt/acefoods-ai-secops/data"))
STATE_FILE = DATA_DIR / "monitor_state.json"
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 ACEFOODS-NOC/8.0"

SERVERS: List[Dict[str, Any]] = [
    {"name": "VPN-Monitor (WG/Zabbix)", "ip": "10.7.0.1", "ports": [22, 80, 10051]},
    {"name": "siemace (SIEM/SOC)", "ip": "10.7.0.3", "ports": [22, 443, 9000, 8443, 8889, 20211]},
    {"name": "ProxyHA-01 (Edge WAF)", "ip": "10.7.0.5", "ports": [22, 80, 443]},
    {"name": "ProxyHA-02 (Edge WAF HA)", "ip": "10.7.0.21", "ports": [22, 80, 443]},
    {"name": "API-ACEFOODS (IIS API)", "ip": "10.7.0.6", "ports": [80]},
    {"name": "APP-SSE (IIS ERP/HRM)", "ip": "10.7.0.7", "ports": [80]},
    {"name": "DB-SSE (SQL Server)", "ip": "10.7.0.8", "ports": []},
    {"name": "Web-Marketing (demo/acefoods)", "ip": "10.7.0.17", "ports": [22, 80, 443]},
]

DOMAINS: List[Dict[str, str]] = [
    {"name": "ERP ACEFOODS", "url": "https://thienvuong2025.acefoods.vn/Main/Login.aspx", "host": "thienvuong2025.acefoods.vn"},
    {"name": "HRM ACEFOODS", "url": "https://thienvuong-hrm.acefoods.vn/", "host": "thienvuong-hrm.acefoods.vn"},
    {"name": "Cloud ACEFOODS", "url": "https://thienvuong-cloud.acefoods.vn/", "host": "thienvuong-cloud.acefoods.vn"},
    {"name": "PDF / Hóa đơn", "url": "https://pdf.acefoods.vn/", "host": "pdf.acefoods.vn"},
    {"name": "ERP SSE", "url": "https://thienvuong2025.sse.net.vn/Main/Login.aspx", "host": "thienvuong2025.sse.net.vn"},
    {"name": "HRM SSE", "url": "https://thienvuong-hrm.sse.net.vn/", "host": "thienvuong-hrm.sse.net.vn"},
    {"name": "Cloud SSE", "url": "https://thienvuong-cloud.sse.net.vn/", "host": "thienvuong-cloud.sse.net.vn"},
    {"name": "Web Demo", "url": "https://demo.acefoods.vn/", "host": "demo.acefoods.vn"},
    {"name": "QR ACEFOODS", "url": "https://qr.acefoods.vn/", "host": "qr.acefoods.vn"},
    {"name": "Mailcow", "url": "https://mail.acefoods.vn/", "host": "mail.acefoods.vn"},
]

SOC_SERVICES: List[Dict[str, Any]] = [
    {"name": "Wazuh Dashboard", "host": "10.7.0.3", "url": "https://10.7.0.3:443", "port": 443},
    {"name": "TheHive 5 IR", "host": "10.7.0.3", "url": "http://10.7.0.3:9000", "port": 9000},
    {"name": "MISP Threat Intel", "host": "10.7.0.3", "url": "https://10.7.0.3:8443", "port": 8443},
    {"name": "Velociraptor DFIR", "host": "10.7.0.3", "url": "https://10.7.0.3:8889", "port": 8889},
    {"name": "NetAlertX LAN", "host": "10.7.0.3", "url": "http://10.7.0.3:20211", "port": 20211},
    {"name": "AdGuard DNS Sinkhole", "host": "127.0.0.1", "url": "", "port": 53},
]


def _tcp_probe(ip: str, port: int, timeout: float = 1.5) -> Tuple[bool, float]:
    t0 = time.monotonic()
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        return True, round((time.monotonic() - t0) * 1000, 1)
    except Exception:
        return False, -1.0
    finally:
        s.close()


def _icmp_probe(ip: str) -> Tuple[bool, float]:
    t0 = time.monotonic()
    try:
        p = subprocess.run(["ping", "-c", "1", "-W", "1", ip], capture_output=True, timeout=3)
        if p.returncode == 0:
            return True, round((time.monotonic() - t0) * 1000, 1)
    except Exception:
        pass
    return False, -1.0


def _ssl_days_left(host: str, port: int = 443) -> int | None:
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=4) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                der = ssock.getpeercert(binary_form=True)
                p = subprocess.run(
                    ["openssl", "x509", "-inform", "der", "-noout", "-enddate"],
                    input=der,
                    capture_output=True,
                    timeout=3,
                )
                line = p.stdout.decode("utf-8", "ignore").strip()
                if "notAfter=" in line:
                    dt_str = line.split("notAfter=", 1)[1].strip()
                    exp = datetime.strptime(dt_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    return (exp - datetime.now(timezone.utc)).days
    except Exception:
        return None
    return None


def _local_tcp_established() -> int:
    try:
        out = subprocess.run(
            ["ss", "-tn", "state", "established"],
            capture_output=True, text=True, timeout=3
        ).stdout.splitlines()
        return max(0, len(out) - 1) if out else 0
    except Exception:
        return 0


def _local_cpu_pct(cpus: int, load1: float) -> float:
    try:
        def _read_stat():
            parts = Path("/proc/stat").read_text().splitlines()[0].split()[1:]
            vals = [int(x) for x in parts[:8]]
            idle = vals[3] + vals[4]
            total = sum(vals)
            return idle, total
        idle1, total1 = _read_stat()
        time.sleep(0.15)
        idle2, total2 = _read_stat()
        dt = total2 - total1
        if dt > 0:
            return round(max(0.0, min(100.0, (1.0 - (idle2 - idle1) / dt) * 100.0)), 1)
    except Exception:
        pass
    return round(min(100.0, (load1 / max(1, cpus)) * 100.0), 1)


def _load_fleet_resources() -> Dict[str, Dict[str, Any]]:
    f = DATA_DIR / "fleet_resources.json"
    if not f.exists():
        return {}
    try:
        data = json.loads(f.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("hosts"), dict):
            return data["hosts"]
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _local_host_metrics() -> Dict[str, Any]:
    load1, load5, _ = os.getloadavg()
    cpus = os.cpu_count() or 1
    cpu_pct = _local_cpu_pct(cpus, load1)
    tcp_est = _local_tcp_established()
    mem_total = mem_avail = 0
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                mem_total = int(line.split()[1]) // 1024
            elif line.startswith("MemAvailable:"):
                mem_avail = int(line.split()[1]) // 1024
    except Exception:
        pass
    mem_used = max(0, mem_total - mem_avail)
    mem_pct = round((mem_used / mem_total * 100), 1) if mem_total else 0.0
    du = shutil.disk_usage("/")
    disk_pct = round((du.used / du.total * 100), 1) if du.total else 0.0
    kernel_rel = os.uname().release if hasattr(os, "uname") else ""
    rr_file = Path("/var/run/reboot-required")
    rr_pkgs = Path("/var/run/reboot-required.pkgs")
    reboot_req = rr_file.exists()
    reboot_days = round(max(0.0, (time.time() - rr_file.stat().st_mtime) / 86400.0), 1) if reboot_req else 0.0
    kernel_reboot_pending = False
    if reboot_req and rr_pkgs.exists():
        try:
            kernel_reboot_pending = "linux-image-" in rr_pkgs.read_text(errors="ignore")
        except Exception:
            pass
    # Dirty Wrap (CVE-2026-145930) live check on local siemace host
    tls_loaded = False
    tls_ref = 0
    try:
        for ln in Path("/proc/modules").read_text(errors="ignore").splitlines():
            if ln.startswith("tls "):
                tls_loaded = True
                pts = ln.split()
                tls_ref = int(pts[2]) if len(pts) > 2 and pts[2].isdigit() else 0
                break
    except Exception:
        pass
    tls_blacklisted = False
    try:
        for mf in Path("/etc/modprobe.d").glob("*.conf"):
            if "install tls /bin/false" in mf.read_text(errors="ignore"):
                tls_blacklisted = True
                break
    except Exception:
        pass
    dirtywrap_vulnerable = False
    if kernel_rel.startswith("6.8.0-"):
        try:
            dirtywrap_vulnerable = int(kernel_rel.split("-")[1]) < 166
        except Exception:
            pass
    return {
        "os": "Ubuntu Linux (siemace)",
        "kernel": kernel_rel,
        "reboot_required": reboot_req,
        "kernel_reboot_pending": kernel_reboot_pending,
        "reboot_pending_days": reboot_days,
        "tls_module_loaded": tls_loaded,
        "tls_module_ref": tls_ref,
        "tls_blacklisted": tls_blacklisted,
        "dirtywrap_vulnerable": dirtywrap_vulnerable,
        "dirtywrap_mitigated": (not tls_loaded) and tls_blacklisted,
        "cpu_cores": cpus,
        "cpu_pct": cpu_pct,
        "load_1m": round(load1, 2),
        "load_5m": round(load5, 2),
        "ram_used_mb": mem_used,
        "ram_total_mb": mem_total,
        "ram_used_gb": round(mem_used / 1024, 2),
        "ram_total_gb": round(mem_total / 1024, 2),
        "ram_pct": mem_pct,
        "disk_used_gb": round(du.used / (1024**3), 1),
        "disk_total_gb": round(du.total / (1024**3), 1),
        "disk_free_gb": round(du.free / (1024**3), 1),
        "disk_pct": disk_pct,
        "tcp_est": tcp_est,
    }


async def _check_domain(d: Dict[str, str]) -> Dict[str, Any]:
    t0 = time.monotonic()
    status_code = 0
    err = None
    try:
        async with httpx.AsyncClient(timeout=8.0, verify=False, follow_redirects=True, headers={"User-Agent": UA}) as client:
            r = await client.get(d["url"])
            status_code = r.status_code
    except Exception as exc:
        err = str(exc)[:90]
    ms = round((time.monotonic() - t0) * 1000, 1)
    ssl_days = await asyncio.to_thread(_ssl_days_left, d["host"])
    health = "OK"
    if err or status_code >= 500 or status_code == 0:
        health = "DOWN"
    elif ms > 3000 or (ssl_days is not None and ssl_days < 14):
        health = "WARN"
    return {
        "name": d["name"],
        "url": d["url"],
        "status": status_code,
        "latency_ms": ms,
        "ssl_days": ssl_days,
        "health": health,
        "error": err,
    }


async def run_monitor_cycle() -> Dict[str, Any]:
    """Run one complete NOC + SOC health sweep and persist state."""
    servers_out = []
    for s in SERVERS:
        open_ports: List[Any] = []
        rtts: List[float] = []
        for p in s["ports"]:
            ok, ms = await asyncio.to_thread(_tcp_probe, s["ip"], p)
            if ok:
                open_ports.append(p)
                rtts.append(ms)
        if not s["ports"]:
            ok, ms = await asyncio.to_thread(_icmp_probe, s["ip"])
            if ok:
                open_ports.append("ICMP")
                rtts.append(ms)
        avg_ms = round(sum(rtts) / len(rtts), 1) if rtts else None
        status = "UP" if open_ports else "DOWN"
        if s["ports"] and open_ports and len(open_ports) < len(s["ports"]):
            status = "DEGRADED"
        servers_out.append({
            "name": s["name"],
            "ip": s["ip"],
            "status": status,
            "open_ports": open_ports,
            "expected_ports": s["ports"] or ["ICMP"],
            "latency_ms": avg_ms,
        })

    domains_out = await asyncio.gather(*[_check_domain(d) for d in DOMAINS])

    soc_out = []
    for svc in SOC_SERVICES:
        ok, ms = await asyncio.to_thread(_tcp_probe, svc["host"], svc["port"])
        soc_out.append({
            "name": svc["name"],
            "port": svc["port"],
            "url": svc["url"],
            "status": "UP" if ok else "DOWN",
            "latency_ms": ms if ok else None,
        })

    host_metrics = _local_host_metrics()
    fleet_res = _load_fleet_resources()
    for srv in servers_out:
        ip = srv["ip"]
        if ip == "10.7.0.3":
            srv["metrics"] = {
                "os": host_metrics["os"],
                "kernel": host_metrics.get("kernel", ""),
                "reboot_required": host_metrics.get("reboot_required", False),
                "kernel_reboot_pending": host_metrics.get("kernel_reboot_pending", False),
                "reboot_pending_days": host_metrics.get("reboot_pending_days", 0.0),
                "tls_module_loaded": host_metrics.get("tls_module_loaded", False),
                "tls_blacklisted": host_metrics.get("tls_blacklisted", False),
                "dirtywrap_vulnerable": host_metrics.get("dirtywrap_vulnerable", False),
                "dirtywrap_mitigated": host_metrics.get("dirtywrap_mitigated", False),
                "cpu_cores": host_metrics["cpu_cores"],
                "cpu_pct": host_metrics["cpu_pct"],
                "ram_used_gb": host_metrics["ram_used_gb"],
                "ram_total_gb": host_metrics["ram_total_gb"],
                "ram_pct": host_metrics["ram_pct"],
                "disk_used_gb": host_metrics["disk_used_gb"],
                "disk_total_gb": host_metrics["disk_total_gb"],
                "disk_free_gb": host_metrics["disk_free_gb"],
                "disk_pct": host_metrics["disk_pct"],
                "tcp_est": host_metrics["tcp_est"],
                "source": "local_proc",
            }
        elif ip in fleet_res and isinstance(fleet_res[ip], dict):
            srv["metrics"] = fleet_res[ip]
        else:
            srv["metrics"] = None
    alerts: List[str] = []
    if host_metrics["disk_pct"] >= 85:
        alerts.append(f"Ổ đĩa SIEM 10.7.0.3 cao: {host_metrics['disk_pct']}% (còn {host_metrics['disk_free_gb']} GB)")
    if host_metrics["ram_pct"] >= 90:
        alerts.append(f"RAM SIEM 10.7.0.3 cao: {host_metrics['ram_pct']}%")
    for srv in servers_out:
        if srv["status"] == "DOWN":
            alerts.append(f"Máy chủ {srv['name']} ({srv['ip']}) KHÔNG phản hồi!")
        m = srv.get("metrics") or {}
        if m.get("kernel_reboot_pending") and float(m.get("reboot_pending_days") or 0) >= 7.0:
            alerts.append(
                f"Kernel cũ chờ reboot >7 ngày trên {srv['name']} ({srv['ip']}): "
                f"{m.get('kernel', '?')} (chờ {m.get('reboot_pending_days')} ngày)"
            )
        if m.get("dirtywrap_vulnerable") and m.get("dirtywrap_patch_ready"):
            alerts.append(
                f"Đã có bản vá Dirty Wrap (CVE-2026-145930: {m.get('dirtywrap_candidate', '6.8.0-166+')}) trên {srv['name']} ({srv['ip']}) — cần lên lịch vá kernel!"
            )
        elif m.get("dirtywrap_vulnerable") and m.get("tls_module_loaded") and not m.get("tls_blacklisted"):
            alerts.append(
                f"Dirty Wrap (CVE-2026-145930) CHƯA chặn kTLS trên {srv['name']} ({srv['ip']}): {m.get('kernel', '?')}"
            )
    for dom in domains_out:
        if dom["health"] == "DOWN":
            alerts.append(f"Website {dom['name']} ({dom['url']}) lỗi HTTP {dom['status']} {dom['error'] or ''}")
        elif dom["health"] == "WARN":
            alerts.append(f"Website {dom['name']} cảnh báo: {dom['latency_ms']}ms | SSL còn {dom['ssl_days']} ngày")

    snapshot = {
        "updated_at": datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z"),
        "siem_host": host_metrics,
        "servers": servers_out,
        "domains": list(domains_out),
        "soc_services": soc_out,
        "alerts": alerts,
        "summary": {
            "servers_up": sum(1 for x in servers_out if x["status"] != "DOWN"),
            "servers_total": len(servers_out),
            "domains_ok": sum(1 for x in domains_out if x["health"] == "OK"),
            "domains_total": len(domains_out),
            "soc_up": sum(1 for x in soc_out if x["status"] == "UP"),
            "soc_total": len(soc_out),
            "alert_count": len(alerts),
        },
    }
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(json.dumps(snapshot, indent=2, ensure_ascii=False), encoding="utf-8")
    return snapshot


def get_cached_monitor() -> Dict[str, Any]:
    if STATE_FILE.exists():
        try:
            return json.loads(STATE_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {"updated_at": None, "summary": {}, "servers": [], "domains": [], "soc_services": [], "alerts": []}

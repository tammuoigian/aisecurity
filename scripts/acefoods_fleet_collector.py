#!/usr/bin/env python3
"""ACEFOODS Zero-Secret Fleet Resource Collector (runs on 10.7.0.3 via cron every 5 min).

Reads host credentials strictly from local /opt/acefoods-ai-secops/data/fleet_ssh.json (chmod 600)
and writes sanitized CPU / RAM / Disk / TCP metrics to /opt/acefoods-ai-secops/data/fleet_resources.json.
Never commit fleet_ssh.json to Git.
"""
from __future__ import annotations

import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

try:
    import paramiko
except ImportError:
    print("paramiko is required: pip install paramiko", file=sys.stderr)
    sys.exit(1)

DATA_DIR = Path(os.environ.get("AISEC_DATA_DIR", "/opt/acefoods-ai-secops/data"))
CREDS_FILE = DATA_DIR / "fleet_ssh.json"
OUT_FILE = DATA_DIR / "fleet_resources.json"

LINUX_CMD = r"""python3 - <<'PY'
import json, os, shutil, subprocess, time
from pathlib import Path

def cpu_pct():
    try:
        def rd():
            p = Path("/proc/stat").read_text().splitlines()[0].split()[1:]
            v = [int(x) for x in p[:8]]
            return v[3] + v[4], sum(v)
        i1, t1 = rd(); time.sleep(0.2); i2, t2 = rd()
        return round(max(0.0, min(100.0, (1.0 - (i2 - i1) / max(1, t2 - t1)) * 100.0)), 1)
    except Exception:
        load1 = os.getloadavg()[0]
        return round(min(100.0, load1 / max(1, os.cpu_count() or 1) * 100.0), 1)

mt = ma = 0
for ln in Path("/proc/meminfo").read_text().splitlines():
    if ln.startswith("MemTotal:"): mt = int(ln.split()[1]) / 1024 / 1024
    elif ln.startswith("MemAvailable:"): ma = int(ln.split()[1]) / 1024 / 1024
mu = max(0.0, mt - ma)
du = shutil.disk_usage("/")
tcp = 0
try:
    lines = subprocess.run(["ss", "-tn", "state", "established"], capture_output=True, text=True, timeout=3).stdout.splitlines()
    tcp = max(0, len(lines) - 1) if lines else 0
except Exception:
    pass
os_name = "Linux"
try:
    for ln in Path("/etc/os-release").read_text().splitlines():
        if ln.startswith("PRETTY_NAME="):
            os_name = ln.split("=", 1)[1].strip().strip('"')
            break
except Exception:
    pass
kernel_rel = os.uname().release
rr_file = Path("/var/run/reboot-required")
rr_pkgs_file = Path("/var/run/reboot-required.pkgs")
reboot_req = rr_file.exists()
reboot_days = round(max(0.0, (time.time() - rr_file.stat().st_mtime) / 86400.0), 1) if reboot_req else 0.0
kernel_reboot_pending = False
if reboot_req and rr_pkgs_file.exists():
    try:
        kernel_reboot_pending = "linux-image-" in rr_pkgs_file.read_text(errors="ignore")
    except Exception:
        pass
# Dirty Wrap (CVE-2026-145930) live status: fixed in Ubuntu noble 6.8.0-166.166
tls_loaded = False
tls_ref = 0
try:
    for ln in Path("/proc/modules").read_text(errors="ignore").splitlines():
        if ln.startswith("tls "):
            tls_loaded = True
            parts = ln.split()
            tls_ref = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 0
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
dirtywrap_patch_ready = False
dirtywrap_candidate = ""
try:
    pol = subprocess.run(["apt-cache", "policy", "linux-image-generic"], capture_output=True, text=True, timeout=3).stdout
    for ln in pol.splitlines():
        if "Candidate:" in ln:
            dirtywrap_candidate = ln.split("Candidate:", 1)[1].strip()
            break
    if dirtywrap_candidate.startswith("6.8.0-"):
        abi = int(dirtywrap_candidate.split("-")[1].split(".")[0])
        dirtywrap_patch_ready = abi >= 166
except Exception:
    pass
dirtywrap_vulnerable = False
if kernel_rel.startswith("6.8.0-"):
    try:
        cur_abi = int(kernel_rel.split("-")[1])
        dirtywrap_vulnerable = cur_abi < 166
    except Exception:
        pass
print(json.dumps({
    "os": os_name,
    "kernel": kernel_rel,
    "reboot_required": reboot_req,
    "kernel_reboot_pending": kernel_reboot_pending,
    "reboot_pending_days": reboot_days,
    "tls_module_loaded": tls_loaded,
    "tls_module_ref": tls_ref,
    "tls_blacklisted": tls_blacklisted,
    "dirtywrap_vulnerable": dirtywrap_vulnerable,
    "dirtywrap_mitigated": (not tls_loaded) and tls_blacklisted,
    "dirtywrap_patch_ready": dirtywrap_patch_ready,
    "dirtywrap_candidate": dirtywrap_candidate,
    "cpu_cores": os.cpu_count() or 1,
    "cpu_pct": cpu_pct(),
    "ram_used_gb": round(mu, 2),
    "ram_total_gb": round(mt, 2),
    "ram_pct": round((mu / mt * 100.0), 1) if mt else 0.0,
    "disk_used_gb": round(du.used / (1024**3), 1),
    "disk_total_gb": round(du.total / (1024**3), 1),
    "disk_free_gb": round(du.free / (1024**3), 1),
    "disk_pct": round((du.used / du.total * 100.0), 1) if du.total else 0.0,
    "tcp_est": tcp,
    "source": "ssh_linux",
}))
PY"""

WINDOWS_PS = (
    'powershell -NoProfile -Command "'
    "$os=(Get-CimInstance Win32_OperatingSystem); "
    "$cs=(Get-CimInstance Win32_ComputerSystem); "
    "$cpu=(Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average; "
    "$d=(Get-CimInstance Win32_LogicalDisk -Filter \\\"DeviceID='C:'\\\"); "
    "$tcp=(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Measure-Object).Count; "
    "$rt=[math]::Round($os.TotalVisibleMemorySize/1MB,2); "
    "$rf=[math]::Round($os.FreePhysicalMemory/1MB,2); "
    "$ru=[math]::Round($rt-$rf,2); "
    "$dt=[math]::Round($d.Size/1GB,1); "
    "$df=[math]::Round($d.FreeSpace/1GB,1); "
    "$du=[math]::Round($dt-$df,1); "
    "@{os=$os.Caption;cpu_cores=[int]$cs.NumberOfLogicalProcessors;cpu_pct=[math]::Round([double]$cpu,1);"
    "ram_used_gb=$ru;ram_total_gb=$rt;ram_pct=[math]::Round(($ru/$rt)*100,1);"
    "disk_used_gb=$du;disk_total_gb=$dt;disk_free_gb=$df;disk_pct=[math]::Round(($du/$dt)*100,1);"
    "tcp_est=[int]$tcp;source='ssh_windows'} | ConvertTo-Json -Compress\""
)


def _collect_host(ip: str, cfg: Dict[str, Any]) -> Dict[str, Any] | None:
    os_type = (cfg.get("os_type") or "linux").lower()
    user = cfg.get("username", "")
    pwd = cfg.get("password") or None
    key_file = cfg.get("key_file") or None
    port = int(cfg.get("port", 22))
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        kwargs: Dict[str, Any] = {
            "hostname": ip,
            "port": port,
            "username": user,
            "timeout": 8,
            "banner_timeout": 8,
            "auth_timeout": 8,
            "look_for_keys": bool(not pwd and not key_file),
            "allow_agent": False,
        }
        if key_file:
            kwargs["key_filename"] = key_file
        elif pwd:
            kwargs["password"] = pwd
        client.connect(**kwargs)
        cmd = WINDOWS_PS if os_type == "windows" else LINUX_CMD
        _, stdout, _ = client.exec_command(cmd, timeout=15)
        raw = stdout.read().decode("utf-8", errors="ignore").strip()
        # Extract last JSON line (PowerShell/SSH banners may precede it)
        for line in reversed(raw.splitlines()):
            line = line.strip()
            if line.startswith("{") and line.endswith("}"):
                data = json.loads(line)
                data["collected_at"] = datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S")
                return data
    except Exception as exc:
        print(f"[WARN] {ip}: {type(exc).__name__}: {str(exc)[:100]}", file=sys.stderr)
    finally:
        client.close()
    return None


def main() -> int:
    if not CREDS_FILE.exists():
        print(f"[INFO] {CREDS_FILE} not found; skipping remote collection.")
        return 0
    creds = json.loads(CREDS_FILE.read_text(encoding="utf-8"))
    existing: Dict[str, Any] = {}
    if OUT_FILE.exists():
        try:
            old = json.loads(OUT_FILE.read_text(encoding="utf-8"))
            existing = old.get("hosts", {}) if isinstance(old, dict) else {}
        except Exception:
            existing = {}

    hosts_out: Dict[str, Any] = dict(existing)
    ok = 0
    for ip, cfg in (creds.get("hosts") or {}).items():
        res = _collect_host(ip, cfg)
        if res:
            hosts_out[ip] = res
            ok += 1
            print(f"[OK] {ip}: CPU {res['cpu_pct']}% | RAM {res['ram_pct']}% ({res['ram_used_gb']}/{res['ram_total_gb']} GB) | Disk {res['disk_pct']}% | TCP {res['tcp_est']}")
    OUT_FILE.write_text(
        json.dumps(
            {
                "updated_at": datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z"),
                "hosts_ok": ok,
                "hosts_total": len(creds.get("hosts") or {}),
                "hosts": hosts_out,
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    # Least-privilege read-only snapshot of recent Wazuh v5.0 alerts for non-root :2810 & Tameng SOC correlator
    try:
        import subprocess as _sp
        for src in (
            Path("/var/lib/docker/volumes/single-node_wazuh_logs/_data/alerts/alerts.json"),
            Path("/var/lib/docker/volumes/wazuh5_wazuh_logs/_data/alerts/alerts.json"),
        ):
            if src.exists():
                dst = DATA_DIR / "wazuh_alerts_tail.json"
                raw_tail = _sp.run(["tail", "-n", "2500", str(src)], capture_output=True, text=True, timeout=8).stdout
                if raw_tail:
                    dst.write_text(raw_tail, encoding="utf-8")
                    os.chmod(dst, 0o644)
                break
    except Exception:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

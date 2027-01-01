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
    "$uvp='C:\\Program Files (x86)\\UltraViewer\\ConnectionLog.log'; "
    "$uv=@(); if(Test-Path $uvp){ $uv=@([System.IO.File]::ReadAllLines($uvp) | Select-Object -Last 40) }; "
    "$uvs=(Get-Service UltraViewService -ErrorAction SilentlyContinue).Status.ToString(); "
    "$rt=[math]::Round($os.TotalVisibleMemorySize/1MB,2); "
    "$rf=[math]::Round($os.FreePhysicalMemory/1MB,2); "
    "$ru=[math]::Round($rt-$rf,2); "
    "$dt=[math]::Round($d.Size/1GB,1); "
    "$df=[math]::Round($d.FreeSpace/1GB,1); "
    "$du=[math]::Round($dt-$df,1); "
    "@{os=$os.Caption;cpu_cores=[int]$cs.NumberOfLogicalProcessors;cpu_pct=[math]::Round([double]$cpu,1);"
    "ram_used_gb=$ru;ram_total_gb=$rt;ram_pct=[math]::Round(($ru/$rt)*100,1);"
    "disk_used_gb=$du;disk_total_gb=$dt;disk_free_gb=$df;disk_pct=[math]::Round(($du/$dt)*100,1);"
    "tcp_est=[int]$tcp;uv_service=$uvs;uv_tail=$uv;source='ssh_windows'} | ConvertTo-Json -Compress -Depth 3\""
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
    # Persist UltraViewer ConnectionLog.log sessions across Windows Prod hosts (.6/.7/.8) & alert Telegram on brand-new sessions
    try:
        uv_file = DATA_DIR / "ultraview_sessions.json"
        allow_file = DATA_DIR / "ultraview_allowlist.json"
        prev_keys = set()
        had_prev = uv_file.exists()
        if had_prev:
            try:
                old_uv = json.loads(uv_file.read_text(encoding="utf-8"))
                for s in (old_uv.get("sessions") or []):
                    prev_keys.add(f"{s.get('host_ip')}|{s.get('raw')}")
            except Exception:
                pass
        allow_map: Dict[str, Any] = {}
        if allow_file.exists():
            try:
                allow_map = json.loads(allow_file.read_text(encoding="utf-8"))
            except Exception:
                allow_map = {}
        host_labels = {"10.7.0.6": "API-ACEFOODS", "10.7.0.7": "APP-SSE", "10.7.0.8": "DB-SSE"}
        sessions = []
        new_sessions = []
        for ip, hdata in hosts_out.items():
            if not isinstance(hdata, dict):
                continue
            raw_tail = hdata.get("uv_tail")
            if isinstance(raw_tail, str):
                raw_tail = [raw_tail]
            if not isinstance(raw_tail, list):
                continue
            hname = host_labels.get(ip, ip)
            for ln in raw_tail:
                if isinstance(ln, dict):
                    ln = ln.get("value") or ""
                ln_clean = str(ln).replace("\x00", "").strip()
                parts = [x.strip() for x in ln_clean.split("|")]
                if len(parts) < 4:
                    continue
                ts_raw, direction, dur_s, partner_id = parts[0], parts[1].lower(), parts[2], parts[3]
                if not partner_id.isdigit():
                    continue
                dur_int = int(dur_s) if dur_s.isdigit() else 0
                iso_ts = ts_raw
                after_hours = False
                try:
                    dt_obj = datetime.strptime(ts_raw, "%d/%m/%y %H:%M:%S")
                    iso_ts = dt_obj.strftime("%Y-%m-%d %H:%M:%S")
                    after_hours = dt_obj.hour < 7 or dt_obj.hour >= 19
                except Exception:
                    pass
                ent = allow_map.get(partner_id) if isinstance(allow_map.get(partner_id), dict) else {}
                trusted = bool(ent.get("trusted", False))
                owner = ent.get("owner") or "Chưa định danh (Partner ID lạ)"
                flags = []
                if not trusted:
                    flags.append("UNKNOWN_ID")
                if ip == "10.7.0.8":
                    flags.append("DB_ACCESS")
                if after_hours:
                    flags.append("AFTER_HOURS")
                if dur_int >= 7200:
                    flags.append("LONG_SESSION_2H+")
                rec = {
                    "host_ip": ip,
                    "host_name": hname,
                    "timestamp": iso_ts,
                    "raw_ts": ts_raw,
                    "direction": direction,
                    "duration_sec": dur_int,
                    "partner_id": partner_id,
                    "owner": owner,
                    "trusted": trusted,
                    "flags": flags,
                    "raw": str(ln).strip(),
                }
                sessions.append(rec)
                if had_prev and f"{ip}|{rec['raw']}" not in prev_keys:
                    new_sessions.append(rec)
        sessions.sort(key=lambda x: x.get("timestamp", ""), reverse=True)
        uv_payload = {
            "updated_at": datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z"),
            "total_sessions": len(sessions),
            "unknown_partner_ids": sorted({s["partner_id"] for s in sessions if not s["trusted"]}),
            "hosts_service": {
                host_labels.get(ip, ip): hosts_out.get(ip, {}).get("uv_service", "Unknown")
                for ip in ("10.7.0.6", "10.7.0.7", "10.7.0.8")
            },
            "sessions": sessions[:120],
        }
        uv_file.write_text(json.dumps(uv_payload, indent=2, ensure_ascii=False), encoding="utf-8")
        os.chmod(uv_file, 0o644)
        if not allow_file.exists():
            seed = {
                pid: {"owner": "Chưa gán tên (Cần xác nhận IT/SSE)", "role": "Pending Review", "trusted": False}
                for pid in sorted({s["partner_id"] for s in sessions})
            }
            allow_file.write_text(json.dumps(seed, indent=2, ensure_ascii=False), encoding="utf-8")
            os.chmod(allow_file, 0o644)
        # Edge-triggered Telegram alert on any brand-new UltraViewer session
        if new_sessions:
            import urllib.request as _ur
            tg_env = Path("/opt/acefoods-ai-agent/.env")
            tok = cid = ""
            if tg_env.exists():
                for eln in tg_env.read_text("utf-8", errors="ignore").splitlines():
                    k, _, v = eln.partition("=")
                    ku = k.strip().upper()
                    vv = v.strip().strip('"').strip("'")
                    if ku in ("TELEGRAM_BOT_TOKEN", "TG_BOT_TOKEN", "BOT_TOKEN") and vv and not tok:
                        tok = vv
                    elif ku in ("TELEGRAM_CHAT_ID", "TG_CHAT_ID", "CHAT_ID", "ALLOWED_CHAT_IDS", "ALLOWED_CHAT_ID") and vv and not cid:
                        cid = vv.split(",")[0].strip()
            if tok and cid:
                al_lines = ["🖥️ [CẢNH BÁO ULTRAVIEWER — PHIÊN KẾT NỐI MỚI TRÊN MÁY CHỦ PRODUCTION]"]
                for ns in new_sessions[:5]:
                    badge = "🚨 PARTNER ID LẠ" if not ns["trusted"] else "✅ Đã định danh"
                    extra = " · ".join(ns["flags"]) if ns["flags"] else "Bình thường"
                    al_lines.append(
                        f"• Máy chủ: {ns['host_name']} ({ns['host_ip']})\n"
                        f"  └ Partner ID: {ns['partner_id']} ({ns['owner']}) [{badge}]\n"
                        f"  └ Thời gian: {ns['timestamp']} | Thời lượng: {ns['duration_sec']}s | Cờ: {extra}"
                    )
                al_lines.append("👉 Gõ /ultraview hoặc mở Tab 11 (http://10.7.0.3:2810) để gán tên / kiểm tra.")
                req = _ur.Request(
                    f"https://api.telegram.org/bot{tok}/sendMessage",
                    data=json.dumps({"chat_id": cid, "text": "\n".join(al_lines)}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                _ur.urlopen(req, timeout=10).read()
    except Exception:
        pass

    # Least-privilege read-only snapshot of recent Wazuh v5.0 alerts for non-root :2810 & Tameng SOC correlator
    try:
        import subprocess as _sp
        candidates = [
            p for p in (
                Path("/var/lib/docker/volumes/wazuh5_wazuh_logs/_data/alerts/alerts.json"),
                Path("/var/lib/docker/volumes/single-node_wazuh_logs/_data/alerts/alerts.json"),
            )
            if p.exists() and p.stat().st_size > 0
        ]
        candidates.sort(key=lambda p: p.stat().st_mtime, reverse=True)
        if candidates:
            dst = DATA_DIR / "wazuh_alerts_tail.json"
            raw_tail = _sp.run(["tail", "-n", "2500", str(candidates[0])], capture_output=True, text=True, timeout=8).stdout
            if raw_tail:
                dst.write_text(raw_tail, encoding="utf-8")
                os.chmod(dst, 0o644)
    except Exception:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

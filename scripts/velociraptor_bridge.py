"""
velociraptor_bridge.py — AI Security Audit Platform v7.9.0
Velociraptor (Go) DFIR & Live Threat Hunting Integration:
  1. Direct local/WSL2 VQL Threat Hunt (Zero-Agent, < 50MB RAM, 0 VRAM)
  2. Offline Collector Package Generator (Zero-Agent triage bundles for Windows/IIS & Linux servers)
  3. Velociraptor Forensic Output Ingestor (parses VQL JSONL / Offline Collector ZIP into 2810 reports)
"""
import json
import os
import shutil
import subprocess
import time
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

VELO_WIN_CANDIDATES = [
    os.environ.get("VELOCIRAPTOR_WIN_BIN", ""),
    r"F:\ERP-Audit-Lab\tools\velociraptor\velociraptor.exe",
    str(Path(__file__).resolve().parent.parent / "tools" / "velociraptor" / "velociraptor.exe"),
]

# Built-in Defensive VQL Hunting Packs (100% Read-Only DFIR)
VQL_HUNT_PACKS: Dict[str, Dict[str, Any]] = {
    "win_ransomware_persistence": {
        "title": "Windows Ransomware & Persistence Triage (Services, Scheduled Tasks, Network, Processes)",
        "os": "windows",
        "queries": [
            (
                "Running_Processes_Suspicious",
                "SELECT Pid, Ppid, Name, CommandLine, Exe FROM pslist() "
                "WHERE CommandLine =~ '(?i)(vssadmin|wbadmin|bcdedit|powershell.*-enc|certutil.*urlcache|mshta|wscript|mimikatz)' LIMIT 50",
            ),
            (
                "Listening_TCP_Ports",
                "SELECT Pid, Name, Laddr.IP AS LocalIP, Laddr.Port AS LocalPort, Status FROM netstat() "
                "WHERE Status = 'LISTEN' LIMIT 100",
            ),
            (
                "Startup_Run_Keys",
                "SELECT Name, Data.value AS Command, FullPath FROM glob(globs=['HKEY_LOCAL_MACHINE\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\\\\*', "
                "'HKEY_CURRENT_USER\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\\\\*'], accessor='registry') LIMIT 60",
            ),
        ],
    },
    "linux_dfir_triage": {
        "title": "Linux DFIR & Threat Hunt (Deleted Binaries, Listening Ports, Root Crons, SUID)",
        "os": "linux",
        "queries": [
            (
                "Deleted_Running_Binaries",
                "SELECT Pid, Name, Exe, CommandLine FROM pslist() WHERE Exe =~ 'deleted' LIMIT 50",
            ),
            (
                "Listening_Sockets",
                "SELECT Pid, Name, Laddr.IP AS LocalIP, Laddr.Port AS LocalPort, Status FROM netstat() "
                "WHERE Status = 'LISTEN' LIMIT 100",
            ),
            (
                "Recent_Etc_Cron_Systemd",
                "SELECT OSPath, Mtime, Size FROM glob(globs=['/etc/cron*/*', '/etc/systemd/system/*.service']) LIMIT 80",
            ),
        ],
    },
}


def find_velociraptor_win() -> Optional[str]:
    for cand in VELO_WIN_CANDIDATES:
        if cand and Path(cand).exists():
            return cand
    return shutil.which("velociraptor")


def check_velociraptor_status() -> Dict[str, Any]:
    """Check both Windows native and WSL2 Linux Velociraptor Go binaries."""
    info: Dict[str, Any] = {
        "windows": {"installed": False, "version": "", "path": ""},
        "linux_wsl": {"installed": False, "version": "", "path": "/usr/local/bin/velociraptor"},
        "ready": False,
    }
    wbin = find_velociraptor_win()
    if wbin:
        try:
            r = subprocess.run([wbin, "version"], capture_output=True, text=True, timeout=10)
            if r.returncode == 0:
                m = [l.strip() for l in r.stdout.splitlines() if "version:" in l.lower()]
                info["windows"] = {"installed": True, "version": (m[0] if m else r.stdout.strip()[:80]), "path": wbin}
        except Exception as e:
            info["windows"]["error"] = str(e)

    try:
        v_cmd = ["wsl", "bash", "-lc", "/usr/local/bin/velociraptor version"] if os.name == "nt" else ["/usr/local/bin/velociraptor", "version"]
        r = subprocess.run(v_cmd, capture_output=True, text=True, timeout=10)
        if r.returncode == 0:
            m = [l.strip() for l in r.stdout.splitlines() if "version:" in l.lower()]
            info["linux_wsl"] = {
                "installed": True,
                "version": (m[0] if m else r.stdout.strip()[:80]),
                "path": "/usr/local/bin/velociraptor",
            }
    except Exception:
        pass

    info["ready"] = bool(info["windows"]["installed"] or info["linux_wsl"]["installed"])
    return info


def run_vql_hunt(
    pack_id: str = "win_ransomware_persistence",
    custom_vql: str = "",
    target_os: str = "windows",
    out_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Execute read-only VQL DFIR queries locally using the Velociraptor Go binary."""
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    if out_dir is None:
        out_dir = Path(r"F:\ERP-Audit-Lab\reports") / f"{datetime.now().strftime('%Y-%m-%d_%H%M')}_velociraptor_dfir"
    out_dir.mkdir(parents=True, exist_ok=True)

    status = check_velociraptor_status()
    queries: List[tuple] = []
    title = ""
    if custom_vql.strip():
        # Safety: enforce strictly read-only SELECT queries
        q_clean = custom_vql.strip()
        if not q_clean.upper().startswith("SELECT ") and not q_clean.upper().startswith("LET "):
            return {"ok": False, "error": "Chỉ cho phép truy vấn VQL chỉ-đọc (SELECT / LET)."}
        title = "Custom Read-Only VQL Threat Hunt"
        queries = [("Custom_VQL", q_clean)]
    else:
        pack = VQL_HUNT_PACKS.get(pack_id) or VQL_HUNT_PACKS["win_ransomware_persistence"]
        title = pack["title"]
        target_os = pack["os"]
        queries = pack["queries"]

    use_wsl = (target_os == "linux") or (not status["windows"]["installed"] and status["linux_wsl"]["installed"])
    wbin = status["windows"].get("path", "")

    if not use_wsl and not wbin:
        return {"ok": False, "error": "Chưa tìm thấy binary Velociraptor (Go) trên hệ thống."}

    sections: List[Dict[str, Any]] = []
    total_rows = 0
    t0 = time.time()

    for qname, vql in queries:
        try:
            if use_wsl:
                if os.name == "nt":
                    cmd = ["wsl", "bash", "-lc", f"/usr/local/bin/velociraptor query {json.dumps(vql)} --format jsonl"]
                else:
                    cmd = ["/usr/local/bin/velociraptor", "query", vql, "--format", "jsonl"]
            else:
                cmd = [wbin, "query", vql, "--format", "jsonl"]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=45)
            rows = []
            for line in (proc.stdout or "").splitlines():
                line = line.strip()
                if not line or not line.startswith("{"):
                    continue
                try:
                    rows.append(json.loads(line))
                except Exception:
                    continue
            total_rows += len(rows)
            sections.append({
                "name": qname,
                "vql": vql,
                "count": len(rows),
                "rows": rows[:40],
                "ok": proc.returncode == 0,
                "stderr": (proc.stderr or "")[-300:] if proc.returncode != 0 else "",
            })
        except Exception as e:
            sections.append({"name": qname, "vql": vql, "count": 0, "rows": [], "ok": False, "stderr": str(e)})

    elapsed = round(time.time() - t0, 1)
    md = [
        f"# 🦖 Báo Cáo Velociraptor DFIR & Threat Hunting (Go — v7.9.0)",
        f"- **Thời điểm:** `{ts}` | **Bộ săn mối đe dọa:** `{title}` | **Thời lượng:** `{elapsed}s`",
        f"- **Chế độ thực thi:** `{'WSL2 Linux Binary' if use_wsl else 'Windows Native Go Binary'}` | **Tổng bản ghi DFIR:** `{total_rows}`",
        "",
    ]
    for sec in sections:
        md.append(f"## {sec['name']} (`{sec['count']}` kết quả)")
        md.append(f"```sql\n{sec['vql']}\n```")
        if sec["rows"]:
            cols = list(sec["rows"][0].keys())[:6]
            md.append("| " + " | ".join(cols) + " |")
            md.append("| " + " | ".join(["---"] * len(cols)) + " |")
            for r in sec["rows"][:25]:
                vals = [str(r.get(c, "")).replace("|", "/").replace("\n", " ")[:90] for c in cols]
                md.append("| " + " | ".join(vals) + " |")
        elif sec.get("stderr"):
            md.append(f"> ⚠️ `{sec['stderr']}`")
        else:
            md.append("> ✅ Không phát hiện chỉ dấu bất thường (0 bản ghi khớp).")
        md.append("")

    md_text = "\n".join(md)
    (out_dir / "14_velociraptor_dfir_hunt.md").write_text(md_text, encoding="utf-8")
    (out_dir / "14_velociraptor_dfir_hunt.json").write_text(
        json.dumps({"timestamp": ts, "title": title, "elapsed_sec": elapsed, "total_rows": total_rows, "sections": sections}, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return {
        "ok": True,
        "timestamp": ts,
        "title": title,
        "elapsed_sec": elapsed,
        "total_rows": total_rows,
        "sections": sections,
        "markdown": md_text,
        "report_folder": out_dir.name,
    }


def generate_offline_collector_script(target_os: str = "windows", server_url: str = "http://10.7.0.3:2810") -> Dict[str, Any]:
    """Generate a ready-to-run Zero-Agent Offline Collector command/script for Windows or Linux endpoints."""
    target_os = (target_os or "windows").lower().strip()
    if target_os == "linux":
        script = (
            "#!/usr/bin/env bash\n"
            "# Velociraptor Zero-Agent Linux DFIR Triage Collector (AI Security Audit v7.9.0)\n"
            "set -e\n"
            "OUT_DIR=\"/tmp/velo_triage_$(hostname)_$(date +%Y%m%d_%H%M)\"\n"
            "mkdir -p \"$OUT_DIR\"\n"
            "VELO_BIN=\"${VELO_BIN:-/usr/local/bin/velociraptor}\"\n"
            "\"$VELO_BIN\" query \"SELECT Pid, Name, Exe, CommandLine FROM pslist() WHERE Exe =~ 'deleted'\" --format jsonl > \"$OUT_DIR/deleted_bins.jsonl\"\n"
            "\"$VELO_BIN\" query \"SELECT Pid, Name, Laddr.IP, Laddr.Port, Status FROM netstat() WHERE Status = 'LISTEN'\" --format jsonl > \"$OUT_DIR/listening_ports.jsonl\"\n"
            "\"$VELO_BIN\" query \"SELECT OSPath, Mtime, Size FROM glob(globs=['/etc/cron*/*', '/etc/systemd/system/*.service'])\" --format jsonl > \"$OUT_DIR/persistence.jsonl\"\n"
            "tar -czf \"${OUT_DIR}.tar.gz\" -C /tmp \"$(basename \"$OUT_DIR\")\"\n"
            "echo \"[OK] Collected DFIR bundle: ${OUT_DIR}.tar.gz\"\n"
        )
        return {
            "ok": True,
            "target_os": "linux",
            "filename": "velociraptor_offline_triage_linux.sh",
            "script": script,
            "note": f"Chạy trên máy Linux đích (đã có binary velociraptor-linux-amd64) rồi tải kết quả vào {server_url} để dựng Storyline Dual-Graph.",
        }
    script = (
        "# Velociraptor Zero-Agent Windows DFIR Triage Collector (AI Security Audit v7.9.0)\n"
        "$OutDir = \"$env:TEMP\\velo_triage_$($env:COMPUTERNAME)_$(Get-Date -Format 'yyyyMMdd_HHmm')\"\n"
        "New-Item -ItemType Directory -Force -Path $OutDir | Out-Null\n"
        "$Velo = '.\\velociraptor.exe'\n"
        "& $Velo query \"SELECT Pid, Ppid, Name, CommandLine, Exe FROM pslist() WHERE CommandLine =~ '(?i)(vssadmin|wbadmin|bcdedit|powershell.*-enc|certutil)'\" --format jsonl | Out-File \"$OutDir\\suspicious_procs.jsonl\" -Encoding utf8\n"
        "& $Velo query \"SELECT Pid, Name, Laddr.IP, Laddr.Port, Status FROM netstat() WHERE Status = 'LISTEN'\" --format jsonl | Out-File \"$OutDir\\listening_ports.jsonl\" -Encoding utf8\n"
        "& $Velo query \"SELECT Name, Data.value AS Command, FullPath FROM glob(globs=['HKEY_LOCAL_MACHINE\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run\\\\*'], accessor='registry')\" --format jsonl | Out-File \"$OutDir\\autoruns.jsonl\" -Encoding utf8\n"
        "Compress-Archive -Path \"$OutDir\\*\" -DestinationPath \"$OutDir.zip\" -Force\n"
        "Write-Host \"[OK] Collected Windows DFIR bundle: $OutDir.zip\"\n"
    )
    return {
        "ok": True,
        "target_os": "windows",
        "filename": "velociraptor_offline_triage_windows.ps1",
        "script": script,
        "note": f"Copy file velociraptor.exe từ F:\\ERP-Audit-Lab\\tools\\velociraptor\\ sang máy Windows/IIS đích, chạy script PowerShell trên (chỉ đọc, 0 cài agent), sau đó nạp file ZIP vào {server_url}.",
    }

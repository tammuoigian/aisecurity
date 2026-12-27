"""
netalert_lan_inventory.py — AI Security Audit Platform v7.14.0
Lightweight NetAlertX-inspired LAN Asset Inventory, MAC/OUI Rogue Device Detection,
ARP Spoof (IP-MAC Drift) Alerting, Critical Asset Down Monitoring & Topology Map.
Pure Python + SQLite (0 extra Docker/RAM overhead). 100% Defensive & Read-Only.
"""
import json
import re
import sqlite3
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

# Common OUI vendor prefixes for fast offline fallback when nmap doesn't emit vendor text
OUI_FALLBACK = {
    "00:15:5D": "Microsoft Hyper-V",
    "00:50:56": "VMware",
    "00:0C:29": "VMware",
    "08:00:27": "VirtualBox",
    "52:54:00": "QEMU/KVM",
    "BC:24:11": "Proxmox VE",
    "D8:5E:D3": "GIGABYTE",
    "B4:2E:99": "GIGABYTE",
    "00:1B:21": "Intel",
    "A0:36:9F": "Intel",
    "E4:5F:01": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi",
    "18:E8:29": "Ubiquiti",
    "74:83:C2": "Ubiquiti",
    "C4:AD:34": "MikroTik",
    "48:8F:5A": "MikroTik",
    "D4:CA:6D": "MikroTik",
}


def init_lan_inventory_db(db_path: Path) -> None:
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS lan_assets (
                mac TEXT PRIMARY KEY,
                ip TEXT NOT NULL,
                hostname TEXT DEFAULT '',
                vendor TEXT DEFAULT '',
                subnet TEXT DEFAULT '10.7.0.0/24',
                trust_status TEXT NOT NULL DEFAULT 'NEW_ROGUE',
                is_critical INTEGER NOT NULL DEFAULT 0,
                label TEXT DEFAULT '',
                online_status TEXT NOT NULL DEFAULT 'ONLINE',
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS lan_presence_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                mac TEXT NOT NULL,
                ip TEXT NOT NULL,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'MEDIUM',
                detail TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


def _lookup_vendor(mac: str, nmap_vendor: str = "") -> str:
    if nmap_vendor and nmap_vendor.lower() != "unknown":
        return nmap_vendor.strip()
    prefix = mac.upper()[:8]
    return OUI_FALLBACK.get(prefix, "Unknown")


def _discover_arp_hosts(cidr: str) -> List[Dict[str, str]]:
    """Discover alive IP + MAC + Vendor on LAN using read-only Nmap ARP/Ping + Windows arp -a."""
    hosts_by_ip: Dict[str, Dict[str, str]] = {}

    # 1. Nmap fast discovery (-sn -T4) — native Linux or WSL2 on Windows
    try:
        nmap_cmd = ["wsl", "bash", "-lc", f"nmap -sn -T4 --max-retries 1 {cidr}"] if os.name == "nt" else ["bash", "-lc", f"nmap -sn -T4 --max-retries 1 {cidr}"]
        proc = subprocess.run(
            nmap_cmd,
            capture_output=True, text=True, timeout=45,
        )
        cur_ip = ""
        cur_host = ""
        for line in (proc.stdout or "").splitlines():
            m_rep = re.match(r"Nmap scan report for\s+(?:([^\s(]+)\s+\()?([0-9.]+)\)?", line)
            if m_rep:
                cur_host = (m_rep.group(1) or "").strip()
                cur_ip = m_rep.group(2).strip()
                hosts_by_ip[cur_ip] = {"ip": cur_ip, "hostname": cur_host, "mac": "", "vendor": ""}
                continue
            m_mac = re.match(r"MAC Address:\s+([0-9A-Fa-f:]{17})\s*(?:\(([^)]+)\))?", line)
            if m_mac and cur_ip:
                mac = m_mac.group(1).upper()
                ven = (m_mac.group(2) or "").strip()
                hosts_by_ip[cur_ip]["mac"] = mac
                hosts_by_ip[cur_ip]["vendor"] = _lookup_vendor(mac, ven)
    except Exception:
        pass

    # 2. Enrich with Windows native `arp -a` table (captures Layer-2 MACs directly on host NIC!)
    prefix3 = ".".join(cidr.split("/")[0].split(".")[:3]) + "."
    try:
        proc_w = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=10)
        for line in (proc_w.stdout or "").splitlines():
            m = re.search(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(\S+)", line)
            if not m:
                continue
            ip = m.group(1)
            mac = m.group(2).replace("-", ":").upper()
            if not ip.startswith(prefix3) or mac in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00") or mac.startswith("01:00:5E"):
                continue
            if ip not in hosts_by_ip:
                hosts_by_ip[ip] = {"ip": ip, "hostname": "", "mac": mac, "vendor": _lookup_vendor(mac)}
            elif not hosts_by_ip[ip]["mac"]:
                hosts_by_ip[ip]["mac"] = mac
                hosts_by_ip[ip]["vendor"] = _lookup_vendor(mac)
    except Exception:
        pass

    # Ensure every alive host has a deterministic key even if L3-routed without MAC
    result = []
    for ip in sorted(hosts_by_ip.keys(), key=lambda x: tuple(int(p) for p in x.split("."))):
        h = hosts_by_ip[ip]
        if not h["mac"]:
            h["mac"] = f"L3-NO-MAC:{ip}"
            h["vendor"] = h["vendor"] or "L3/LocalHost"
        result.append(h)
    return result


def scan_subnet_inventory(db_path: Path, cidr: str = "10.7.0.0/24", out_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Scan subnet, update NetAlertX-style SQLite inventory, detect Rogue MAC / ARP Drift / Critical Down."""
    init_lan_inventory_db(db_path)
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cidr = (cidr or "10.7.0.0/24").strip()
    if not re.fullmatch(r"[0-9./]+", cidr):
        return {"ok": False, "error": "CIDR không hợp lệ."}

    discovered = _discover_arp_hosts(cidr)
    seen_macs = {h["mac"] for h in discovered}
    alerts: List[Dict[str, str]] = []

    conn = sqlite3.connect(str(db_path))
    try:
        existing_rows = conn.execute("SELECT mac, ip, trust_status, is_critical, online_status, label FROM lan_assets WHERE subnet=?", (cidr,)).fetchall()
        by_mac = {r[0]: {"ip": r[1], "trust": r[2], "crit": int(r[3]), "online": r[4], "label": r[5]} for r in existing_rows}
        by_ip = {r[1]: r[0] for r in existing_rows if not r[0].startswith("L3-NO-MAC:")}
        is_first_baseline = len(existing_rows) == 0

        for h in discovered:
            mac, ip, host, ven = h["mac"], h["ip"], h["hostname"], h["vendor"]
            # Check ARP / IP-MAC change on existing IP
            prev_mac_for_ip = by_ip.get(ip)
            if prev_mac_for_ip and prev_mac_for_ip != mac and not mac.startswith("L3-NO-MAC:"):
                detail = f"IP {ip} đột ngột đổi MAC từ {prev_mac_for_ip} -> {mac} ({ven})! Nghi vấn ARP Spoofing hoặc thay NIC."
                alerts.append({"type": "ARP_MAC_CHANGE", "severity": "CRITICAL", "ip": ip, "mac": mac, "detail": detail})
                conn.execute(
                    "INSERT INTO lan_presence_events(mac, ip, event_type, severity, detail, created_at) VALUES(?,?,?,?,?,?)",
                    (mac, ip, "ARP_MAC_CHANGE", "CRITICAL", detail, ts),
                )

            if mac not in by_mac:
                trust = "TRUSTED" if is_first_baseline else "NEW_ROGUE"
                conn.execute(
                    """
                    INSERT INTO lan_assets(mac, ip, hostname, vendor, subnet, trust_status, is_critical, online_status, first_seen, last_seen)
                    VALUES(?,?,?,?,?,?,0,'ONLINE',?,?)
                    """,
                    (mac, ip, host, ven, cidr, trust, ts, ts),
                )
                if not is_first_baseline:
                    detail = f"Phát hiện thiết bị lạ (MAC mới chưa duyệt): {ip} | MAC={mac} ({ven})"
                    alerts.append({"type": "NEW_DEVICE", "severity": "HIGH", "ip": ip, "mac": mac, "detail": detail})
                    conn.execute(
                        "INSERT INTO lan_presence_events(mac, ip, event_type, severity, detail, created_at) VALUES(?,?,?,?,?,?)",
                        (mac, ip, "NEW_DEVICE", "HIGH", detail, ts),
                    )
            else:
                prev = by_mac[mac]
                if prev["online"] == "DOWN":
                    detail = f"Thiết bị {prev['label'] or ip} ({mac}) đã hoạt động trở lại (ONLINE)."
                    conn.execute(
                        "INSERT INTO lan_presence_events(mac, ip, event_type, severity, detail, created_at) VALUES(?,?,?,?,?,?)",
                        (mac, ip, "RECOVERED", "LOW", detail, ts),
                    )
                conn.execute(
                    "UPDATE lan_assets SET ip=?, hostname=COALESCE(NULLIF(?,''), hostname), vendor=COALESCE(NULLIF(?,''), vendor), online_status='ONLINE', last_seen=? WHERE mac=?",
                    (ip, host, ven, ts, mac),
                )

        # Mark unseen assets as DOWN and raise CRITICAL alert if is_critical == 1
        for mac, info in by_mac.items():
            if mac not in seen_macs:
                if info["online"] != "DOWN":
                    conn.execute("UPDATE lan_assets SET online_status='DOWN' WHERE mac=?", (mac,))
                    if info["crit"]:
                        detail = f"MÁY CHỦ TRỌNG YẾU MẤT KẾT NỐI (DOWN): {info['label'] or info['ip']} ({info['ip']} / {mac})"
                        alerts.append({"type": "CRITICAL_DOWN", "severity": "CRITICAL", "ip": info["ip"], "mac": mac, "detail": detail})
                        conn.execute(
                            "INSERT INTO lan_presence_events(mac, ip, event_type, severity, detail, created_at) VALUES(?,?,?,?,?,?)",
                            (mac, info["ip"], "CRITICAL_DOWN", "CRITICAL", detail, ts),
                        )

        conn.commit()
        all_assets = conn.execute(
            "SELECT mac, ip, hostname, vendor, subnet, trust_status, is_critical, label, online_status, first_seen, last_seen "
            "FROM lan_assets WHERE subnet=? ORDER BY online_status DESC, ip ASC",
            (cidr,),
        ).fetchall()
    finally:
        conn.close()

    assets = [
        {
            "mac": r[0], "ip": r[1], "hostname": r[2], "vendor": r[3], "subnet": r[4],
            "trust_status": r[5], "is_critical": bool(r[6]), "label": r[7],
            "online_status": r[8], "first_seen": r[9], "last_seen": r[10],
        }
        for r in all_assets
    ]

    # Build Mermaid Network Topology Map
    m_lines = ["flowchart LR", f'  GW["🌐 Subnet {cidr}"]']
    for idx, a in enumerate(assets[:30]):
        nid = f"N{idx}"
        tag = a["label"] or a["hostname"] or a["ip"]
        icon = "🚨" if a["trust_status"] == "NEW_ROGUE" else ("⚫" if a["online_status"] == "DOWN" else ("🛡️" if a["is_critical"] else "💻"))
        m_lines.append(f'  {nid}["{icon} {tag}<br/>{a["ip"]} | {a["vendor"][:18]}"]')
        m_lines.append(f"  GW --- {nid}")
    mermaid_str = "\n".join(m_lines)

    online_cnt = sum(1 for a in assets if a["online_status"] == "ONLINE")
    rogue_cnt = sum(1 for a in assets if a["trust_status"] == "NEW_ROGUE")
    down_crit = sum(1 for a in assets if a["is_critical"] and a["online_status"] == "DOWN")

    md = [
        f"# 📡 Báo Cáo Giám Sát Mạng Nội Bộ & Thiết Bị Lạ (NetAlertX-Style — `{cidr}` · v7.14.0)",
        f"- **Thời điểm:** `{ts}` | **Tổng thiết bị theo dõi:** `{len(assets)}` | **Online:** `{online_cnt}` | **Thiết bị lạ (Rogue MAC):** **`{rogue_cnt}`** | **Máy chủ lõi DOWN:** **`{down_crit}`**",
        "",
        "## 1. Cảnh báo Tức thì (Rogue MAC / ARP Spoofing / Critical Down)",
    ]
    if alerts:
        for al in alerts:
            md.append(f"- **[{al['severity']}] `{al['type']}`:** {al['detail']}")
    else:
        md.append("> ✅ Không phát hiện thiết bị lạ (Rogue MAC), đổi MAC/ARP Spoofing hay máy chủ trọng yếu mất kết nối.")

    md.append("\n## 2. Sơ đồ Mạng Nội Bộ (Network Topology Map)")
    md.append(f"```mermaid\n{mermaid_str}\n```")

    md.append("\n## 3. Danh bạ Tài sản Mạng (MAC · IP · Vendor · Trạng thái)")
    md.append("| IP | MAC | Hãng (OUI Vendor) | Nhãn / Hostname | Trạng thái | Phân loại |")
    md.append("| :--- | :--- | :--- | :--- | :---: | :---: |")
    for a in assets:
        cls = "🚨 ROGUE" if a["trust_status"] == "NEW_ROGUE" else ("🛡️ CRITICAL" if a["is_critical"] else "✅ TRUSTED")
        md.append(f"| `{a['ip']}` | `{a['mac']}` | {a['vendor']} | {a['label'] or a['hostname'] or '-'} | **{a['online_status']}** | {cls} |")

    md_text = "\n".join(md)
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "20_netalert_lan_inventory.md").write_text(md_text, encoding="utf-8")
        (out_dir / "20_netalert_lan_inventory.json").write_text(
            json.dumps({"timestamp": ts, "cidr": cidr, "alerts": alerts, "assets": assets}, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    return {
        "ok": True,
        "timestamp": ts,
        "cidr": cidr,
        "total_assets": len(assets),
        "online_count": online_cnt,
        "rogue_count": rogue_cnt,
        "critical_down_count": down_crit,
        "alerts": alerts,
        "assets": assets,
        "mermaid": mermaid_str,
        "markdown": md_text,
        "report_folder": out_dir.name if out_dir else "",
    }


def list_assets(db_path: Path, subnet: str = "") -> Dict[str, Any]:
    init_lan_inventory_db(db_path)
    conn = sqlite3.connect(str(db_path))
    try:
        if subnet.strip():
            rows = conn.execute("SELECT mac, ip, hostname, vendor, subnet, trust_status, is_critical, label, online_status, first_seen, last_seen FROM lan_assets WHERE subnet=? ORDER BY is_critical DESC, ip ASC", (subnet.strip(),)).fetchall()
        else:
            rows = conn.execute("SELECT mac, ip, hostname, vendor, subnet, trust_status, is_critical, label, online_status, first_seen, last_seen FROM lan_assets ORDER BY is_critical DESC, ip ASC").fetchall()
        events = conn.execute("SELECT mac, ip, event_type, severity, detail, created_at FROM lan_presence_events ORDER BY id DESC LIMIT 30").fetchall()
    finally:
        conn.close()
    return {
        "ok": True,
        "assets": [
            {
                "mac": r[0], "ip": r[1], "hostname": r[2], "vendor": r[3], "subnet": r[4],
                "trust_status": r[5], "is_critical": bool(r[6]), "label": r[7],
                "online_status": r[8], "first_seen": r[9], "last_seen": r[10],
            }
            for r in rows
        ],
        "events": [
            {"mac": e[0], "ip": e[1], "event_type": e[2], "severity": e[3], "detail": e[4], "created_at": e[5]}
            for e in events
        ],
    }


def update_asset_policy(
    db_path: Path,
    mac: str,
    trust_status: str = "",
    is_critical: Optional[bool] = None,
    label: str = "",
) -> Dict[str, Any]:
    init_lan_inventory_db(db_path)
    conn = sqlite3.connect(str(db_path))
    try:
        cur = conn.execute("SELECT mac FROM lan_assets WHERE mac=?", (mac.strip(),)).fetchone()
        if not cur:
            return {"ok": False, "error": f"MAC not found: {mac}"}
        if trust_status in ("TRUSTED", "NEW_ROGUE", "GUEST"):
            conn.execute("UPDATE lan_assets SET trust_status=? WHERE mac=?", (trust_status, mac.strip()))
        if is_critical is not None:
            conn.execute("UPDATE lan_assets SET is_critical=? WHERE mac=?", (1 if is_critical else 0, mac.strip()))
        if label:
            conn.execute("UPDATE lan_assets SET label=? WHERE mac=?", (label.strip()[:80], mac.strip()))
        conn.commit()
    finally:
        conn.close()
    return {"ok": True, "mac": mac}

"""
subnet_lan_auditor.py — AI Security Audit Platform v7.8.0
Fast, 100% Read-Only LAN Subnet Auditor & Host/Port Drift Detector (default: 10.7.0.0/24).

Designed for automated Tuesday & Saturday 23:00 scheduled scans with Telegram Delta Alerts:
  - Concurrent TCP connect scan on 17 high-value infrastructure & DB ports (~15-25s for /24)
  - Safe banner grab (SSH/HTTP Server header) & TLS certificate expiry check (<= 14 days warning)
  - Compares against previous baseline JSON to flag NEW hosts and NEW open ports (Port Drift)
  - Highlights high-risk exposed ports (Redis 6379, MSSQL 1433, SMB 445, RDP 3389, DB 3306/5432/27017, WinRM 5985)
  - Writes `07j_lan_subnet_audit.json` & `07j_lan_subnet_audit.md`

100% Defensive-Only | Zero Exploitation | Zero External Dependencies (pure Python stdlib).
"""
import argparse
import concurrent.futures
import ipaddress
import json
import socket
import ssl
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

KEY_PORTS: Dict[int, Tuple[str, str]] = {
    22: ("SSH", "INFO"),
    80: ("HTTP", "LOW"),
    443: ("HTTPS", "INFO"),
    445: ("SMB", "HIGH"),
    1433: ("MSSQL", "CRITICAL"),
    2222: ("SSH-WSL2", "INFO"),
    2810: ("AI-Security-Audit", "INFO"),
    3306: ("MySQL", "HIGH"),
    3389: ("RDP", "HIGH"),
    5432: ("PostgreSQL", "HIGH"),
    5985: ("WinRM-HTTP", "MEDIUM"),
    5986: ("WinRM-HTTPS", "MEDIUM"),
    6379: ("Redis", "CRITICAL"),
    8080: ("HTTP-Alt", "LOW"),
    8443: ("HTTPS-Alt", "LOW"),
    8787: ("ARTEX-Panel", "INFO"),
    9200: ("Elasticsearch", "HIGH"),
    27017: ("MongoDB", "CRITICAL"),
}

RISKY_PORTS = {445, 1433, 3306, 3389, 5432, 5985, 6379, 9200, 27017}


def _probe_port(ip: str, port: int, timeout: float = 0.45) -> Optional[Dict[str, Any]]:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        if s.connect_ex((ip, port)) != 0:
            return None
        svc, risk = KEY_PORTS.get(port, ("TCP", "LOW"))
        banner = ""
        tls_days_left = None

        # Safe passive banner / header grab
        if port in (22, 2222):
            try:
                s.settimeout(0.8)
                banner = s.recv(128).decode("utf-8", errors="ignore").strip().splitlines()[0][:80]
            except Exception:
                pass
        elif port in (80, 8080, 2810, 8787):
            try:
                s.settimeout(0.8)
                s.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode("ascii"))
                raw = s.recv(512).decode("utf-8", errors="ignore")
                for line in raw.splitlines():
                    if line.lower().startswith("server:"):
                        banner = line.strip()[:80]
                        break
            except Exception:
                pass
        elif port in (443, 8443):
            try:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with ctx.wrap_socket(s, server_hostname=ip) as ss:
                    cert = ss.getpeercert()
                    if cert and cert.get("notAfter"):
                        exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
                        tls_days_left = (exp - datetime.utcnow()).days
                        banner = f"TLS expires in {tls_days_left}d"
            except Exception:
                pass
        return {
            "port": port,
            "service": svc,
            "risk": risk,
            "banner": banner,
            "tls_days_left": tls_days_left,
        }
    except Exception:
        return None
    finally:
        try:
            s.close()
        except Exception:
            pass


def _scan_host(ip: str, ports: List[int]) -> Optional[Dict[str, Any]]:
    open_ports = []
    for pt in ports:
        res = _probe_port(ip, pt)
        if res:
            open_ports.append(res)
    if not open_ports:
        return None
    return {"ip": ip, "ports": sorted(open_ports, key=lambda x: x["port"])}


def run_subnet_audit(
    cidr: str = "10.7.0.0/24",
    out_dir: Optional[Path] = None,
    baseline_file: Optional[Path] = None,
    max_workers: int = 48,
) -> Dict[str, Any]:
    net = ipaddress.ip_network(cidr, strict=False)
    if net.num_addresses > 1024:
        raise ValueError("Subnet size capped at /22 (1024 hosts) for safe LAN scanning.")
    ips = [str(ip) for ip in net.hosts()]
    ports = sorted(KEY_PORTS.keys())

    hosts: List[Dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        futs = {ex.submit(_scan_host, ip, ports): ip for ip in ips}
        for f in concurrent.futures.as_completed(futs):
            r = f.result()
            if r:
                hosts.append(r)

    hosts.sort(key=lambda h: ipaddress.ip_address(h["ip"]))

    # Load previous baseline for Host/Port Drift detection
    prev_map: Dict[str, set] = {}
    has_baseline = False
    if baseline_file and Path(baseline_file).exists():
        try:
            prev = json.loads(Path(baseline_file).read_text("utf-8"))
            for h in prev.get("hosts", []):
                prev_map[h["ip"]] = {int(p["port"]) for p in h.get("ports", [])}
            has_baseline = True
        except Exception:
            pass

    new_hosts = []
    new_ports = []
    closed_ports = []
    risky_exposures = []
    tls_expiring = []

    curr_map: Dict[str, set] = {}
    for h in hosts:
        ip = h["ip"]
        pset = {int(p["port"]) for p in h["ports"]}
        curr_map[ip] = pset
        if has_baseline and ip not in prev_map:
            new_hosts.append(ip)
        for p in h["ports"]:
            pt = int(p["port"])
            if has_baseline and ip in prev_map and pt not in prev_map[ip]:
                new_ports.append({"ip": ip, "port": pt, "service": p["service"], "risk": p["risk"]})
            if pt in RISKY_PORTS:
                risky_exposures.append({"ip": ip, "port": pt, "service": p["service"], "risk": p["risk"], "banner": p.get("banner", "")})
            if p.get("tls_days_left") is not None and p["tls_days_left"] <= 14:
                tls_expiring.append({"ip": ip, "port": pt, "days_left": p["tls_days_left"]})

    if has_baseline:
        for pip, pset in prev_map.items():
            for pt in sorted(pset - curr_map.get(pip, set())):
                closed_ports.append({"ip": pip, "port": pt})

    result = {
        "schema_version": "aisec-lan-subnet-v7.8",
        "cidr": str(net),
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "has_prev_baseline": has_baseline,
        "summary": {
            "hosts_alive": len(hosts),
            "total_open_ports": sum(len(h["ports"]) for h in hosts),
            "new_hosts_count": len(new_hosts),
            "new_ports_count": len(new_ports),
            "closed_ports_count": len(closed_ports),
            "risky_exposures_count": len(risky_exposures),
            "tls_expiring_count": len(tls_expiring),
        },
        "drift": {
            "new_hosts": new_hosts,
            "new_ports": new_ports,
            "closed_ports": closed_ports,
        },
        "risky_exposures": risky_exposures,
        "tls_expiring": tls_expiring,
        "hosts": hosts,
    }

    md = [
        f"# 🌐 Báo cáo Rà soát Dải Mạng LAN `{net}` & Phát hiện Port Drift (v7.8.0)",
        f"- **Thời điểm quét:** `{result['timestamp']}` | **Chế độ:** `100% Read-Only TCP Connect + Banner/TLS`",
        f"- **Tổng quan:** `{len(hosts)}` máy chủ đang hoạt động · `{result['summary']['total_open_ports']}` cổng mở · `{len(risky_exposures)}` cổng rủi ro cao (`SMB/RDP/DB/Redis/WinRM`)",
        f"- **Biến động so với kỳ trước (Drift):** `+{len(new_hosts)}` máy mới · `+{len(new_ports)}` cổng mới mở · `-{len(closed_ports)}` cổng đã đóng",
        "",
    ]
    if new_hosts or new_ports:
        md.append("## 🚨 Cảnh báo Biến động Mới (Host / Port Drift)")
        for nh in new_hosts:
            md.append(f"- **[MÁY MỚI]** `{nh}` xuất hiện trên dải `{net}`")
        for np in new_ports:
            md.append(f"- **[CỔNG MỚI MỞ]** `{np['ip']}:{np['port']}` (`{np['service']}` — mức `{np['risk']}`)")
        md.append("")

    if risky_exposures:
        md.append("## ⚠️ Cổng Dịch vụ Nhạy cảm Đang Mở (`445/1433/3306/3389/5432/5985/6379/9200/27017`)")
        md.append("| Mức độ | IP | Cổng | Dịch vụ | Banner / Ghi chú |")
        md.append("|---|---|---|---|---|")
        for rx in risky_exposures:
            md.append(f"| **{rx['risk']}** | `{rx['ip']}` | `{rx['port']}` | `{rx['service']}` | {rx.get('banner') or 'Cần xác nhận giới hạn Firewall nội bộ'} |")
        md.append("")

    md.append("## 📋 Danh sách Toàn bộ Máy chủ & Cổng Mở")
    md.append("| IP | Số cổng mở | Chi tiết cổng & Banner |")
    md.append("|---|---:|---|")
    for h in hosts:
        pdesc = ", ".join(f"`{p['port']}/{p['service']}`" + (f" ({p['banner']})" if p.get("banner") else "") for p in h["ports"])
        md.append(f"| `{h['ip']}` | {len(h['ports'])} | {pdesc} |")

    md_text = "\n".join(md)
    result["markdown"] = md_text

    if out_dir:
        out_dir = Path(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "07j_lan_subnet_audit.json").write_text(
            json.dumps({k: v for k, v in result.items() if k != "markdown"}, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        (out_dir / "07j_lan_subnet_audit.md").write_text(md_text, encoding="utf-8")

    if baseline_file:
        bf = Path(baseline_file)
        bf.parent.mkdir(parents=True, exist_ok=True)
        bf.write_text(
            json.dumps({"cidr": str(net), "updated_at": result["timestamp"], "hosts": hosts}, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    return result


def main():
    ap = argparse.ArgumentParser(description="Read-Only LAN Subnet Auditor & Port Drift Detector (v7.8.0)")
    ap.add_argument("--cidr", default="10.7.0.0/24")
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--baseline", default="")
    args = ap.parse_args()
    res = run_subnet_audit(args.cidr, Path(args.out_dir), Path(args.baseline) if args.baseline else None)
    print(f"[Subnet-Auditor] {res['cidr']}: alive={res['summary']['hosts_alive']} ports={res['summary']['total_open_ports']} drift=+{res['summary']['new_ports_count']}")


if __name__ == "__main__":
    main()

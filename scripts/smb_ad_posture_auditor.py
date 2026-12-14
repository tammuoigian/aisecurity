"""
smb_ad_posture_auditor.py — AI Security Audit Platform v7.10.0
100% Defensive, Read-Only Windows / SMB / LDAP / Active Directory Posture Auditor.
Safe enterprise alternative to offensive NetExec/CrackMapExec:
  - ZERO credential spraying, ZERO password guessing, ZERO account lockouts
  - Checks SMBv1 exposure, SMB Signing (NTLM Relay defense), cleartext LDAP 389 vs LDAPS 636, RDP 3389
  - Parses PingCastle Active Directory Health-Check XML reports (ad_hc_*.xml) into executive Markdown/JSON
"""
import json
import re
import socket
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional


def run_readonly_smb_ldap_posture(target: str, out_dir: Path) -> Dict[str, Any]:
    """Run strictly read-only Nmap SMB/LDAP posture checks (smb2-security-mode, smb-protocols, ports 139/389/445/636/3389)."""
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    out_dir.mkdir(parents=True, exist_ok=True)
    target = (target or "10.7.0.0/24").strip()
    if not re.fullmatch(r"[0-9a-zA-Z._:/-]+", target):
        return {"ok": False, "error": "Target IP/CIDR không hợp lệ."}

    pn_flag = "" if "/" in target else "-Pn "
    cmd = [
        "wsl", "bash", "-lc",
        f"nmap {pn_flag}-sT -p 139,389,445,636,3389 --open --script smb2-security-mode,smb-protocols --max-retries 1 --min-rate 300 --host-timeout 10s -T4 {target}",
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        raw_out = proc.stdout or ""
    except Exception as e:
        return {"ok": False, "error": f"Lỗi chạy kiểm toán SMB/LDAP chỉ-đọc: {e}"}

    hosts: List[Dict[str, Any]] = []
    cur: Optional[Dict[str, Any]] = None
    findings: List[Dict[str, Any]] = []

    for line in raw_out.splitlines():
        m_host = re.match(r"Nmap scan report for\s+(.+)", line)
        if m_host:
            if cur:
                hosts.append(cur)
            cur = {"host": m_host.group(1).strip(), "ports": [], "smb_signing": "unknown", "smbv1": False, "notes": []}
            continue
        if not cur:
            continue
        m_port = re.match(r"(\d+)/tcp\s+open\s+(\S+)", line)
        if m_port:
            pnum = int(m_port.group(1))
            cur["ports"].append(pnum)
        if "Message signing enabled but not required" in line:
            cur["smb_signing"] = "NOT_REQUIRED"
            findings.append({
                "id": "SMB-SIGN-01",
                "severity": "HIGH",
                "host": cur["host"],
                "title": "SMB Signing chưa bắt buộc (Message signing enabled but not required)",
                "remediation": "Bật RequireSecuritySignature=1 (GPO: Microsoft network server: Digitally sign communications (always)) để chặn NTLM Relay.",
            })
        elif "Message signing enabled and required" in line:
            cur["smb_signing"] = "REQUIRED"
        if re.search(r"NT LM 0\.12|SMBv1", line):
            cur["smbv1"] = True
            findings.append({
                "id": "SMB-V1-01",
                "severity": "CRITICAL",
                "host": cur["host"],
                "title": "Phát hiện giao thức SMBv1 cũ đang mở (Nguy cơ WannaCry / EternalBlue)",
                "remediation": "Tắt ngay SMBv1: Set-SmbServerConfiguration -EnableSMB1Protocol $false",
            })
    if cur:
        hosts.append(cur)

    for h in hosts:
        if 389 in h["ports"] and 636 not in h["ports"]:
            findings.append({
                "id": "LDAP-CLEARTEXT-01",
                "severity": "HIGH",
                "host": h["host"],
                "title": "Mở cổng LDAP không mã hóa (389/tcp) nhưng chưa bật LDAPS (636/tcp)",
                "remediation": "Cấu hình chứng chỉ TLS cho LDAPS (636) và bật LDAP Signing + Channel Binding.",
            })
        if 3389 in h["ports"]:
            findings.append({
                "id": "RDP-EXPOSED-01",
                "severity": "MEDIUM",
                "host": h["host"],
                "title": "Mở cổng RDP (3389/tcp) trên mạng LAN",
                "remediation": "Bắt buộc NLA (Network Level Authentication), giới hạn IP quản trị bằng Firewall/VPN.",
            })

    md = [
        f"# 🏛️ Kiểm Toán Phòng Thủ SMB / LDAP / RDP Chỉ-Đọc (`{target}` — v7.10.0)",
        f"- **Thời điểm:** `{ts}` | **Chế độ:** `100% Read-Only (0 brute-force, 0 account lockout)`",
        f"- **Máy chủ có dịch vụ Windows/AD/SMB mở:** `{len(hosts)}` | **Tổng phát hiện:** **`{len(findings)}`**",
        "",
        "## 1. Danh sách Máy chủ mở SMB / LDAP / RDP",
    ]
    if hosts:
        md.append("| Máy chủ | Cổng mở | SMB Signing | SMBv1 |")
        md.append("| :--- | :--- | :---: | :---: |")
        for h in hosts:
            md.append(f"| `{h['host']}` | `{','.join(map(str, h['ports']))}` | **{h['smb_signing']}** | `{'YES (NGUY HIỂM)' if h['smbv1'] else 'NO'}` |")
    else:
        md.append("> ✅ Không phát hiện cổng SMB/LDAP/RDP (139, 389, 445, 636, 3389) mở trên mục tiêu.")

    md.append("\n## 2. Chi tiết Phát hiện & Khuyến nghị Hardening")
    if findings:
        md.append("| Mã | Mức độ | Máy chủ | Phát hiện | Khuyến nghị khắc phục |")
        md.append("| :---: | :---: | :--- | :--- | :--- |")
        for fi in findings:
            md.append(f"| `{fi['id']}` | **{fi['severity']}** | `{fi['host']}` | {fi['title']} | {fi['remediation']} |")
    else:
        md.append("> ✅ Không phát hiện lỗi cấu hình SMBv1 / SMB Signing / LDAP rõ nét.")

    md_text = "\n".join(md)
    (out_dir / "16_smb_ad_posture_audit.md").write_text(md_text, encoding="utf-8")
    (out_dir / "16_smb_ad_posture_audit.json").write_text(
        json.dumps({"timestamp": ts, "target": target, "hosts": hosts, "findings": findings}, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return {
        "ok": True,
        "timestamp": ts,
        "target": target,
        "hosts_count": len(hosts),
        "findings_count": len(findings),
        "hosts": hosts,
        "findings": findings,
        "markdown": md_text,
        "report_folder": out_dir.name,
    }


def parse_pingcastle_xml(xml_text: str, out_dir: Path) -> Dict[str, Any]:
    """Parse a read-only PingCastle Active Directory Healthcheck XML report into Markdown/JSON."""
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        root = ET.fromstring(xml_text.strip())
    except Exception as e:
        return {"ok": False, "error": f"XML PingCastle không hợp lệ: {e}"}

    def _txt(tag: str, default: str = "") -> str:
        el = root.find(f".//{tag}")
        return (el.text or "").strip() if el is not None and el.text else default

    domain = _txt("DomainFQDN") or _txt("NetBIOSName") or "ActiveDirectory"
    global_score = int(_txt("GlobalScore", "0") or 0)
    stale_score = int(_txt("StaleObjectsScore", "0") or 0)
    priv_score = int(_txt("PrivilegiedGroupScore", "0") or 0)
    trust_score = int(_txt("TrustsScore", "0") or 0)
    anom_score = int(_txt("AnomaliesScore", "0") or 0)

    rules: List[Dict[str, Any]] = []
    for r in root.findall(".//HealthcheckRiskRule"):
        rid = (r.findtext("RiskId") or "").strip()
        pts = int((r.findtext("Points") or "0").strip() or 0)
        cat = (r.findtext("Category") or "").strip()
        rationale = (r.findtext("Rationale") or "").strip()
        if rid:
            rules.append({"risk_id": rid, "points": pts, "category": cat, "rationale": rationale})
    rules.sort(key=lambda x: x["points"], reverse=True)

    md = [
        f"# 🏰 Báo Cáo Đánh Giá Sức Khỏe Active Directory (PingCastle XML — `{domain}`)",
        f"- **Thời điểm nạp:** `{ts}` | **Điểm Rủi Ro Tổng (0=Tốt nhất, 100=Nguy hiểm):** **`{global_score}/100`**",
        f"- **Phân rã 4 trụ cột:** Stale Objects: `{stale_score}` · Privileged Accounts: `{priv_score}` · Trusts: `{trust_score}` · Anomalies: `{anom_score}`",
        "",
        "## Top Rủi ro Active Directory cần ưu tiên khắc phục",
    ]
    if rules:
        md.append("| Risk ID | Nhóm | Điểm rủi ro | Lý do / Khuyến nghị |")
        md.append("| :--- | :--- | :---: | :--- |")
        for ru in rules[:30]:
            md.append(f"| `{ru['risk_id']}` | `{ru['category']}` | **{ru['points']}** | {ru['rationale'][:160]} |")
    else:
        md.append("> Không có bản ghi `HealthcheckRiskRule` nào trong XML.")

    md_text = "\n".join(md)
    (out_dir / "16_pingcastle_ad_report.md").write_text(md_text, encoding="utf-8")
    (out_dir / "16_pingcastle_ad_report.json").write_text(
        json.dumps(
            {
                "timestamp": ts,
                "domain": domain,
                "scores": {"global": global_score, "stale": stale_score, "privileged": priv_score, "trusts": trust_score, "anomalies": anom_score},
                "rules": rules,
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    return {
        "ok": True,
        "domain": domain,
        "global_score": global_score,
        "rules_count": len(rules),
        "markdown": md_text,
        "report_folder": out_dir.name,
    }

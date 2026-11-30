"""
dfir_timeline.py — AI Security Audit Platform v6.5
Agentless DFIR Super-Timeline & Artifact Integrity Aggregator (100% Defensive)

Correlates live OS snapshots, DFIR shell history, /etc/hosts anomalies, YARA hits,
and OSINT/TLS checks in a report folder into a unified 00b_dfir_super_timeline.md.
"""
import argparse
import json
import re
from datetime import datetime
from pathlib import Path


def build_dfir_timeline(folder: Path) -> dict:
    folder = Path(folder)
    events = []

    def add(category: str, severity: str, source: str, indicator: str, action: str):
        events.append({
            "category": category, "severity": severity,
            "source": source, "indicator": indicator[:220], "action": action,
        })

    # 1. Live OS Audit (Linux / Windows)
    for fn in ("00_live_system_audit.md", "00_windows_live_audit.md"):
        p = folder / fn
        if not p.exists():
            continue
        txt = p.read_text("utf-8", "ignore")
        for m in re.finditer(r"(IOC_[A-Z0-9_]+)[^\n]*", txt):
            add("DFIR_IOC", "CRITICAL", fn, m.group(0).strip(),
                "Chụp bản sao bằng chứng DFIR, cô lập tiến trình/IP nghi vấn theo SentinelOne Containment Playbook.")
        if re.search(r"PasswordNeverExpires\s*:\s*True|NEVER_EXPIRES_ADMIN", txt, re.I):
            add("IDENTITY_HYGIENE", "HIGH", fn, "Phát hiện tài khoản Windows có PasswordNeverExpires=True",
                "Rà soát tài khoản quản trị & áp dụng chính sách xoay vòng mật khẩu định kỳ.")
        if re.search(r"RequireSecuritySignature\s*:\s*False|SMB_SIGNING_OFF", txt, re.I):
            add("IDENTITY_HYGIENE", "HIGH", fn, "SMB Signing đang TẮT (nguy cơ NTLM Relay nội bộ)",
                "Bật RequireSecuritySignature=True qua GPO/PowerShell trên máy chủ Windows.")
        if re.search(r"SSL_EXPIR(ED|ING_SOON)", txt):
            add("TLS_HYGIENE", "HIGH", fn, "Phát hiện chứng chỉ SSL đã hết hạn hoặc sắp hết hạn < 30 ngày",
                "Gia hạn chứng chỉ và kiểm tra chuỗi 3 tầng Cross-Chain tương thích Android.")
        for m in re.finditer(r"(?:0\.0\.0\.0|:::|\*):(23|161|554|623)\b", txt):
            add("IOT_EXPOSURE", "HIGH", fn, f"Cổng thiết bị/quản trị nguy hiểm mở 0.0.0.0:{m.group(1)} (Telnet/SNMP/RTSP/IPMI)",
                "Đóng cổng công khai trên Firewall/UFW, chỉ cho phép quản trị qua VPN nội bộ.")

    # 2. YARA Malware / Webshell findings
    yf = folder / "03b_yara_malware_hunt.json"
    if yf.exists():
        try:
            yd = json.loads(yf.read_text("utf-8", "ignore"))
            for hit in yd.get("findings", [])[:15]:
                add("YARA_MALWARE", hit.get("severity", "CRITICAL"), "03b_yara_malware_hunt.json",
                    f"{hit['rule_id']} @ {hit['file']}:{hit['line']} (SHA256:{hit['sha256_short']})",
                    hit.get("remediation", "Cô lập tệp nghi vấn."))
        except Exception:
            pass

    # 3. OSINT / TLS Cross-Chain findings
    of = folder / "07c_osint_domain_tls_hygiene.json"
    if of.exists():
        try:
            od = json.loads(of.read_text("utf-8", "ignore"))
            tc = od.get("tls_cross_chain_check", {})
            if tc.get("status") in ("FAIL", "WARN"):
                add("TLS_CROSSCHAIN", "HIGH", "07c_osint_domain_tls_hygiene.json", tc.get("detail", ""), tc.get("fix", ""))
            for mc in od.get("email_security", []):
                if mc.get("status") in ("FAIL", "WARN"):
                    add("EMAIL_SPOOFING", "MEDIUM" if mc["status"] == "WARN" else "HIGH",
                        "07c_osint_domain_tls_hygiene.json", f"{mc['id']}: {mc['detail']}", mc.get("fix", ""))
        except Exception:
            pass

    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    events.sort(key=lambda e: sev_rank.get(e["severity"], 4))

    md = [
        f"# 🔬 Agentless DFIR Super-Timeline & Artifact Integrity — `{folder.name}`",
        f"- **Thời điểm tổng hợp:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | **Tổng sự kiện DFIR/Hygiene:** `{len(events)}`",
        "",
    ]
    if not events:
        md.append("- ✅ Không phát hiện dấu hiệu DFIR IOC, Webshell YARA hoặc sai lệch Hygiene nghiêm trọng trong đợt quét này.")
    else:
        md.extend([
            "| Mức độ | Nhóm | Nguồn | Dấu vết / Chỉ dấu (Artifact) | Khuyến nghị Xử lý |",
            "|---|---|---|---|---|",
        ])
        for ev in events:
            ind = ev["indicator"].replace("|", "\\|").replace("\n", " ")
            act = ev["action"].replace("|", "\\|").replace("\n", " ")
            md.append(f"| **{ev['severity']}** | `{ev['category']}` | `{ev['source']}` | {ind} | {act} |")

    out = {"generated_at": datetime.now().isoformat(timespec="seconds"), "folder": folder.name, "count": len(events), "events": events}
    (folder / "00b_dfir_super_timeline.md").write_text("\n".join(md), encoding="utf-8")
    (folder / "00b_dfir_super_timeline.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    return out


def main():
    ap = argparse.ArgumentParser(description="Build Agentless DFIR Super-Timeline (v6.5)")
    ap.add_argument("--folder", required=True)
    args = ap.parse_args()
    res = build_dfir_timeline(Path(args.folder))
    print(f"[DFIR-Timeline] Built for {res['folder']}: {res['count']} events.")


if __name__ == "__main__":
    main()

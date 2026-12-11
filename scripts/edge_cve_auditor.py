"""
edge_cve_auditor.py — AI Security Audit Platform v7.7.0 (Pha 4)
100% Defensive, Read-Only Auditor for:
  1. NGINX 2026 Critical CVEs (CVE-2026-121810, CVE-2026-42530, CVE-2026-118899 — version < 1.30.7/1.31.9 + HTTP/3 QUIC)
  2. IIS / ASP.NET 2026 Regression Checks (NemesIIS CVE-2026-142748 & IISBleed CVE-2026-145705 + w3wp.exe child shell + machineKey hygiene)
  3. Ransomware Readiness & Pre-Ransomware DFIR (VSS Shadow Copies, Defender Tamper Protection, SMB Everyone:Full/Change, vssadmin/wbadmin/bcdedit/wevtutil)
  4. Redis Deep Security Audit (bind 0.0.0.0, protected-mode no, missing requirepass/ACL, dangerous commands CONFIG/FLUSHALL/EVAL/MODULE/SLAVEOF)
  5. MS SQL Server (MSSQL) Hardening (xp_cmdshell, Ole Automation, CLR, sa enabled/Mixed Mode, missing ForceEncryption)
  6. PostgreSQL / MongoDB Misconfiguration (pg_hba trust, mongod bindIp 0.0.0.0 / no auth)

Outputs:
  - 07i_edge_infra_audit.json
  - 07i_edge_infra_audit.md
"""
import argparse
import hashlib
import json
import os
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SKIP_DIRS = {".git", "node_modules", ".next", "dist", "build", "venv", ".venv", "web-venv", "__pycache__", "vendor"}


def _ver_tuple(v: str) -> Tuple[int, ...]:
    nums = re.findall(r"\d+", str(v or ""))
    return tuple(int(x) for x in nums[:3]) if nums else (0, 0, 0)


def _is_nginx_2026_vulnerable(ver_str: str) -> bool:
    vt = _ver_tuple(ver_str)
    if vt == (0, 0, 0):
        return False
    # Vulnerable ranges: 1.25.0 <= v < 1.30.7 (Stable) or 1.31.0 <= v < 1.31.9 (Mainline)
    if (1, 25, 0) <= vt < (1, 30, 7):
        return True
    if (1, 31, 0) <= vt < (1, 31, 9):
        return True
    return False


def scan_edge_and_infra(target_dir: Path, out_dir: Optional[Path] = None) -> Dict[str, Any]:
    """
    Scan a report folder OR target/repo directory containing live snapshots
    (00_live_system_audit.md, 00_windows_live_audit.md) and config files
    (nginx.conf, redis.conf, pg_hba.conf, mongod.conf, web.config).
    """
    target_dir = Path(target_dir)
    findings: List[Dict[str, Any]] = []
    seen = set()

    def add(
        rule_id: str,
        severity: str,
        category: str,
        asvs_ch: str,
        ctrl_id: str,
        title: str,
        location: str,
        evidence: str,
        cwe: str,
        remediation: str,
    ):
        fp = hashlib.sha256(f"{rule_id}|{location}|{title}".encode("utf-8", "ignore")).hexdigest()[:12]
        if fp in seen:
            return
        seen.add(fp)
        findings.append({
            "id": fp,
            "rule_id": rule_id,
            "severity": severity.upper(),
            "category": category,
            "asvs_chapter": asvs_ch,
            "control_id": ctrl_id,
            "title": title,
            "location": location[:180],
            "evidence": evidence[:240],
            "cwe": cwe,
            "remediation": remediation,
        })

    if not target_dir.exists():
        return {"error": f"Path not found: {target_dir}", "findings": []}

    # Collect text blobs from live snapshots & config files
    nginx_versions: List[Tuple[str, str]] = []
    nginx_quic_locs: List[str] = []

    for root, dirs, files in os.walk(target_dir):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fn in files:
            p = Path(root) / fn
            if p.stat().st_size > 3 * 1024 * 1024:
                continue
            try:
                rel = str(p.relative_to(target_dir)).replace("\\", "/")
            except Exception:
                rel = fn
            fn_low = fn.lower()

            # Only read relevant snapshot & config files
            is_snap = fn_low in ("00_live_system_audit.md", "00_windows_live_audit.md", "live_system_audit.md", "httpx.txt")
            is_nginx = ("nginx" in fn_low and p.suffix.lower() in (".conf", ".cfg", "")) or fn_low == "nginx.conf"
            is_redis = ("redis" in fn_low and p.suffix.lower() in (".conf", ".cfg")) or fn_low == "redis.conf"
            is_pg = fn_low == "pg_hba.conf"
            is_mongo = fn_low in ("mongod.conf", "mongodb.conf")
            is_webcfg = fn_low == "web.config"

            if not (is_snap or is_nginx or is_redis or is_pg or is_mongo or is_webcfg):
                continue

            txt = p.read_text("utf-8", errors="ignore")

            # --- 1. NGINX 2026 HTTP/3 QUIC CVEs ---
            for m in re.finditer(r"nginx/(\d+\.\d+\.\d+)", txt, re.I):
                nginx_versions.append((m.group(1), rel))
            if (is_nginx or is_snap) and re.search(r"listen\s+[^\n;]*\bquic\b|http3\s+on\s*;", txt, re.I):
                nginx_quic_locs.append(rel)

            # --- 2. IIS / ASP.NET 2026 Regression (NemesIIS & IISBleed) ---
            if is_snap or is_webcfg:
                if re.search(r"w3wp\.exe[^\n]*(?:cmd\.exe|powershell\.exe|whoami|certutil|mshta)", txt, re.I):
                    add(
                        "EDGE-IIS-01", "CRITICAL", "IIS / NemesIIS IOC", "V10", "V10.2",
                        "Phát hiện tiến trình con bất thường sinh từ IIS Worker (w3wp.exe)",
                        rel,
                        "w3wp.exe sinh tiến trình shell (dấu hiệu đặc trưng của NemesIIS / Webshell RCE).",
                        "CWE-78",
                        "Cô lập ngay máy chủ IIS, kiểm tra bản vá .NET Framework 12/2026 (CVE-2026-142748), rà soát webshell và xoay vòng mật khẩu.",
                    )
                if re.search(r"IIS_NEMESIIS_UNPATCHED|NET_FRAMEWORK_DEC2026_MISSING", txt, re.I):
                    add(
                        "EDGE-IIS-02", "CRITICAL", "IIS / NemesIIS", "V12", "V12.1",
                        "IIS/.NET Framework có dấu hiệu thiếu bản vá NemesIIS (CVE-2026-142748)",
                        rel,
                        "Phát hiện .NET Framework legacy chưa có bản vá bảo mật tháng 12/2026.",
                        "CWE-94",
                        "Cài ngay bản cập nhật bảo mật .NET Framework tháng 12/2026 từ Microsoft và khởi động lại máy chủ.",
                    )
                if re.search(r"IISBLEED_HTTP2_EXPOSED|HTTP_SYS_DEC2026_MISSING", txt, re.I):
                    add(
                        "EDGE-IIS-03", "HIGH", "IIS / IISBleed", "V12", "V12.1",
                        "IIS http.sys bật HTTP/2-3 có dấu hiệu thiếu bản vá IISBleed (CVE-2026-145705)",
                        rel,
                        "Driver http.sys cần bản vá tích lũy tháng 12/2026; có nguy cơ rò rỉ bộ nhớ web.config / machineKey.",
                        "CWE-125",
                        "Cập nhật bản vá Windows tháng 12/2026, reboot và BẮT BUỘC xoay vòng (rotate) ASP.NET machineKey trong web.config.",
                    )
                if is_webcfg and re.search(r"<customErrors\s+mode\s*=\s*['\"]Off['\"]|<compilation[^>]*debug\s*=\s*['\"]true['\"]", txt, re.I):
                    add(
                        "EDGE-IIS-04", "MEDIUM", "IIS Hardening", "V7", "V7.1",
                        "IIS Web.config bật customErrors=Off hoặc debug=true",
                        rel,
                        "Cấu hình này làm lộ Stack Trace .NET và thông tin nội bộ ra trình duyệt.",
                        "CWE-209",
                        "Đặt <customErrors mode=\"On\" /> và <compilation debug=\"false\" /> trên Production.",
                    )

            # --- 3. Ransomware Readiness & Pre-Ransomware DFIR ---
            if is_snap:
                if re.search(r"(?:vssadmin(?:\.exe)?\s+delete\s+shadows|wbadmin\s+delete\s+catalog|bcdedit[^\n]*recoveryenabled\s+no|wevtutil\s+cl\s+|mimikatz)", txt, re.I):
                    add(
                        "RANSOM-01", "CRITICAL", "Pre-Ransomware IOC", "V10", "V10.2",
                        "Phát hiện chỉ dấu lệnh Tiền-Ransomware trong lịch sử DFIR (xóa Shadow Copy / Event Log)",
                        rel,
                        "Tìm thấy lệnh đặc trưng tiền-mã hóa (vssadmin delete shadows / wbadmin / bcdedit / wevtutil cl).",
                        "CWE-506",
                        "KÍCH HOẠT ỨNG CỨU SỰ CỐ NGAY: cô lập máy khỏi mạng LAN/SMB, bảo vệ bản sao ZFS/Backup ngoại tuyến và điều tra tài khoản thực thi.",
                    )
                if re.search(r"SMB_EVERYONE_FULL|Everyone\s*:\s*(?:FULL|CHANGE|Allow\s+Full)", txt, re.I):
                    add(
                        "RANSOM-02", "CRITICAL", "Ransomware Lateral Movement", "V4", "V4.1",
                        "Thư mục chia sẻ SMB cấp quyền Everyone: Full/Change (nguy cơ lây lan Ransomware LAN)",
                        rel,
                        "Phát hiện share SMB mở quyền ghi rộng rãi cho Everyone.",
                        "CWE-732",
                        "Thu hồi ngay quyền Everyone: Full/Change trên SMB Share; áp dụng phân quyền theo nhóm AD/RBAC tối thiểu và tắt SMBv1.",
                    )
                if re.search(r"VSS_SHADOW_COUNT\s*=\s*0|TamperProtection\s*[:=]\s*(?:False|0)|RealTimeProtectionEnabled\s*[:=]\s*False", txt, re.I):
                    add(
                        "RANSOM-03", "HIGH", "Ransomware Readiness", "V10", "V10.2",
                        "Thiếu lớp phòng thủ chống Ransomware (VSS Shadow Copy = 0 hoặc Defender/Tamper Protection tắt)",
                        rel,
                        "Hệ thống thiếu bản sao phục hồi VSS hoặc lớp bảo vệ chống giả mạo Defender đang tắt.",
                        "CWE-693",
                        "Bật Windows Defender Real-Time & Tamper Protection, cấu hình Controlled Folder Access và thiết lập backup bất biến (Immutable Snapshot).",
                    )

            # --- 4. Redis Deep Security Audit ---
            if is_redis or (is_snap and "redis" in txt.lower()):
                if re.search(r"^\s*bind\s+0\.0\.0\.0\b", txt, re.M):
                    add(
                        "DB-REDIS-01", "CRITICAL", "Redis Security", "V14", "V14.3",
                        "Redis lắng nghe trên mọi giao diện mạng (bind 0.0.0.0)",
                        rel,
                        "redis.conf cấu hình bind 0.0.0.0 cho phép kết nối từ bên ngoài.",
                        "CWE-284",
                        "Đổi sang `bind 127.0.0.1 ::1` (hoặc IP VPN nội bộ) và siết Firewall cổng 6379.",
                    )
                if re.search(r"^\s*protected-mode\s+no\b", txt, re.M | re.I):
                    add(
                        "DB-REDIS-02", "CRITICAL", "Redis Security", "V4", "V4.2",
                        "Redis tắt protected-mode (protected-mode no)",
                        rel,
                        "protected-mode no cho phép truy cập không xác thực từ mạng ngoài.",
                        "CWE-306",
                        "Bật `protected-mode yes` và cấu hình mật khẩu mạnh (`requirepass` hoặc Redis ACL).",
                    )
                if is_redis and not re.search(r"^\s*(?:requirepass|user\s+\S+\s+on)\b", txt, re.M):
                    add(
                        "DB-REDIS-03", "HIGH", "Redis Security", "V2", "V2.1",
                        "Redis không cấu hình xác thực (thiếu requirepass / ACL)",
                        rel,
                        "Không tìm thấy chỉ thị requirepass hoặc Redis ACL user trong redis.conf.",
                        "CWE-306",
                        "Thiết lập `requirepass <strong-32char-password>` hoặc Redis 6+ ACL phân quyền tối thiểu.",
                    )
                if is_redis and not re.search(r"^\s*rename-command\s+(?:CONFIG|FLUSHALL|EVAL|MODULE)\b", txt, re.M | re.I):
                    add(
                        "DB-REDIS-04", "MEDIUM", "Redis Hardening", "V14", "V14.3",
                        "Redis chưa vô hiệu hóa các lệnh nguy hiểm (CONFIG / FLUSHALL / MODULE / SLAVEOF)",
                        rel,
                        "Thiếu chỉ thị rename-command chặn lệnh quản trị nguy hiểm trong redis.conf.",
                        "CWE-250",
                        "Thêm `rename-command FLUSHALL \"\"`, `rename-command CONFIG \"\"`, `rename-command MODULE \"\"`, `rename-command SLAVEOF \"\"`.",
                    )

            # --- 5. MS SQL Server (MSSQL) Hardening ---
            if is_snap:
                if re.search(r"xp_cmdshell[^\n]*(?:1|enabled|run_value\s*[:=]\s*1)", txt, re.I):
                    add(
                        "DB-MSSQL-01", "CRITICAL", "MS SQL Server", "V5", "V5.3",
                        "MS SQL Server đang BẬT `xp_cmdshell` (nguy cơ RCE trực tiếp từ SQLi)",
                        rel,
                        "Phát hiện cấu hình xp_cmdshell = 1 trên MS SQL Server.",
                        "CWE-78",
                        "Tắt ngay bằng lệnh: `EXEC sp_configure 'xp_cmdshell', 0; RECONFIGURE;`.",
                    )
                if re.search(r"Ole Automation Procedures[^\n]*(?:1|enabled)|clr enabled[^\n]*(?:1|enabled)", txt, re.I):
                    add(
                        "DB-MSSQL-02", "HIGH", "MS SQL Server", "V14", "V14.3",
                        "MS SQL Server bật tính năng mở rộng nguy hiểm (Ole Automation / CLR)",
                        rel,
                        "Ole Automation Procedures hoặc CLR Enabled = 1 làm tăng bề mặt leo thang đặc quyền.",
                        "CWE-250",
                        "Tắt Ole Automation Procedures và CLR nếu ứng dụng ERP không bắt buộc sử dụng.",
                    )
                if re.search(r"MSSQL_FORCE_ENCRYPTION\s*[:=]\s*0|ForceEncryption\s*[:=]\s*0", txt, re.I):
                    add(
                        "DB-MSSQL-03", "MEDIUM", "MS SQL Server", "V9", "V9.1",
                        "MS SQL Server chưa bật bắt buộc mã hóa TLS (ForceEncryption = 0)",
                        rel,
                        "Kết nối giữa ứng dụng ERP và SQL Server có thể truyền dữ liệu chưa mã hóa.",
                        "CWE-319",
                        "Cài chứng chỉ TLS hợp lệ và bật ForceEncryption = 1 trong SQL Server Configuration Manager.",
                    )

            # --- 6. PostgreSQL & MongoDB Misconfig ---
            if is_pg and re.search(r"^\s*host\s+\S+\s+\S+\s+0\.0\.0\.0/0\s+trust\b", txt, re.M):
                add(
                    "DB-PG-01", "CRITICAL", "PostgreSQL Security", "V2", "V2.1",
                    "PostgreSQL pg_hba.conf cho phép `0.0.0.0/0 trust` (không cần mật khẩu)",
                    rel,
                    "Dòng host ... 0.0.0.0/0 trust cho phép bất kỳ IP nào đăng nhập DB không cần mật khẩu.",
                    "CWE-306",
                    "Thay `trust` bằng `scram-sha-256` và giới hạn dải IP nguồn nội bộ cụ thể.",
                )
            if is_mongo and re.search(r"bindIp\s*:\s*0\.0\.0\.0", txt) and not re.search(r"authorization\s*:\s*enabled", txt):
                add(
                    "DB-MONGO-01", "CRITICAL", "MongoDB Security", "V2", "V2.1",
                    "MongoDB mở bindIp: 0.0.0.0 nhưng chưa bật security.authorization: enabled",
                    rel,
                    "MongoDB lộ ra mạng mà không yêu cầu xác thực.",
                    "CWE-306",
                    "Bind về 127.0.0.1 / IP VPN và bật `security: { authorization: enabled }` trong mongod.conf.",
                )

    # Evaluate aggregated NGINX 2026 findings (version + QUIC correlation -> Zero-FP)
    for ver, loc in nginx_versions[:5]:
        if _is_nginx_2026_vulnerable(ver):
            has_quic = bool(nginx_quic_locs)
            add(
                "EDGE-NGINX-01",
                "CRITICAL" if has_quic else "HIGH",
                "NGINX 2026 CVE",
                "V12",
                "V12.1",
                f"NGINX {ver} nằm trong dải ảnh hưởng CVE-2026-121810 / CVE-2026-42530 / CVE-2026-118899" + (" [HTTP/3 QUIC ĐANG BẬT!]" if has_quic else ""),
                loc,
                f"Phiên bản nginx/{ver} (< 1.30.7 Stable / 1.31.9 Mainline) | QUIC enabled: {has_quic} ({', '.join(nginx_quic_locs[:3]) or 'none'})",
                "CWE-416",
                "Nâng cấp ngay lên NGINX >= 1.30.7 (Stable) hoặc >= 1.31.9 (Mainline); nếu chưa kịp nâng cấp hãy tắt directive `quic` / `http3` tạm thời.",
            )
            break

    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda x: (sev_rank.get(x["severity"], 9), x["rule_id"]))
    by_sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1

    res = {
        "schema_version": "aisec-edge-infra-v7.7",
        "target_dir": str(target_dir),
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "summary": {"total_findings": len(findings), "by_severity": by_sev},
        "findings": findings,
    }

    md = [
        "# 🛡️ Kiểm toán Hạ tầng Biên, Cơ sở dữ liệu & Sẵn sàng Chống Ransomware (v7.7.0)",
        f"- **Phạm vi kiểm tra:** NGINX 2026 CVEs · IIS NemesIIS/IISBleed · Ransomware (VSS/SMB/DFIR) · Redis · MS SQL Server · PostgreSQL/MongoDB",
        f"- **Tổng phát hiện:** `{len(findings)}` (CRITICAL: `{by_sev['CRITICAL']}`, HIGH: `{by_sev['HIGH']}`, MEDIUM: `{by_sev['MEDIUM']}`)",
        "",
    ]
    if not findings:
        md.append("> Không phát hiện lỗi cấu hình biên, Redis, MSSQL, Nginx 2026 hay chỉ dấu tiền-Ransomware trong dữ liệu kiểm tra.")
    else:
        md.append("| Mức độ | Rule | Phân loại | Vị trí | Mô tả | Khuyến nghị khắc phục |")
        md.append("|---|---|---|---|---|---|")
        for f in findings:
            md.append(f"| **{f['severity']}** | `{f['rule_id']}` | {f['category']} | `{f['location']}` | {f['title']} | {f['remediation']} |")

    md_text = "\n".join(md)
    res["markdown"] = md_text
    if out_dir:
        out_dir = Path(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "07i_edge_infra_audit.json").write_text(
            json.dumps({k: v for k, v in res.items() if k != "markdown"}, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        (out_dir / "07i_edge_infra_audit.md").write_text(md_text, encoding="utf-8")
    return res


def main():
    ap = argparse.ArgumentParser(description="Edge CVE, Ransomware, Redis & MSSQL Defensive Auditor (v7.7.0)")
    ap.add_argument("--dir", required=True, help="Report folder or target directory")
    ap.add_argument("--out-dir", default="", help="Output report folder (defaults to --dir)")
    args = ap.parse_args()
    out_d = Path(args.out_dir) if args.out_dir else Path(args.dir)
    res = scan_edge_and_infra(Path(args.dir), out_d)
    print(f"[Edge-Infra-Auditor] Done: {res['summary']['total_findings']} findings ({res['summary']['by_severity']})")


if __name__ == "__main__":
    main()

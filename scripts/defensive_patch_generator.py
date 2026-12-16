"""
defensive_patch_generator.py — AI Security Audit Platform v7.13.0
1-Click Defensive Patch & Unified Diff Generator (inspired by Strix's Auto-Remediation workflow).
Reads verified findings from any 2810 report folder (Web X-Ray, CIS Linux, Nginx, Edge/Infra)
and outputs clean, reviewable defensive hardening patches + `.diff` file (100% defensive).
"""
import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List


def generate_defensive_patches(report_dir: Path) -> Dict[str, Any]:
    """Inspect verified artifacts in `report_dir` and synthesize ready-to-apply defensive patches."""
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    patches: List[Dict[str, Any]] = []

    # 1. From Web X-Ray report (18_web_xray_report.json)
    xray_f = report_dir / "18_web_xray_report.json"
    if xray_f.exists():
        try:
            xd = json.loads(xray_f.read_text(encoding="utf-8", errors="replace"))
            missing = xd.get("missing_headers") or []
            if missing or xd.get("cookie_issues"):
                lines = [
                    "# Drop into /etc/nginx/snippets/security-headers-hardened.conf",
                    "server_tokens off;",
                ]
                header_map = {
                    "strict-transport-security": 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
                    "content-security-policy": 'add_header Content-Security-Policy "default-src \'self\'; frame-ancestors \'self\'; object-src \'none\'" always;',
                    "x-frame-options": 'add_header X-Frame-Options "SAMEORIGIN" always;',
                    "x-content-type-options": 'add_header X-Content-Type-Options "nosniff" always;',
                    "referrer-policy": 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
                    "permissions-policy": 'add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;',
                    "cross-origin-opener-policy": 'add_header Cross-Origin-Opener-Policy "same-origin" always;',
                }
                for h in missing:
                    if h in header_map:
                        lines.append(header_map[h])
                if xd.get("cookie_issues"):
                    lines.append("proxy_cookie_flags ~ secure httponly samesite=lax;")
                patches.append({
                    "id": "PATCH-NGINX-HEADERS",
                    "target_file": "/etc/nginx/snippets/security-headers-hardened.conf",
                    "title": f"Bổ sung {len(missing)} Security Headers & Cookie Flags còn thiếu cho {xd.get('host', 'target')}",
                    "diff": "\n".join(f"+ {l}" for l in lines),
                })
            if not xd.get("has_security_txt"):
                patches.append({
                    "id": "PATCH-SECURITY-TXT",
                    "target_file": "/var/www/html/.well-known/security.txt",
                    "title": "Bổ sung chuẩn RFC 9116 /.well-known/security.txt",
                    "diff": (
                        "+ Contact: mailto:security@acefoods.vn\n"
                        "+ Preferred-Languages: vi, en\n"
                        "+ Expires: 2027-12-31T23:59:00.000Z"
                    ),
                })
            dns = xd.get("dns") or {}
            if not dns.get("caa"):
                patches.append({
                    "id": "PATCH-DNS-CAA",
                    "target_file": f"DNS Zone ({xd.get('host', 'domain')})",
                    "title": "Thêm bản ghi DNS CAA giới hạn nhà cấp chứng chỉ SSL hợp lệ",
                    "diff": (
                        '+ @  IN CAA 0 issue "globalsign.com"\n'
                        '+ @  IN CAA 0 issue "letsencrypt.org"\n'
                        '+ @  IN CAA 0 iodef "mailto:security@acefoods.vn"'
                    ),
                })
        except Exception:
            pass

    # 2. From Live System Audit (00_live_system_audit.md)
    live_f = report_dir / "00_live_system_audit.md"
    if live_f.exists():
        txt = live_f.read_text(encoding="utf-8", errors="replace")
        if "PasswordAuthentication yes" in txt:
            patches.append({
                "id": "PATCH-SSH-KEY-ONLY",
                "target_file": "/etc/ssh/sshd_config.d/99-hardening.conf",
                "title": "Tắt đăng nhập SSH bằng mật khẩu (CIS-LNX-03)",
                "diff": (
                    "+ PasswordAuthentication no\n"
                    "+ KbdInteractiveAuthentication no\n"
                    "+ PermitRootLogin prohibit-password\n"
                    "+ MaxAuthTries 3"
                ),
            })
        if "CẦN REBOOT (YES)" in txt:
            patches.append({
                "id": "PATCH-KERNEL-REBOOT",
                "target_file": "Maintenance Window Runbook",
                "title": "Cập nhật gói bảo mật & Reboot luân phiên áp dụng Kernel mới (CIS-LNX-06)",
                "diff": "+ sudo apt update && sudo apt upgrade -y && sudo nginx -t && sudo reboot",
            })

    # 3. From SMB / AD Posture (16_smb_ad_posture_audit.json)
    smb_f = report_dir / "16_smb_ad_posture_audit.json"
    if smb_f.exists():
        try:
            sd = json.loads(smb_f.read_text(encoding="utf-8", errors="replace"))
            for fi in sd.get("findings") or []:
                if fi.get("id") in ("SMB-SIGN-01", "SMB-V1-01"):
                    patches.append({
                        "id": f"PATCH-{fi['id']}",
                        "target_file": f"Windows PowerShell ({fi.get('host', 'host')})",
                        "title": fi.get("title", ""),
                        "diff": "+ Set-SmbServerConfiguration -EnableSMB1Protocol $false -RequireSecuritySignature $true -Force",
                    })
        except Exception:
            pass

    md = [
        f"# 🩹 Bộ Bản Vá Phòng Thủ Tự Động (Defensive Patch Diff — `{report_dir.name}` · v7.13.0)",
        f"- **Thời điểm tạo:** `{ts}` | **Tổng số bản vá đề xuất:** **`{len(patches)}`**",
        "- *Mọi bản vá đều ở dạng chỉ-đề-xuất (Human-in-the-Loop): kiểm tra kỹ trước khi áp dụng lên Production.*",
        "",
    ]
    raw_diffs: List[str] = []
    if patches:
        for p in patches:
            md.append(f"## `{p['id']}` — {p['title']}")
            md.append(f"- **Tệp / Vị trí đích:** `{p['target_file']}`")
            md.append(f"```diff\n{p['diff']}\n```\n")
            raw_diffs.append(f"# {p['id']} -> {p['target_file']}\n{p['diff']}\n")
    else:
        md.append("> ✅ Không phát hiện hạng mục nào cần sinh bản vá tự động trong thư mục báo cáo này.")

    md_text = "\n".join(md)
    (report_dir / "19_defensive_patch_bundle.md").write_text(md_text, encoding="utf-8")
    (report_dir / "19_defensive_patch_bundle.diff").write_text("\n".join(raw_diffs), encoding="utf-8")
    return {
        "ok": True,
        "timestamp": ts,
        "report_folder": report_dir.name,
        "patches_count": len(patches),
        "patches": patches,
        "markdown": md_text,
    }

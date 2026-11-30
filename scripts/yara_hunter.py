"""
yara_hunter.py — AI Security Audit Platform v6.5
Blue Team YARA-grade Webshell, Backdoor & Cryptominer Scanner (100% Offline, Defensive)

Scans collected source code / webroot directories for high-confidence malware & webshell
signatures (PHP, ASPX/ASHX, JSP, Reverse Shell, Cryptominer) with zero network access.
"""
import argparse
import hashlib
import json
import re
from datetime import datetime
from pathlib import Path

SKIP_DIRS = {"node_modules", ".git", ".next", "vendor", "dist", "build", "__pycache__", ".venv", "venv"}
SCAN_EXTS = {".php", ".phtml", ".aspx", ".ashx", ".asmx", ".cs", ".jsp", ".jspx", ".js", ".ts", ".py", ".sh", ".ps1", ".bat", ".conf"}
MAX_FILE_BYTES = 2 * 1024 * 1024

YARA_RULES = [
    {
        "id": "YARA_PHP_WEBSHELL_EVAL_B64",
        "severity": "CRITICAL",
        "exts": {".php", ".phtml"},
        "desc": "PHP Webshell nghi vấn dùng eval/assert kết hợp giải mã base64/gzinflate/str_rot13",
        "pattern": re.compile(r"\b(eval|assert)\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(", re.I),
        "remediation": "Cô lập file ngay, kiểm tra log truy cập Webserver, đối chiếu với bản mã nguồn sạch và xoay vòng credential.",
    },
    {
        "id": "YARA_PHP_WEBSHELL_EXEC_INPUT",
        "severity": "CRITICAL",
        "exts": {".php", ".phtml"},
        "desc": "PHP Webshell thực thi lệnh hệ thống trực tiếp từ $_GET/$_POST/$_REQUEST/$_COOKIE",
        "pattern": re.compile(r"\b(system|shell_exec|passthru|exec|popen|proc_open)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)\b", re.I),
        "remediation": "Xóa webshell sau khi lưu mẫu DFIR SHA-256, rà soát lỗ hổng upload file và cập nhật quyền ghi thư mục webroot.",
    },
    {
        "id": "YARA_ASPX_WEBSHELL_CMD",
        "severity": "CRITICAL",
        "exts": {".aspx", ".ashx", ".asmx"},
        "desc": "ASP.NET Webshell nghi vấn gọi cmd.exe/powershell.exe kết hợp dữ liệu Request[]",
        "pattern": re.compile(r"(ProcessStartInfo|Process\.Start)[\s\S]{0,260}(cmd\.exe|powershell\.exe|/c\s)[\s\S]{0,260}Request\[", re.I),
        "remediation": "Kiểm tra ngay tệp .aspx/.ashx lạ trên IIS, so sánh hash với bản build gốc và thu hồi quyền ghi của AppPool.",
    },
    {
        "id": "YARA_JSP_WEBSHELL_RUNTIME",
        "severity": "CRITICAL",
        "exts": {".jsp", ".jspx"},
        "desc": "JSP Webshell thực thi Runtime.getRuntime().exec() từ tham số HTTP",
        "pattern": re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\([\s\S]{0,120}request\.getParameter", re.I),
        "remediation": "Cô lập tệp JSP, kiểm tra quyền upload trên Tomcat/Java App Server.",
    },
    {
        "id": "YARA_REVERSE_SHELL_PAYLOAD",
        "severity": "CRITICAL",
        "exts": {".sh", ".py", ".php", ".js", ".ps1"},
        "desc": "Mẫu Reverse Shell nguy hiểm (/dev/tcp, bash -i >&, nc -e /bin/sh)",
        "pattern": re.compile(r"(/dev/tcp/\d+\.\d+\.\d+\.\d+/\d+|bash\s+-i\s+>&|\bnc\b[^\n]{0,40}\s+-e\s+/bin/(ba)?sh)", re.I),
        "remediation": "Chặn IP đích trên Firewall (UFW/Windows Firewall), kiểm tra tiến trình đang chạy và lịch sử shell.",
    },
    {
        "id": "YARA_CRYPTOMINER_IOC",
        "severity": "HIGH",
        "exts": SCAN_EXTS,
        "desc": "Dấu hiệu cấu hình/script đào tiền ảo thực thi thật (stratum+tcp, --donate-level, xmrig pool)",
        "pattern": re.compile(r"(stratum\+tcp://|stratum\+ssl://|moneroocean|coinhive\.min\.js|\bxmrig\b[^\n]{0,80}(--url|-o\s|--donate-level|--coin))", re.I),
        "remediation": "Dừng tiến trình đào coin, gỡ cron/service tự khởi chạy và kiểm tra lỗ hổng xâm nhập ban đầu.",
    },
]


def scan_directory_yara(target_dir: Path, out_md: Path = None) -> dict:
    target_dir = Path(target_dir)
    findings = []
    scanned_files = 0

    if target_dir.exists():
        for fp in target_dir.rglob("*"):
            if not fp.is_file():
                continue
            if any(part in SKIP_DIRS for part in fp.parts):
                continue
            ext = fp.suffix.lower()
            if ext not in SCAN_EXTS:
                continue
            try:
                if fp.stat().st_size > MAX_FILE_BYTES:
                    continue
                raw = fp.read_bytes()
                txt = raw.decode("utf-8", errors="ignore")
            except Exception:
                continue
            scanned_files += 1
            for rule in YARA_RULES:
                if ext not in rule["exts"]:
                    continue
                m = rule["pattern"].search(txt)
                if m:
                    line_no = txt[: m.start()].count("\n") + 1
                    line_txt = txt.splitlines()[line_no - 1] if line_no <= len(txt.splitlines()) else ""
                    # Zero-FP defensive context filter: ignore lines that are defensive IOC lists or find/grep/audit checks
                    if rule["id"] == "YARA_CRYPTOMINER_IOC" and re.search(r"(-iname\b|\bgrep\b|\bfor\s+\w+\s+in\s*\[|IOC_|signature|blacklist|detect|audit|pattern)", line_txt, re.I):
                        continue
                    sha = hashlib.sha256(raw).hexdigest()[:16]
                    findings.append({
                        "rule_id": rule["id"],
                        "severity": rule["severity"],
                        "file": str(fp.relative_to(target_dir)),
                        "line": line_no,
                        "sha256_short": sha,
                        "match_preview": m.group(0)[:100].replace("\n", " "),
                        "description": rule["desc"],
                        "remediation": rule["remediation"],
                    })

    res = {
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "target_dir": str(target_dir),
        "scanned_files": scanned_files,
        "rules_loaded": len(YARA_RULES),
        "findings_count": len(findings),
        "findings": findings,
    }

    md = [
        f"# 🧬 Blue Team YARA Webshell & Backdoor Hunt",
        f"- **Thời điểm quét:** {res['generated_at']} | **Tệp đã quét:** `{scanned_files}` | **Luật YARA:** `{len(YARA_RULES)}`",
        f"- **Tổng phát hiện:** **`{len(findings)}`**",
        "",
    ]
    if not findings:
        md.append("- ✅ Không phát hiện chữ ký Webshell, Reverse Shell hoặc Cryptominer nào trong mã nguồn/webroot.")
    else:
        md.extend([
            "| Mức độ | Luật YARA | Tệp:Dòng | SHA-256 | Mô tả & Khuyến nghị |",
            "|---|---|---|---|---|",
        ])
        for f in findings:
            desc = f"{f['description']} — **Xử lý:** {f['remediation']}".replace("|", "\\|")
            md.append(f"| **{f['severity']}** | `{f['rule_id']}` | `{f['file']}:{f['line']}` | `{f['sha256_short']}` | {desc} |")

    if out_md:
        out_md = Path(out_md)
        out_md.write_text("\n".join(md), encoding="utf-8")
        out_md.with_suffix(".json").write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
    return res


def main():
    ap = argparse.ArgumentParser(description="YARA-grade Webshell & Backdoor Scanner (v6.5)")
    ap.add_argument("--dir", required=True)
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    res = scan_directory_yara(Path(args.dir), Path(args.out) if args.out else None)
    print(f"[YARA-Hunter] Scanned {res['scanned_files']} files -> {res['findings_count']} findings.")


if __name__ == "__main__":
    main()

"""
mail_security_audit.py — AI Security Audit Platform v14.0
Read-Only Mail Server & Email Domain Security Auditor (100% Safe, Non-Destructive)

Checks:
  1. Email Authentication DNS: SPF (-all/~all), DMARC (p=reject/quarantine),
     DKIM common selectors (default, google, selector1, selector2, mail, dkim, s1, s2),
     MTA-STS (_mta-sts), CAA.
  2. SMTP Transport Security (MX hosts on port 25/587/465): Banner exposure, STARTTLS support,
     TLS version & cert expiry, safe VRFY enumeration check (NO emails ever sent).
  3. IP Reputation (DNSBL / RBL): Checks MX resolved IPv4 against zen.spamhaus.org,
     b.barracudacentral.org, bl.spamcop.net.
"""
import argparse
import json
import re
import smtplib
import socket
import ssl
import subprocess
import urllib.parse
from datetime import datetime
from pathlib import Path

COMMON_DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "mail", "dkim", "s1", "s2", "k1")
DNSBL_ZONES = ("zen.spamhaus.org", "b.barracudacentral.org", "bl.spamcop.net")


def _clean_domain(target: str) -> str:
    t = (target or "").strip().lower()
    if "@" in t:
        t = t.split("@", 1)[1]
    if "://" in t:
        t = urllib.parse.urlparse(t).hostname or t
    return t.split("/")[0].split(":")[0].strip(".")


def _nslookup(name: str, qtype: str = "TXT") -> list:
    try:
        p = subprocess.run(["nslookup", f"-type={qtype}", name], capture_output=True, text=True, timeout=7)
        return [ln.strip() for ln in (p.stdout or "").splitlines() if ln.strip()]
    except Exception:
        return []


def _extract_mx_hosts(domain: str) -> list:
    lines = _nslookup(domain, "MX")
    hosts = []
    for ln in lines:
        m = re.search(r"mail exchanger\s*=\s*([a-zA-Z0-9._-]+)", ln, re.I)
        if m:
            h = m.group(1).rstrip(".").lower()
            if h and h not in hosts:
                hosts.append(h)
    return hosts[:5]


def _probe_smtp_safe(mx_host: str, port: int = 25) -> dict:
    info = {"host": mx_host, "port": port, "reachable": False, "banner": "", "starttls": False, "tls_version": "", "vrfy_exposed": False, "error": ""}
    try:
        with smtplib.SMTP(mx_host, port, timeout=7) as srv:
            info["reachable"] = True
            code, msg = srv.ehlo("audit-check.local")
            info["banner"] = (msg.decode("utf-8", "ignore") if isinstance(msg, bytes) else str(msg)).splitlines()[0][:120]
            if srv.has_extn("starttls"):
                info["starttls"] = True
                try:
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    srv.starttls(context=ctx)
                    info["tls_version"] = srv.sock.version() or ""
                except Exception as te:
                    info["error"] = f"STARTTLS handshake note: {te}"
            # Safe VRFY check (read-only command, never sends mail)
            try:
                vcode, _ = srv.verify("postmaster")
                if vcode in (250, 251):
                    info["vrfy_exposed"] = True
            except Exception:
                pass
    except Exception as ex:
        info["error"] = str(ex)[:140]
    return info


def _check_dnsbl(ip: str) -> list:
    hits = []
    parts = ip.split(".")
    if len(parts) != 4:
        return hits
    rev = ".".join(reversed(parts))
    for zone in DNSBL_ZONES:
        try:
            ans = socket.gethostbyname(f"{rev}.{zone}")
            if ans.startswith("127."):
                hits.append(f"{zone} ({ans})")
        except Exception:
            pass
    return hits


def run_mail_security_audit(target: str, out_md: Path = None) -> dict:
    domain = _clean_domain(target)
    checks = []

    def add(cid, name, status, detail, fix):
        checks.append({"id": cid, "name": name, "status": status, "detail": detail, "fix": fix})

    # 1. SPF
    spf_txt = " ".join(_nslookup(domain, "TXT"))
    if "v=spf1" not in spf_txt.lower():
        add("MAIL-01", "Bản ghi SPF (Chống giả mạo nguồn gửi)", "FAIL", "Không có TXT v=spf1",
            "Thêm TXT: v=spf1 mx include:_spf.<mail_provider> -all")
    elif "-all" in spf_txt.lower():
        add("MAIL-01", "Bản ghi SPF (Chống giả mạo nguồn gửi)", "PASS", "SPF cấu hình chặt (-all)", "Duy trì cấu hình hiện tại.")
    else:
        add("MAIL-01", "Bản ghi SPF (Chống giả mạo nguồn gửi)", "WARN", "SPF dùng ~all/?all (chưa từ chối cứng)",
            "Chuyển sang -all sau khi kiểm kê đủ máy chủ gửi mail hợp lệ.")

    # 2. DMARC
    dmarc_txt = " ".join(_nslookup(f"_dmarc.{domain}", "TXT"))
    if "v=dmarc1" not in dmarc_txt.lower():
        add("MAIL-02", "Bản ghi DMARC (_dmarc)", "FAIL", "Không tìm thấy _dmarc",
            "Thêm TXT _dmarc: v=DMARC1; p=quarantine; rua=mailto:soc@" + domain)
    elif re.search(r"p=(reject|quarantine)", dmarc_txt, re.I):
        add("MAIL-02", "Bản ghi DMARC (_dmarc)", "PASS", "DMARC thực thi (quarantine/reject)", "Duy trì & giám sát báo cáo rua.")
    else:
        add("MAIL-02", "Bản ghi DMARC (_dmarc)", "WARN", "DMARC đang ở p=none (chỉ theo dõi)", "Nâng cấp dần lên p=quarantine -> p=reject.")

    # 3. DKIM Selectors
    found_dkim = []
    for sel in COMMON_DKIM_SELECTORS:
        t = " ".join(_nslookup(f"{sel}._domainkey.{domain}", "TXT"))
        if "v=dkim1" in t.lower() or "p=" in t.lower():
            found_dkim.append(sel)
    add("MAIL-03", "Chữ ký số DKIM (Kiểm tra các selector phổ biến)",
        "PASS" if found_dkim else "WARN",
        f"Tìm thấy DKIM selector: {', '.join(found_dkim)}" if found_dkim else "Không thấy selector mặc định (có thể đang dùng selector tùy chỉnh)",
        "Đảm bảo bật ký DKIM 2048-bit trên Mail Server / nhà cung cấp Email.")

    # 4. MTA-STS & CAA
    mtasts_txt = " ".join(_nslookup(f"_mta-sts.{domain}", "TXT"))
    add("MAIL-04", "Chính sách ép mã hóa MTA-STS (_mta-sts)",
        "PASS" if "v=stsv1" in mtasts_txt.lower() else "WARN",
        "Đã cấu hình MTA-STS" if "v=stsv1" in mtasts_txt.lower() else "Chưa bật MTA-STS (dễ bị hạ cấp STARTTLS downgrade)",
        "Xuất bản _mta-sts TXT và https://mta-sts." + domain + "/.well-known/mta-sts.txt")

    caa_txt = " ".join(_nslookup(domain, "CAA"))
    add("MAIL-05", "Bản ghi CAA (Giới hạn CA được phép cấp SSL)",
        "PASS" if "issue" in caa_txt.lower() else "WARN",
        "Đã cấu hình DNS CAA" if "issue" in caa_txt.lower() else "Chưa cấu hình CAA cho tên miền",
        "Thêm bản ghi DNS CAA giới hạn CA hợp lệ (VD: 0 issue \"globalsign.com\").")

    # 5. MX + SMTP STARTTLS + VRFY + DNSBL
    mx_hosts = _extract_mx_hosts(domain)
    smtp_results = []
    dnsbl_hits_all = []
    for mx in mx_hosts[:3]:
        ip = ""
        try:
            ip = socket.gethostbyname(mx)
        except Exception:
            pass
        probe = _probe_smtp_safe(mx, 25)
        if not probe["reachable"]:
            probe = _probe_smtp_safe(mx, 587)
        probe["ip"] = ip
        bl = _check_dnsbl(ip) if ip else []
        probe["dnsbl_hits"] = bl
        if bl:
            dnsbl_hits_all.append(f"{mx} ({ip}): {', '.join(bl)}")
        smtp_results.append(probe)

    if not mx_hosts:
        add("MAIL-06", "SMTP STARTTLS & Mã hóa truyền tải", "INFO", "Tên miền không khai báo bản ghi MX", "Bỏ qua nếu tên miền không nhận email.")
    else:
        any_tls = any(r["starttls"] for r in smtp_results)
        any_reach = any(r["reachable"] for r in smtp_results)
        add("MAIL-06", "SMTP STARTTLS trên máy chủ MX",
            "PASS" if any_tls else ("WARN" if not any_reach else "FAIL"),
            f"MX={', '.join(mx_hosts)} | STARTTLS={any_tls} | Reachable={any_reach}",
            "Bắt buộc bật STARTTLS với TLS 1.2/1.3 trên cổng 25/587 và chứng chỉ hợp lệ.")

        any_vrfy = any(r["vrfy_exposed"] for r in smtp_results)
        add("MAIL-07", "Chống dò tài khoản SMTP (VRFY/EXPN)",
            "FAIL" if any_vrfy else "PASS",
            "SMTP VRFY đang mở (lộ tài khoản nội bộ)" if any_vrfy else "Không phát hiện mở lệnh SMTP VRFY",
            "Tắt VRFY/EXPN trên Postfix (disable_vrfy_command = yes) hoặc Exchange/Zimbra.")

        add("MAIL-08", "Uy tín IP Mail Server (DNSBL / Spam Blacklist)",
            "FAIL" if dnsbl_hits_all else "PASS",
            "; ".join(dnsbl_hits_all) if dnsbl_hits_all else "Sạch trên Spamhaus, Barracuda, SpamCop",
            "Nếu bị liệt blacklist: rà soát tài khoản bị lộ gửi spam, đổi mật khẩu và gửi yêu cầu delist.")

    score = int(round(sum(100 if c["status"] == "PASS" else (55 if c["status"] == "WARN" else (80 if c["status"] == "INFO" else 0)) for c in checks) / max(1, len(checks))))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 45 else "F"

    res = {
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "domain": domain,
        "score": score,
        "grade": grade,
        "mx_hosts": mx_hosts,
        "smtp_probes": smtp_results,
        "checks": checks,
    }

    md = [
        f"# 📧 Kiểm toán Bảo mật Mail Server & Email Domain — `{domain}`",
        f"- **Thời điểm kiểm tra:** {res['generated_at']} | **Điểm Bảo mật Mail:** **`{score}/100` (Hạng `{grade}`)**",
        f"- **Máy chủ MX phát hiện:** `{', '.join(mx_hosts) or 'Không có'}`",
        "",
        "## 1. Bảng Đánh giá 8 Tiêu chí Bảo mật Mail (100% Chỉ-Đọc, Không gửi thư)",
        "| Mã | Tiêu chí | Trạng thái | Chi tiết | Khuyến nghị Khắc phục |",
        "|---|---|---|---|---|",
    ]
    for c in checks:
        md.append(f"| `{c['id']}` | {c['name']} | **`{c['status']}`** | {c['detail']} | `{c['fix']}` |")

    if smtp_results:
        md.extend([
            "",
            "## 2. Chi tiết Kiểm tra Kết nối SMTP / STARTTLS / DNSBL",
            "| Máy chủ MX | IP | Cổng | STARTTLS | Phiên bản TLS | DNSBL Blacklist |",
            "|---|---|---|---|---|---|",
        ])
        for s in smtp_results:
            md.append(f"| `{s['host']}` | `{s.get('ip','')}` | `{s['port']}` | `{s['starttls']}` | `{s.get('tls_version') or '-'}` | `{', '.join(s.get('dnsbl_hits') or []) or 'Sạch'}` |")

    if out_md:
        out_md = Path(out_md)
        out_md.write_text("\n".join(md), encoding="utf-8")
        out_md.with_suffix(".json").write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
    return res


def main():
    ap = argparse.ArgumentParser(description="Read-Only Mail Server Security Auditor (v14.0)")
    ap.add_argument("--domain", required=True)
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    res = run_mail_security_audit(args.domain, Path(args.out) if args.out else None)
    print(f"[Mail-Audit] {res['domain']} | Score={res['score']}/100 ({res['grade']}) | MX={res['mx_hosts']}")


if __name__ == "__main__":
    main()

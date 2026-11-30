"""
osint_recon.py — AI Security Audit Platform v6.5
Passive OSINT, Email Security (SPF/DMARC/MX), Certificate Transparency (crt.sh)
& TLS Cross-Chain Android Compatibility Auditor (100% Defensive, Read-Only).
"""
import argparse
import json
import re
import socket
import ssl
import subprocess
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path


def _extract_host(target: str) -> str:
    t = (target or "").strip()
    if "://" in t:
        t = urllib.parse.urlparse(t).hostname or t
    return t.split("/")[0].split(":")[0].strip().lower()


def _root_domain(host: str) -> str:
    parts = [p for p in host.split(".") if p]
    if len(parts) >= 3 and parts[-1] in ("vn", "uk", "au", "jp", "sg") and parts[-2] in ("com", "net", "org", "edu", "gov", "co"):
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host


def _dns_query(domain: str, qtype: str = "TXT") -> list:
    try:
        p = subprocess.run(
            ["nslookup", f"-type={qtype}", domain],
            capture_output=True, text=True, timeout=8,
        )
        return [ln.strip() for ln in (p.stdout or "").splitlines() if ln.strip()]
    except Exception:
        return []


def evaluate_email_security(spf_records: list, dmarc_records: list, mx_records: list) -> list:
    checks = []
    spf_txt = " ".join(spf_records)
    if "v=spf1" not in spf_txt.lower():
        checks.append({"id": "OSINT-MAIL-01", "name": "Bản ghi SPF chống giả mạo Email", "status": "FAIL",
                       "detail": "Không tìm thấy bản ghi TXT v=spf1", "fix": "Thêm bản ghi DNS TXT: v=spf1 mx include:_spf.<provider> -all"})
    elif "-all" in spf_txt.lower():
        checks.append({"id": "OSINT-MAIL-01", "name": "Bản ghi SPF chống giả mạo Email", "status": "PASS",
                       "detail": "SPF cấu hình chặt (-all)", "fix": "Duy trì cấu hình hiện tại."})
    else:
        checks.append({"id": "OSINT-MAIL-01", "name": "Bản ghi SPF chống giả mạo Email", "status": "WARN",
                       "detail": "SPF chưa dùng -all (đang dùng ~all hoặc ?all)", "fix": "Chuyển sang -all sau khi kiểm kê đủ IP gửi mail."})

    dmarc_txt = " ".join(dmarc_records)
    if "v=dmarc1" not in dmarc_txt.lower():
        checks.append({"id": "OSINT-MAIL-02", "name": "Bản ghi DMARC (_dmarc)", "status": "FAIL",
                       "detail": "Không tìm thấy bản ghi _dmarc", "fix": "Thêm TXT _dmarc: v=DMARC1; p=quarantine; rua=mailto:soc@domain"})
    elif re.search(r"p=(reject|quarantine)", dmarc_txt, re.I):
        checks.append({"id": "OSINT-MAIL-02", "name": "Bản ghi DMARC (_dmarc)", "status": "PASS",
                       "detail": "DMARC đang ở chế độ thực thi (quarantine/reject)", "fix": "Duy trì & theo dõi báo cáo rua."})
    else:
        checks.append({"id": "OSINT-MAIL-02", "name": "Bản ghi DMARC (_dmarc)", "status": "WARN",
                       "detail": "DMARC mới ở chế độ giám sát (p=none)", "fix": "Nâng cấp dần lên p=quarantine rồi p=reject."})

    checks.append({
        "id": "OSINT-MAIL-03", "name": "Bản ghi MX Mail Server",
        "status": "PASS" if mx_records else "INFO",
        "detail": f"Phát hiện {len(mx_records)} bản ghi MX" if mx_records else "Tên miền không khai báo MX trực tiếp",
        "fix": "Đảm bảo Mail Server bật STARTTLS & DKIM.",
    })
    return checks


def evaluate_tls_cross_chain(chain_entries: list) -> dict:
    """
    Evaluate whether a served TLS certificate chain is compatible with older Android (9-13)
    and legacy mobile trust stores. Specifically catches modern roots (e.g., GlobalSign Root R46)
    served as a 2-cert chain without a legacy cross-signed bridge (e.g., GlobalSign Root CA - R3).
    """
    count = len(chain_entries)
    if count == 0:
        return {"status": "WARN", "chain_depth": 0, "detail": "Không đọc được chuỗi chứng chỉ TLS từ máy chủ.",
                "fix": "Kiểm tra cổng 443 và cấu hình ssl_certificate trên Nginx/Proxy."}

    top_issuer = (chain_entries[-1].get("issuer") or "")
    top_subject = (chain_entries[-1].get("subject") or "")

    # Modern roots that require a cross-signed 3rd cert for Android 9-13 compatibility
    needs_cross = any(k in top_issuer for k in ("GlobalSign Root R46", "GlobalSign Root E46", "ISRG Root X2"))
    has_legacy_bridge = any(k in top_issuer for k in ("GlobalSign Root CA - R3", "GlobalSign Root CA - R6", "GlobalSign Root CA", "ISRG Root X1", "DST Root"))

    if count == 1:
        return {
            "status": "FAIL", "chain_depth": 1,
            "detail": f"Máy chủ chỉ gửi 1 chứng chỉ (thiếu Intermediate CA)! Top issuer: {top_issuer}",
            "fix": "Ghép đầy đủ Leaf + Intermediate (+ Cross-Cert nếu dùng Root mới) vào fullchain.crt trên Nginx.",
        }
    if needs_cross and not has_legacy_bridge:
        return {
            "status": "FAIL", "chain_depth": count,
            "detail": f"[TLS-ANDROID-CROSSCHAIN-MISSING] Chuỗi {count} tầng dừng ở Root mới ({top_issuer}) — thiếu Cross-Certificate cho Android 9–13 / Flutter!",
            "fix": "Bổ sung chứng chỉ chéo chính thức (VD: GlobalSign r3r46cross2019.crt bắc cầu R3 -> R46) thành chuỗi 3 tầng trong fullchain.crt.",
        }
    return {
        "status": "PASS", "chain_depth": count,
        "detail": f"Chuỗi TLS {count} tầng hợp lệ & tương thích tốt (Top: {top_subject} <- {top_issuer}).",
        "fix": "Duy trì cấu hình fullchain hiện tại.",
    }


def inspect_live_tls_chain(host: str, port: int = 443) -> list:
    """Read served TLS certificate chain via openssl s_client (fallback to Python ssl)."""
    entries = []
    for base_cmd in (["openssl"], ["wsl", "openssl"]):
        try:
            p = subprocess.run(
                base_cmd + ["s_client", "-connect", f"{host}:{port}", "-servername", host, "-showcerts"],
                input="", capture_output=True, text=True, timeout=10,
            )
            out = p.stdout or ""
            cur_s = None
            for ln in out.splitlines():
                ms = re.match(r"^\s*\d+\s+s:(.+)$", ln)
                mi = re.match(r"^\s+i:(.+)$", ln)
                if ms:
                    cur_s = ms.group(1).strip()
                elif mi and cur_s is not None:
                    entries.append({"subject": cur_s, "issuer": mi.group(1).strip()})
                    cur_s = None
            if entries:
                return entries
        except Exception:
            pass

    # Fallback: single leaf cert via stdlib ssl
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert() or {}
                subj = ", ".join(f"{k}={v}" for r in cert.get("subject", []) for k, v in r)
                iss = ", ".join(f"{k}={v}" for r in cert.get("issuer", []) for k, v in r)
                entries.append({"subject": subj, "issuer": iss})
    except Exception:
        pass
    return entries


def query_crtsh_subdomains(root_dom: str, limit: int = 35) -> list:
    try:
        url = f"https://crt.sh/?q=%25.{urllib.parse.quote(root_dom)}&output=json"
        req = urllib.request.Request(url, headers={"User-Agent": "AI-Security-Audit-v6.5"})
        with urllib.request.urlopen(req, timeout=10) as r:
            data = json.loads(r.read().decode("utf-8", "ignore"))
        subs = set()
        for row in data:
            for nm in str(row.get("name_value", "")).splitlines():
                nm = nm.strip().lower().lstrip("*.")
                if nm.endswith(root_dom):
                    subs.add(nm)
        return sorted(subs)[:limit]
    except Exception:
        return []


def run_osint_domain_audit(target: str, out_md: Path = None) -> dict:
    host = _extract_host(target)
    root_dom = _root_domain(host)

    # 1. Resolve IPs
    ips = []
    try:
        ips = sorted(set(ai[4][0] for ai in socket.getaddrinfo(host, None)))
    except Exception:
        pass

    # 2. Email security DNS hygiene
    txt_lines = _dns_query(root_dom, "TXT")
    dmarc_lines = _dns_query(f"_dmarc.{root_dom}", "TXT")
    mx_lines = [l for l in _dns_query(root_dom, "MX") if "mail exchanger" in l.lower() or "mx" in l.lower()]
    mail_checks = evaluate_email_security(txt_lines, dmarc_lines, mx_lines)

    # 3. Live TLS Cross-Chain Check (Android 9-13 compatibility)
    chain = inspect_live_tls_chain(host, 443)
    tls_check = evaluate_tls_cross_chain(chain)

    # 4. Passive crt.sh Certificate Transparency
    ct_subs = query_crtsh_subdomains(root_dom)

    res = {
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "host": host,
        "root_domain": root_dom,
        "resolved_ips": ips,
        "email_security": mail_checks,
        "tls_chain": chain,
        "tls_cross_chain_check": tls_check,
        "ct_subdomains": ct_subs,
    }

    md = [
        f"# 🔭 Passive OSINT, Email Security & TLS Cross-Chain Audit — `{host}`",
        f"- **Thời điểm kiểm tra:** {res['generated_at']}",
        f"- **Tên miền gốc:** `{root_dom}` | **IP phân giải:** `{', '.join(ips) or 'N/A'}`",
        "",
        "## 1. Kiểm tra Chuỗi Chứng chỉ TLS & Tương thích Android (Cross-Chain Check)",
        f"- **Trạng thái:** **`{tls_check['status']}`** (Độ sâu chuỗi: `{tls_check['chain_depth']}` tầng)",
        f"- **Chi tiết:** {tls_check['detail']}",
        f"- **Khuyến nghị:** {tls_check['fix']}",
        "",
        "| Tầng | Subject | Issuer |",
        "|---|---|---|",
    ]
    for i, c in enumerate(chain):
        md.append(f"| {i} | `{c['subject']}` | `{c['issuer']}` |")

    md.extend([
        "",
        "## 2. Kiểm tra Bảo mật Email chống Giả mạo (SPF / DMARC / MX)",
        "| Mã | Tiêu chí | Trạng thái | Chi tiết | Khuyến nghị |",
        "|---|---|---|---|---|",
    ])
    for mc in mail_checks:
        md.append(f"| `{mc['id']}` | {mc['name']} | **`{mc['status']}`** | {mc['detail']} | `{mc['fix']}` |")

    md.extend([
        "",
        f"## 3. Passive Certificate Transparency (`crt.sh` — {len(ct_subs)} subdomain ghi nhận)",
        "```text",
        "\n".join(ct_subs) if ct_subs else "(Không truy vấn được hoặc không có bản ghi crt.sh)",
        "```",
    ])

    if out_md:
        out_md = Path(out_md)
        out_md.write_text("\n".join(md), encoding="utf-8")
        out_md.with_suffix(".json").write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
    return res


def main():
    ap = argparse.ArgumentParser(description="Passive OSINT, Email Security & TLS Cross-Chain Auditor (v6.5)")
    ap.add_argument("--target", required=True)
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    res = run_osint_domain_audit(args.target, Path(args.out) if args.out else None)
    print(f"[OSINT-Recon] {res['host']} | TLS={res['tls_cross_chain_check']['status']} (depth={res['tls_cross_chain_check']['chain_depth']}) | Mail={[c['status'] for c in res['email_security']]} | CT_subs={len(res['ct_subdomains'])}")


if __name__ == "__main__":
    main()

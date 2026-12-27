"""
web_xray_auditor.py — AI Security Audit Platform v7.13.0
All-in-One Passive Website X-Ray & Hygiene Auditor (inspired by lissy93/web-check).
100% Passive, Pure Python, 0 VRAM, ~3-5 seconds per URL:
  - HTTP->HTTPS redirect chain & WAF/Tech fingerprint
  - TLS version, cipher suite & certificate expiry
  - HTTP Security Headers Scorecard (0-100, Grade A+ to F)
  - Cookie flags audit (Secure / HttpOnly / SameSite)
  - Client-side Supply-Chain: External Script SRI check & Mixed Content detection
  - DNS Security (CAA, DNSSEC/DS, SPF, DMARC) + robots.txt & /.well-known/security.txt
"""
import json
import re
import socket
import ssl
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SECURITY_HEADERS = [
    ("strict-transport-security", "HSTS (Strict-Transport-Security)", 20),
    ("content-security-policy", "CSP (Content-Security-Policy)", 20),
    ("x-frame-options", "X-Frame-Options (Clickjacking)", 15),
    ("x-content-type-options", "X-Content-Type-Options (MIME Sniff)", 15),
    ("referrer-policy", "Referrer-Policy", 10),
    ("permissions-policy", "Permissions-Policy", 10),
    ("cross-origin-opener-policy", "COOP (Cross-Origin-Opener-Policy)", 10),
]

SENSITIVE_ROBOTS_RE = re.compile(r"Disallow:\s*(/(?:admin|backup|config|db|debug|env|git|internal|login|phpmyadmin|private|secret|staging|swagger|wp-admin)\S*)", re.I)
SCRIPT_TAG_RE = re.compile(r"<script\b([^>]*)>", re.I)
MIXED_CONTENT_RE = re.compile(r"""(?:src|href)\s*=\s*["'](http://[^"']+)["']""", re.I)


def _grade(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 45:
        return "D"
    return "F"


def _check_tls(host: str, port: int = 443, connect_ip: str = "") -> Dict[str, Any]:
    target_ip = connect_ip.strip() or host
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((target_ip, port), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                ver = ssock.version() or ""
                cipher = ssock.cipher()
                # Also get cert dict via verified context if possible
                cert_info = {"version": ver, "cipher": cipher[0] if cipher else "", "bits": cipher[2] if cipher else 0, "ok": True}
        try:
            vctx = ssl.create_default_context()
            with socket.create_connection((target_ip, port), timeout=6) as sock2:
                with vctx.wrap_socket(sock2, server_hostname=host) as ssock2:
                    cert = ssock2.getpeercert() or {}
                    not_after = cert.get("notAfter", "")
                    days_left = None
                    if not_after:
                        dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        days_left = (dt - datetime.now(timezone.utc)).days
                    subj = dict(x[0] for x in cert.get("subject", []))
                    iss = dict(x[0] for x in cert.get("issuer", []))
                    cert_info.update({
                        "verified_chain": True,
                        "subject_cn": subj.get("commonName", ""),
                        "issuer_cn": iss.get("commonName", ""),
                        "not_after": not_after,
                        "days_left": days_left,
                    })
        except Exception as ve:
            cert_info["verified_chain"] = False
            cert_info["verify_note"] = str(ve)[:140]
        return cert_info
    except Exception as e:
        return {"ok": False, "error": str(e)[:160]}


def _check_dns_hygiene(domain: str) -> Dict[str, Any]:
    """Check CAA, DNSSEC (DS), SPF, and DMARC via dig in WSL2 (graceful fallback if unavailable)."""
    res: Dict[str, Any] = {"caa": [], "dnssec_ds": False, "spf": False, "dmarc": False}
    if not domain or re.fullmatch(r"\d+\.\d+\.\d+\.\d+", domain):
        return res
    parts = domain.split(".")
    root_domain = ".".join(parts[-3:]) if len(parts) >= 3 and parts[-1] == "vn" and parts[-2] in ("com", "net", "org", "edu", "gov") else ".".join(parts[-2:])

    def _dig(qtype: str, name: str) -> List[str]:
        try:
            cmd = ["wsl", "bash", "-lc", f"dig +short +time=3 +tries=1 {qtype} {name}"] if os.name == "nt" else ["dig", "+short", "+time=3", "+tries=1", qtype, name]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=6)
            return [l.strip() for l in (r.stdout or "").splitlines() if l.strip()]
        except Exception:
            return []

    res["caa"] = _dig("CAA", domain) or _dig("CAA", root_domain)
    res["dnssec_ds"] = bool(_dig("DS", root_domain))
    txts = _dig("TXT", root_domain)
    res["spf"] = any("v=spf1" in t.lower() for t in txts)
    dmarc_txts = _dig("TXT", f"_dmarc.{root_domain}")
    res["dmarc"] = any("v=dmarc1" in t.lower() for t in dmarc_txts)
    return res


def _fetch_url(url: str, timeout: int = 8) -> Tuple[int, Dict[str, str], List[str], str, List[str]]:
    """Fetch URL passively, recording redirect chain, headers, Set-Cookie list, and body preview."""
    ctx = ssl._create_unverified_context()
    redirects: List[str] = []

    class _Redir(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            redirects.append(f"{code} -> {newurl}")
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    opener = urllib.request.build_opener(_Redir, urllib.request.HTTPSHandler(context=ctx))
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (AI-Security-Audit-XRay/7.13)"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = resp.status
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            cookies = resp.headers.get_all("Set-Cookie") or []
            body = resp.read(250_000).decode("utf-8", errors="replace")
            return status, hdrs, cookies, body, redirects
    except urllib.error.HTTPError as he:
        hdrs = {k.lower(): v for k, v in (he.headers.items() if he.headers else [])}
        cookies = he.headers.get_all("Set-Cookie") if he.headers else []
        return he.code, hdrs, cookies or [], "", redirects
    except Exception as e:
        return 0, {"_error": str(e)[:160]}, [], "", redirects


def run_web_xray_audit(url: str, out_dir: Path, connect_ip: str = "") -> Dict[str, Any]:
    """Run full passive Web X-Ray audit (lissy93/web-check inspired) and write Markdown/JSON report."""
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    out_dir.mkdir(parents=True, exist_ok=True)
    raw_url = (url or "").strip()
    if not raw_url.startswith(("http://", "https://")):
        raw_url = "https://" + raw_url
    parsed = urllib.parse.urlparse(raw_url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    # 1. Fetch main URL + HTTP->HTTPS redirect check
    status, hdrs, cookies, body, redirects = _fetch_url(raw_url)
    http_upgrade = "N/A"
    if parsed.scheme == "https":
        st_h, _, _, _, red_h = _fetch_url(f"http://{host}/")
        if any("https://" in r.lower() for r in red_h):
            http_upgrade = "PASS (Auto-Redirect to HTTPS)"
        elif st_h == 0:
            http_upgrade = "CLOSED/BLOCKED (Port 80 closed or dropped)"
        else:
            http_upgrade = f"WARN (HTTP {st_h} without HTTPS redirect)"

    # 2. TLS Check
    tls_info = _check_tls(host, port, connect_ip) if parsed.scheme == "https" else {"ok": False, "error": "Plain HTTP URL"}

    # 3. Security Headers Scorecard
    header_checks: List[Dict[str, Any]] = []
    score = 0
    missing_headers: List[str] = []
    for hkey, hlabel, weight in SECURITY_HEADERS:
        val = hdrs.get(hkey, "")
        present = bool(val)
        if present:
            score += weight
        else:
            missing_headers.append(hkey)
        header_checks.append({"header": hkey, "label": hlabel, "present": present, "value": val[:120], "weight": weight})

    # Penalize version disclosure
    server_hdr = hdrs.get("server", "")
    powered_by = hdrs.get("x-powered-by", "")
    version_leak = bool(re.search(r"/\d+\.\d+", server_hdr) or powered_by)
    if version_leak:
        score = max(0, score - 5)
    grade = _grade(score)

    # 4. Cookie Hygiene
    cookie_issues: List[str] = []
    for ck in cookies:
        cname = ck.split("=", 1)[0].strip()
        clow = ck.lower()
        miss = []
        if "secure" not in clow:
            miss.append("Secure")
        if "httponly" not in clow:
            miss.append("HttpOnly")
        if "samesite" not in clow:
            miss.append("SameSite")
        if miss:
            cookie_issues.append(f"Cookie `{cname}` thiếu cờ: {', '.join(miss)}")

    # 5. Client-Side Supply Chain (SRI & Mixed Content)
    ext_scripts_no_sri: List[str] = []
    for m in SCRIPT_TAG_RE.finditer(body):
        attrs = m.group(1)
        msrc = re.search(r"""src\s*=\s*["'](https?://[^"']+)["']""", attrs, re.I)
        if msrc:
            src_url = msrc.group(1)
            if host and host not in urllib.parse.urlparse(src_url).netloc:
                if "integrity=" not in attrs.lower():
                    ext_scripts_no_sri.append(src_url[:100])
    mixed_content = list(dict.fromkeys(MIXED_CONTENT_RE.findall(body)))[:15] if parsed.scheme == "https" else []

    # 6. Hygiene files: robots.txt & /.well-known/security.txt
    base = f"{parsed.scheme}://{parsed.netloc}"
    rob_st, _, _, rob_body, _ = _fetch_url(f"{base}/robots.txt", timeout=5)
    rob_sensitive = SENSITIVE_ROBOTS_RE.findall(rob_body)[:12] if rob_st == 200 else []
    sec_st, _, _, _, _ = _fetch_url(f"{base}/.well-known/security.txt", timeout=5)
    has_security_txt = sec_st == 200

    # 7. DNS Hygiene (CAA, DNSSEC, SPF, DMARC)
    dns_info = _check_dns_hygiene(host)

    # 8. Build Markdown Report
    md = [
        f"# 🩻 Báo Cáo Web X-Ray Toàn Cảnh (`{raw_url}` — v7.13.0)",
        f"- **Thời điểm:** `{ts}` | **HTTP Status:** `{status}` | **Điểm Security Headers:** **`{score}/100 (Grade {grade})`**",
        f"- **Chuyển hướng HTTP → HTTPS:** `{http_upgrade}` | **Server / Powered-By:** `{server_hdr or '(Ẩn — Tốt)'}` / `{powered_by or '(Ẩn — Tốt)'}`",
        "",
        "## 1. TLS / Chứng chỉ & Chuỗi Chuyển hướng",
        f"- **TLS:** `{tls_info.get('version', 'N/A')}` · Cipher: `{tls_info.get('cipher', 'N/A')}` · Hợp lệ: `{tls_info.get('verified_chain', False)}` · Còn hạn: `{tls_info.get('days_left', 'N/A')} ngày` (CN: `{tls_info.get('subject_cn', 'N/A')}`)",
        f"- **Redirect Chain:** `{(' | '.join(redirects)) if redirects else 'Trực tiếp (0 redirect)'}`",
        "",
        "## 2. Bảng Điểm HTTP Security Headers",
        "| Header | Trạng thái | Giá trị hiện tại |",
        "| :--- | :---: | :--- |",
    ]
    for hc in header_checks:
        st_s = "✅ PASS" if hc["present"] else "❌ THIẾU"
        md.append(f"| `{hc['header']}` | **{st_s}** | `{hc['value'] or '-'}` |")

    md.append("\n## 3. Cookie, SRI (Supply-Chain Client), Mixed Content & Hygiene Files")
    md.append(f"- **Cookies phát hiện:** `{len(cookies)}` | **Lỗi cờ Cookie:** `{len(cookie_issues)}`")
    for ci in cookie_issues[:8]:
        md.append(f"  - ⚠️ {ci}")
    md.append(f"- **External `<script>` thiếu `integrity=` (SRI):** `{len(ext_scripts_no_sri)}`")
    for sc in ext_scripts_no_sri[:6]:
        md.append(f"  - ⚠️ `{sc}`")
    md.append(f"- **Mixed Content (`http://` trong HTTPS):** `{len(mixed_content)}`")
    md.append(f"- **`/.well-known/security.txt`:** `{'✅ CÓ' if has_security_txt else '⚠️ CHƯA CÓ'}` | **`robots.txt` lộ đường dẫn nhạy cảm:** `{len(rob_sensitive)}` (`{', '.join(rob_sensitive[:5]) or 'Không'}`)")

    md.append("\n## 4. Vệ sinh DNS (CAA / DNSSEC / SPF / DMARC)")
    md.append(f"- **CAA Record:** `{'✅ ' + ', '.join(dns_info['caa'][:3]) if dns_info['caa'] else '⚠️ Chưa cấu hình CAA'}`")
    md.append(f"- **DNSSEC (DS):** `{'✅ Bật' if dns_info['dnssec_ds'] else 'ℹ️ Chưa bật'}` | **SPF:** `{'✅ PASS' if dns_info['spf'] else '⚠️ Thiếu'}` | **DMARC:** `{'✅ PASS' if dns_info['dmarc'] else '⚠️ Thiếu'}`")

    md_text = "\n".join(md)
    result = {
        "ok": True,
        "timestamp": ts,
        "url": raw_url,
        "host": host,
        "http_status": status,
        "header_score": score,
        "header_grade": grade,
        "missing_headers": missing_headers,
        "version_leak": version_leak,
        "http_upgrade": http_upgrade,
        "tls": tls_info,
        "cookie_issues": cookie_issues,
        "ext_scripts_no_sri": ext_scripts_no_sri[:15],
        "mixed_content": mixed_content,
        "has_security_txt": has_security_txt,
        "robots_sensitive": rob_sensitive,
        "dns": dns_info,
        "report_folder": out_dir.name,
        "markdown": md_text,
    }
    (out_dir / "18_web_xray_report.md").write_text(md_text, encoding="utf-8")
    (out_dir / "18_web_xray_report.json").write_text(
        json.dumps({k: v for k, v in result.items() if k != "markdown"}, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return result

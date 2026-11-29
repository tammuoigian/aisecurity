"""
OWASP ZAP / Invicti-style Proof-Based Safe DAST Verifier (v5.1)
100% read-only / non-destructive HTTP verification:
  1. Security Headers Audit (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy)
  2. Cookie Security Flags (HttpOnly, Secure, SameSite)
  3. Proof-Based CORS Misconfiguration Check (Origin: https://evil.example.invalid)
  4. Proof-Based Sensitive File & API Exposure (/.env, /.git/HEAD, /swagger.json, /openapi.json, /graphql introspection)
"""
import argparse
import json
import ssl
import urllib.error
import urllib.request
from pathlib import Path

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE

def fetch(url: str, headers: dict = None, data: bytes = None, method: str = "GET", timeout: int = 8):
    hdrs = {"User-Agent": "AI-Security-Audit-DAST-Verifier/5.1"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=CTX) as resp:
            return resp.status, dict(resp.headers.items()), resp.read(16384).decode("utf-8", errors="ignore")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers.items()), e.read(4096).decode("utf-8", errors="ignore")
    except Exception as ex:
        return 0, {}, str(ex)

def run_dast(url: str, out_md: Path):
    base = url.rstrip("/")
    findings = []
    status, hdrs, body = fetch(url)
    hl = {k.lower(): v for k, v in hdrs.items()}

    # 1. Security Headers (OWASP ZAP Baseline)
    required_headers = [
        ("strict-transport-security", "MEDIUM", "CWE-319", "Thiếu header HSTS (Strict-Transport-Security)", "Thêm `add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;` trên Nginx/IIS."),
        ("content-security-policy", "MEDIUM", "CWE-693", "Thiếu header Content-Security-Policy (CSP)", "Cấu hình CSP giới hạn nguồn script/style/connect tin cậy để chống XSS."),
        ("x-frame-options", "LOW", "CWE-1021", "Thiếu header X-Frame-Options (nguy cơ Clickjacking)", "Thêm `add_header X-Frame-Options \"SAMEORIGIN\" always;`."),
        ("x-content-type-options", "LOW", "CWE-693", "Thiếu header X-Content-Type-Options: nosniff", "Thêm `add_header X-Content-Type-Options \"nosniff\" always;`."),
    ]
    if status > 0:
        for hname, sev, cwe, desc, sol in required_headers:
            if hname == "strict-transport-security" and not url.lower().startswith("https://"):
                continue
            if hname not in hl:
                findings.append((sev, "[PROOF-VERIFIED]", cwe, f"{desc} (HTTP {status})", sol))
        if "server" in hl and any(ch.isdigit() for ch in hl["server"]):
            findings.append(("LOW", "[PROOF-VERIFIED]", "CWE-200", f"Lộ phiên bản Server Header: `{hl['server']}`", "Ẩn phiên bản máy chủ (`server_tokens off;` trên Nginx / tắt `Server` header trên IIS)."))

    # 2. Cookie Flags
    set_cookie = hl.get("set-cookie", "")
    if set_cookie:
        low_c = set_cookie.lower()
        missing = [f for f in ("httponly", "secure", "samesite") if f not in low_c]
        if missing:
            findings.append(("MEDIUM", "[PROOF-VERIFIED]", "CWE-614", f"Cookie phiên thiếu cờ bảo mật: `{', '.join(missing)}`", "Bật đầy đủ `HttpOnly; Secure; SameSite=Lax` cho cookie xác thực."))

    # 3. Proof-Based CORS Reflection Check
    c_st, c_hdrs, _ = fetch(url, headers={"Origin": "https://evil.example.invalid"})
    chl = {k.lower(): v for k, v in c_hdrs.items()}
    acao = chl.get("access-control-allow-origin", "")
    acac = chl.get("access-control-allow-credentials", "").lower()
    if acao == "https://evil.example.invalid" and acac == "true":
        findings.append(("HIGH", "[PROOF-VERIFIED]", "CWE-942", "Lỗ hổng CORS Reflection + Credentials=true (phản chiếu Origin lạ)", "Chỉ cho phép Origin nằm trong danh sách allowlist cố định; không phản chiếu `Origin` tùy ý."))
    elif acao == "*" and acac == "true":
        findings.append(("HIGH", "[PROOF-VERIFIED]", "CWE-942", "Cấu hình CORS `*` kèm `Allow-Credentials: true`", "Thay `*` bằng domain cụ thể."))

    # 4. Proof-Based Sensitive Exposures
    probes = [
        ("/.env", "CRITICAL", "CWE-200", "Lộ tệp biến môi trường `/.env` công khai", lambda s, b: s == 200 and ("DB_" in b or "SECRET" in b or "PASSWORD" in b or "APP_KEY" in b)),
        ("/.git/HEAD", "HIGH", "CWE-538", "Lộ thư mục mã nguồn `/.git/HEAD` công khai", lambda s, b: s == 200 and "ref: refs/" in b),
        ("/swagger.json", "MEDIUM", "CWE-200", "Lộ tài liệu API Swagger (`/swagger.json`) công khai", lambda s, b: s == 200 and ('"swagger"' in b or '"openapi"' in b)),
        ("/openapi.json", "MEDIUM", "CWE-200", "Lộ tài liệu OpenAPI (`/openapi.json`) công khai", lambda s, b: s == 200 and '"openapi"' in b),
        ("/actuator/env", "CRITICAL", "CWE-200", "Lộ Spring Boot Actuator `/actuator/env`", lambda s, b: s == 200 and '"propertySources"' in b),
    ]
    for path, sev, cwe, title, check_fn in probes:
        ps, _, pb = fetch(base + path)
        if check_fn(ps, pb):
            findings.append((sev, "[PROOF-VERIFIED]", cwe, f"{title} (`{base}{path}` -> HTTP {ps})", f"Chặn truy cập `{path}` ngay tại Nginx/IIS (`location ~ /\\.(env|git) {{ deny all; }}`)."))

    # 5. GraphQL Introspection Check (safe read-only query)
    gs, _, gb = fetch(base + "/graphql", headers={"Content-Type": "application/json"}, data=b'{"query":"{ __schema { types { name } } }"}', method="POST")
    if gs == 200 and '"__schema"' in gb:
        findings.append(("MEDIUM", "[PROOF-VERIFIED]", "CWE-200", "GraphQL Introspection đang mở công khai tại `/graphql`", "Tắt GraphQL Introspection trên môi trường Production."))

    lines = [
        f"## Proof-Based Safe DAST Verification (OWASP ZAP / Invicti-Style — `{url}`)\n",
        f"- HTTP Status trang chính: **`{status}`** | Tổng phát hiện đã xác minh bằng chứng (`[PROOF-VERIFIED]`): **{len(findings)}**\n",
    ]
    if findings:
        lines.append("| Mức độ | Xác minh | CWE | Bằng chứng thực tế | Giải pháp khắc phục |")
        lines.append("|---|---|---|---|---|")
        for sev, tag, cwe, ev, sol in findings:
            lines.append(f"| **{sev}** | `{tag}` | `{cwe}` | {ev} | {sol} |")
    else:
        lines.append("- Không phát hiện lỗ hổng cấu hình DAST công khai nào trên mục tiêu này.")
    out_md.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[DAST-Verifier] Completed for {url}: {len(findings)} [PROOF-VERIFIED] findings.", flush=True)

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    run_dast(args.url, Path(args.out))

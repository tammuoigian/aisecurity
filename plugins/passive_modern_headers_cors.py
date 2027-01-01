"""ACEFOODS Plugin: OWASP ASVS v5 — Modern CORS, HSTS & Tech Banner Exposure (AST-Sandboxed)."""
import re


def check_flow(flow: dict) -> list:
    findings = []
    url = str(flow.get("url") or "")
    headers = flow.get("resp_headers") or {}
    h_low = {str(k).lower(): str(v) for k, v in (headers.items() if isinstance(headers, dict) else [])}

    acao = h_low.get("access-control-allow-origin", "").strip()
    acac = h_low.get("access-control-allow-credentials", "").strip().lower()
    if acao == "*" and acac == "true":
        findings.append({
            "rule_id": "ACE-CORS-CRED-01",
            "severity": "HIGH",
            "asvs_chapter": "V14",
            "control_id": "V14.5",
            "title": "Cấu hình CORS nguy hiểm: Allow-Origin '*' kèm Allow-Credentials 'true'",
            "evidence": "ACAO=" + acao + ", ACAC=" + acac,
            "remediation": "Chỉ whitelist đúng domain nội bộ (*.acefoods.vn) thay vì '*' khi bật credentials.",
        })

    if url.lower().startswith("https://") and "strict-transport-security" not in h_low:
        findings.append({
            "rule_id": "ACE-HSTS-MISSING-01",
            "severity": "MEDIUM",
            "asvs_chapter": "V9",
            "control_id": "V9.1",
            "title": "Thiếu HTTP Strict-Transport-Security (HSTS) trên HTTPS",
            "evidence": "URL HTTPS không trả header Strict-Transport-Security",
            "remediation": "Thêm: add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always; trên ProxyHA.",
        })

    banner_hits = []
    for k in ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
        if k in h_low:
            banner_hits.append(k + ": " + h_low[k][:40])
    if banner_hits:
        findings.append({
            "rule_id": "ACE-BANNER-LEAK-01",
            "severity": "LOW",
            "asvs_chapter": "V14",
            "control_id": "V14.3",
            "title": "Lộ header phiên bản công nghệ backend (ASP.NET / IIS)",
            "evidence": "; ".join(banner_hits),
            "remediation": "Ẩn X-Powered-By / X-AspNet-Version tại IIS web.config và proxy_hide_header trên Nginx.",
        })
    return findings

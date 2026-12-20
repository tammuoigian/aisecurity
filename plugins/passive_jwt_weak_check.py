"""ACEFOODS Plugin: OWASP API2:2023 — JWT Token & Cookie Auth Hygiene (AST-Sandboxed)."""
import json
import re


def check_flow(flow: dict) -> list:
    findings = []
    url = str(flow.get("url") or "")
    headers = flow.get("resp_headers") or {}
    h_low = {str(k).lower(): str(v) for k, v in (headers.items() if isinstance(headers, dict) else [])}
    body = str(flow.get("resp_body") or "")

    # 1. JWT exposed in URL query string
    if re.search(r"[?&](token|access_token|jwt|id_token)=eyJ[A-Za-z0-9_-]{10,}", url, re.I):
        findings.append({
            "rule_id": "ACE-JWT-URL-01",
            "severity": "HIGH",
            "asvs_chapter": "V3",
            "control_id": "V3.5",
            "title": "JWT / Access Token bị truyền qua URL query string",
            "evidence": "Phát hiện eyJ... token trong URL (có thể bị ghi vào access log / Referer).",
            "remediation": "Chuyển token sang HTTP Authorization header (Bearer) hoặc Cookie HttpOnly; Secure; SameSite=Lax.",
        })

    # 2. Session/Auth cookie missing HttpOnly or Secure flags
    set_cookie = h_low.get("set-cookie", "")
    if set_cookie and re.search(r"(session|auth|asp\.net_sessionid|jwt|token)", set_cookie, re.I):
        missing = []
        if "httponly" not in set_cookie.lower():
            missing.append("HttpOnly")
        if "secure" not in set_cookie.lower():
            missing.append("Secure")
        if "samesite" not in set_cookie.lower():
            missing.append("SameSite")
        if missing:
            findings.append({
                "rule_id": "ACE-COOKIE-FLAGS-01",
                "severity": "MEDIUM",
                "asvs_chapter": "V3",
                "control_id": "V3.4",
                "title": "Cookie xác thực thiếu cờ bảo mật (" + ", ".join(missing) + ")",
                "evidence": set_cookie[:120],
                "remediation": "Bật đủ cờ HttpOnly; Secure; SameSite=Lax (hoặc Strict) cho mọi cookie phiên/đăng nhập.",
            })

    # 3. Unmasked JWT alg:none signature hint in JSON
    if re.search(r"\"alg\"\\s*:\\s*\"none\"", body, re.I):
        findings.append({
            "rule_id": "ACE-JWT-ALG-NONE",
            "severity": "CRITICAL",
            "asvs_chapter": "V3",
            "control_id": "V3.5",
            "title": "Phát hiện dấu hiệu JWT alg=none không ký xác thực",
            "evidence": "Body chứa chuỗi alg:none",
            "remediation": "Khóa cứng thuật toán ký RS256/ES256 hoặc HS256 với secret >= 256-bit ở middleware xác thực.",
        })
    return findings

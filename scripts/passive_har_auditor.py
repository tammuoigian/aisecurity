"""
passive_har_auditor.py — AI Security Audit Platform v7.5.0 (Pha 2)
Yakit-inspired Passive Flow / HAR / Nginx JSON Access Log / OpenAPI Auditor

0% Production Impact | 100% Defensive-Only | Zero Source-Code / Secret Leakage.
Supports 3 input formats:
  1. .har (Chrome/Firefox DevTools HTTP Archive JSON)
  2. Nginx JSON Access Log (NDJSON or JSON array, e.g. erp_access.json)
  3. OpenAPI / Swagger 2.0 & 3.x (JSON or YAML, standalone or cross-checked for Shadow APIs)

Outputs:
  - 07f_passive_har_audit.json
  - 07f_passive_har_audit.md
"""
import hashlib
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qs, urlparse


SENSITIVE_COOKIE_RE = re.compile(
    r"(session|sessid|asp\.net_sessionid|jsessionid|phpsessid|auth|token|jwt|sid|csrf|xsrf|remember)",
    re.I,
)
SENSITIVE_QUERY_KEYS = {
    "password", "passwd", "pwd", "secret", "token", "access_token", "id_token",
    "refresh_token", "api_key", "apikey", "auth", "authorization", "jwt", "session_id",
}
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
SECRET_PATTERNS = [
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Private Key PEM", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Generic Secret JSON", re.compile(r'"(?:api_?key|secret_?key|client_?secret|db_?password|connection_?string|password)"\s*:\s*"([^"]{8,})"', re.I)),
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b")),
]
PII_CCCD_RE = re.compile(r'(?:cccd|cmnd|citizen_?id|identity_?no|so_?cccd)["\s:=]+(\d{9,12})\b', re.I)
EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
STACK_TRACE_PATTERNS = [
    ("IIS/.NET Stack Trace", re.compile(r"(?:Server Error in '/' Application|System\.Data\.SqlClient\.SqlException|System\.NullReferenceException|Stack Trace:|at [A-Za-z0-9_.]+\.[A-Za-z0-9_]+\([^)]*\)\s+in\s+[A-Z]:\\)", re.I)),
    ("Spring/Java Stack Trace", re.compile(r"(?:Whitelabel Error Page|java\.lang\.\w+Exception|org\.springframework\.|at [a-z0-9_.]+\([A-Za-z0-9_]+\.java:\d+\))")),
    ("Python/Django/FastAPI Traceback", re.compile(r"(?:Traceback \(most recent call last\):|File \"[^\"]+\.py\", line \d+)")),
    ("PHP Fatal/Warning Trace", re.compile(r"(?:Fatal error:|Warning:|Parse error:).+in\s+/\S+\.php\s+on line\s+\d+", re.I)),
]
SENSITIVE_PATH_RE = re.compile(
    r"(?:^|/)(?:admin|swagger|api-docs|openapi\.json|actuator(?:/env|/heapdump|/beans)?|graphql|phpinfo\.php|\.env|\.git(?:/config|/HEAD)?|elmah\.axd|trace\.axd|debug/pprof)(?:/|$|\?)",
    re.I,
)
VERSION_HEADER_RE = re.compile(r"(?:nginx/\d|apache/\d|microsoft-iis/\d|php/\d|express|asp\.net|tomcat/\d|jetty/\d)", re.I)


def _redact(s: str) -> str:
    if not s:
        return ""
    s = str(s)
    if len(s) <= 8:
        return "***"
    return s[:4] + "***" + s[-3:]


def _norm_path(url_or_path: str) -> str:
    if "://" in url_or_path:
        p = urlparse(url_or_path).path or "/"
    else:
        p = url_or_path.split("?")[0] or "/"
    # Normalize numeric/UUID segments for Shadow API matching: /api/users/123 -> /api/users/{id}
    p = re.sub(r"/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?=/|$)", "/{id}", p, flags=re.I)
    p = re.sub(r"/\d+(?=/|$)", "/{id}", p)
    return p.rstrip("/") or "/"


def _headers_to_dict(headers_list: Any) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    if isinstance(headers_list, dict):
        for k, v in headers_list.items():
            out.setdefault(str(k).lower(), []).append(str(v))
    elif isinstance(headers_list, list):
        for h in headers_list:
            if isinstance(h, dict) and "name" in h:
                out.setdefault(str(h["name"]).lower(), []).append(str(h.get("value", "")))
    return out


def _parse_openapi_spec(spec_text: str) -> Dict[str, Any]:
    """Parse OpenAPI/Swagger JSON or YAML (stdlib fallback if PyYAML unavailable)."""
    spec_text = (spec_text or "").strip()
    if not spec_text:
        return {}
    if spec_text.startswith("{"):
        try:
            return json.loads(spec_text)
        except Exception:
            return {}
    try:
        import yaml  # type: ignore
        d = yaml.safe_load(spec_text)
        return d if isinstance(d, dict) else {}
    except Exception:
        # Lightweight YAML path extractor fallback (extracts paths + methods + security)
        paths: Dict[str, Dict[str, Any]] = {}
        in_paths = False
        cur_path = None
        cur_method = None
        for line in spec_text.splitlines():
            if re.match(r"^paths\s*:", line):
                in_paths = True
                continue
            if in_paths and re.match(r"^[a-zA-Z0-9_-]+\s*:", line):
                in_paths = False
                continue
            if not in_paths:
                continue
            m_path = re.match(r"^\s{2}(/[^:\s]+)\s*:", line)
            if m_path:
                cur_path = m_path.group(1).strip("'\"")
                paths.setdefault(cur_path, {})
                cur_method = None
                continue
            m_meth = re.match(r"^\s{4}(get|post|put|patch|delete|options|head)\s*:", line, re.I)
            if m_meth and cur_path:
                cur_method = m_meth.group(1).lower()
                paths[cur_path][cur_method] = {}
                continue
            if cur_path and cur_method and re.match(r"^\s{6}security\s*:", line):
                paths[cur_path][cur_method]["security"] = [{"defined": []}]
        return {"paths": paths}


def _extract_openapi_endpoints(spec: Dict[str, Any]) -> Tuple[Set[Tuple[str, str]], List[Dict[str, Any]]]:
    """Return set of (METHOD, normalized_path) and list of unauthenticated mutating operations."""
    declared: Set[Tuple[str, str]] = set()
    unauth_ops: List[Dict[str, Any]] = []
    global_sec = bool(spec.get("security"))
    for raw_path, methods in (spec.get("paths") or {}).items():
        if not isinstance(methods, dict):
            continue
        np = re.sub(r"\{[^}]+\}", "{id}", str(raw_path).rstrip("/") or "/")
        for m, op in methods.items():
            ml = str(m).lower()
            if ml not in ("get", "post", "put", "patch", "delete", "head", "options"):
                continue
            declared.add((ml.upper(), np))
            if isinstance(op, dict) and ml in ("post", "put", "patch", "delete"):
                op_sec = op.get("security")
                # Explicitly empty security: [] or missing both op & global security
                if (op_sec == []) or (op_sec is None and not global_sec):
                    unauth_ops.append({"method": ml.upper(), "path": raw_path, "summary": op.get("summary", "")})
    return declared, unauth_ops


def _normalize_entries(raw_text: str, input_format: str = "auto") -> Tuple[str, List[Dict[str, Any]], Dict[str, Any]]:
    """
    Detect and normalize HAR, Nginx JSON Access Log, or OpenAPI Spec into a unified list of HTTP flows.
    Returns (detected_format, flows, openapi_spec_dict).
    """
    txt = (raw_text or "").strip()
    if not txt:
        return "empty", [], {}

    fmt = (input_format or "auto").strip().lower()
    spec: Dict[str, Any] = {}
    flows: List[Dict[str, Any]] = []

    # Try JSON first
    parsed_json = None
    if txt.startswith("{") or txt.startswith("["):
        try:
            parsed_json = json.loads(txt)
        except Exception:
            parsed_json = None

    # 1. HAR format
    if fmt == "har" or (isinstance(parsed_json, dict) and isinstance(parsed_json.get("log"), dict) and "entries" in parsed_json["log"]):
        entries = (parsed_json or {}).get("log", {}).get("entries", []) if isinstance(parsed_json, dict) else []
        for e in entries:
            req = e.get("request") or {}
            resp = e.get("response") or {}
            content = resp.get("content") or {}
            flows.append({
                "method": (req.get("method") or "GET").upper(),
                "url": req.get("url") or "",
                "status": int(resp.get("status") or 0),
                "req_headers": _headers_to_dict(req.get("headers") or []),
                "resp_headers": _headers_to_dict(resp.get("headers") or []),
                "resp_body": str(content.get("text") or "")[:65536],
                "mime": str(content.get("mimeType") or ""),
            })
        return "har", flows, {}

    # 2. OpenAPI / Swagger standalone
    if fmt in ("openapi", "swagger") or (
        isinstance(parsed_json, dict) and ("openapi" in parsed_json or "swagger" in parsed_json) and "paths" in parsed_json
    ) or (fmt == "auto" and re.search(r"^(?:openapi|swagger)\s*:", txt, re.M)):
        spec = parsed_json if isinstance(parsed_json, dict) else _parse_openapi_spec(txt)
        return "openapi", [], spec

    # 3. Nginx JSON Access Log (NDJSON or JSON array)
    records = []
    if isinstance(parsed_json, list):
        records = [r for r in parsed_json if isinstance(r, dict)]
    else:
        for line in txt.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    records.append(obj)
            except Exception:
                continue

    if records:
        for r in records:
            req_line = str(r.get("request") or "")
            method = str(r.get("request_method") or r.get("method") or "").upper()
            uri = str(r.get("request_uri") or r.get("uri") or r.get("path") or "")
            if not method and req_line:
                parts = req_line.split()
                if len(parts) >= 2:
                    method, uri = parts[0].upper(), parts[1]
            host = str(r.get("host") or r.get("http_host") or r.get("server_name") or "")
            scheme = str(r.get("scheme") or "https")
            url = uri if uri.startswith("http") else (f"{scheme}://{host}{uri}" if host else uri)
            status = int(r.get("status") or r.get("http_status") or 0)
            resp_h: Dict[str, List[str]] = {}
            if r.get("upstream_http_server") or r.get("server"):
                resp_h["server"] = [str(r.get("upstream_http_server") or r.get("server"))]
            if isinstance(r.get("response_headers"), dict):
                resp_h.update(_headers_to_dict(r["response_headers"]))
            flows.append({
                "method": method or "GET",
                "url": url,
                "status": status,
                "req_headers": _headers_to_dict(r.get("request_headers") or {}),
                "resp_headers": resp_h,
                "resp_body": str(r.get("response_body") or "")[:16384],
                "mime": str(r.get("content_type") or ""),
                "remote_addr": str(r.get("remote_addr") or ""),
            })
        return "nginx_json", flows, {}

    return "unknown", [], {}


def run_passive_audit(
    raw_text: str,
    input_format: str = "auto",
    openapi_text: str = "",
    target_name: str = "passive-target",
    out_dir: Optional[Path] = None,
    extra_plugins: Optional[List[Any]] = None,
) -> Dict[str, Any]:
    """
    Run all 16+ passive security rules against HAR, Nginx JSON access log, and/or OpenAPI spec.
    """
    detected_fmt, flows, inline_spec = _normalize_entries(raw_text, input_format)
    spec = inline_spec or (_parse_openapi_spec(openapi_text) if openapi_text else {})
    declared_eps, unauth_ops = _extract_openapi_endpoints(spec) if spec else (set(), [])

    findings: List[Dict[str, Any]] = []
    seen = set()

    def rec(
        rule_id: str,
        severity: str,
        asvs_chapter: str,
        control_id: str,
        title: str,
        endpoint: str,
        evidence: str,
        cwe: str = "",
        remediation: str = "",
    ):
        fp = hashlib.sha256(f"{rule_id}|{endpoint}|{title}".encode("utf-8", "ignore")).hexdigest()[:12]
        if fp in seen:
            return
        seen.add(fp)
        findings.append({
            "id": fp,
            "rule_id": rule_id,
            "severity": severity.upper(),
            "asvs_chapter": asvs_chapter,
            "control_id": control_id,
            "title": title,
            "endpoint": endpoint[:180],
            "evidence": evidence[:260],
            "cwe": cwe,
            "remediation": remediation,
        })

    # OpenAPI standalone check (PASSIVE-15)
    for op in unauth_ops[:30]:
        rec(
            "PASSIVE-15", "MEDIUM", "V13", "V13.1",
            f"OpenAPI Mutating Endpoint thiếu khai báo Security ({op['method']} {op['path']})",
            f"{op['method']} {op['path']}",
            f"Operation không định nghĩa security scheme (summary: {op.get('summary') or 'N/A'})",
            "CWE-306",
            "Bổ sung security scheme (Bearer/OAuth2/APIKey) vào OpenAPI spec và xác minh middleware xác thực ở backend.",
        )

    hosts_checked_headers: Set[str] = set()
    unique_endpoints: Set[str] = set()

    for flow in flows:
        method = flow["method"]
        url = flow["url"]
        status = flow["status"]
        req_h = flow["req_headers"]
        resp_h = flow["resp_headers"]
        body = flow["resp_body"]
        parsed = urlparse(url) if "://" in url else urlparse("https://local" + (url if url.startswith("/") else "/" + url))
        path_only = parsed.path or "/"
        norm_p = _norm_path(url)
        ep_label = f"{method} {path_only}"
        unique_endpoints.add(ep_label)

        # PASSIVE-16: Plaintext HTTP on non-localhost
        if url.startswith("http://") and parsed.hostname not in ("localhost", "127.0.0.1", "::1"):
            rec(
                "PASSIVE-16", "MEDIUM", "V9", "V9.2",
                "Truyền lưu lượng qua HTTP không mã hóa (Cleartext)",
                ep_label,
                f"URL sử dụng http:// tới host {parsed.hostname}",
                "CWE-319",
                "Bắt buộc chuyển hướng HTTPS (301) và bật HSTS.",
            )

        # PASSIVE-01 & PASSIVE-13: JWT / Sensitive params in URL query string
        qs = parse_qs(parsed.query)
        for qk, qvals in qs.items():
            qkl = qk.lower()
            val_sample = qvals[0] if qvals else ""
            if qkl in SENSITIVE_QUERY_KEYS and val_sample:
                rec(
                    "PASSIVE-13", "HIGH", "V2", "V2.3",
                    f"Truyền tham số nhạy cảm '{qk}' qua URL Query String",
                    ep_label,
                    f"?{qk}={_redact(val_sample)} (có nguy cơ lưu vào Nginx/Proxy log & Referer)",
                    "CWE-598",
                    "Chuyển token/credential sang Authorization header hoặc request body (POST).",
                )
            if JWT_RE.search(val_sample):
                rec(
                    "PASSIVE-01", "HIGH", "V2", "V2.3",
                    "Rò rỉ JWT Token trong URL Query String",
                    ep_label,
                    f"JWT phát hiện ở tham số '{qk}': {_redact(val_sample)}",
                    "CWE-598",
                    "Không bao giờ truyền JWT qua URL; dùng Header Authorization: Bearer hoặc HttpOnly Cookie.",
                )

        # PASSIVE-02: Secrets / API Keys / Private Keys in Response Body
        if body:
            for sname, srx in SECRET_PATTERNS:
                m = srx.search(body)
                if m:
                    matched = m.group(1) if m.lastindex else m.group(0)
                    rec(
                        "PASSIVE-02", "CRITICAL", "V2", "V2.1",
                        f"Rò rỉ bí mật ({sname}) trong HTTP Response",
                        ep_label,
                        f"Redacted match: {_redact(matched)}",
                        "CWE-200",
                        "Loại bỏ hoàn toàn secret/key khỏi response DTO và xoay vòng khóa ngay lập tức.",
                    )

            # PASSIVE-03: PII Exposure (Vietnamese CCCD/CMND or bulk emails)
            m_cccd = PII_CCCD_RE.search(body)
            if m_cccd:
                rec(
                    "PASSIVE-03", "HIGH", "V7", "V7.2",
                    "Rò rỉ dữ liệu định danh PII (CCCD/CMND) trong Response",
                    ep_label,
                    f"Phát hiện trường CCCD/CMND: {_redact(m_cccd.group(1))}",
                    "CWE-359",
                    "Che giấu (mask) số CCCD ở tầng API và chỉ trả về khi người dùng có quyền hợp lệ.",
                )
            emails = set(EMAIL_RE.findall(body))
            if len(emails) >= 15:
                rec(
                    "PASSIVE-03", "MEDIUM", "V7", "V7.2",
                    f"Response trả về hàng loạt địa chỉ Email PII ({len(emails)} email)",
                    ep_label,
                    f"Mẫu phát hiện: {len(emails)} địa chỉ email duy nhất trong 1 response",
                    "CWE-359",
                    "Áp dụng phân trang, tối giản trường DTO và kiểm soát phân quyền xuất dữ liệu.",
                )

            # PASSIVE-09: Stack Trace Exposure
            for st_name, st_rx in STACK_TRACE_PATTERNS:
                m_st = st_rx.search(body)
                if m_st:
                    rec(
                        "PASSIVE-09", "HIGH", "V7", "V7.1",
                        f"Rò rỉ Stack Trace ({st_name}) ra Client",
                        ep_label,
                        f"Snippet: {m_st.group(0)[:140]}",
                        "CWE-209",
                        "Tắt CustomErrors=Off / Debug Mode trên Production, chỉ trả mã lỗi chung cho client.",
                    )

        # PASSIVE-04: Shadow API Detection (against OpenAPI spec)
        if declared_eps and path_only.startswith(("/api", "/v1", "/v2", "/v3", "/graphql", "/rest")):
            if (method, norm_p) not in declared_eps and ("GET", norm_p) not in declared_eps:
                rec(
                    "PASSIVE-04", "HIGH", "V13", "V13.1",
                    f"Shadow API — Endpoint không khai báo trong OpenAPI Spec",
                    ep_label,
                    f"Normalized path '{norm_p}' (HTTP {status}) không tồn tại trong OpenAPI/Swagger",
                    "CWE-1059",
                    "Cập nhật đặc tả OpenAPI hoặc vô hiệu hóa endpoint thừa/ẩn nếu không còn sử dụng.",
                )

        # PASSIVE-05 / 06 / 07: Cookie Security Flags
        for raw_ck in resp_h.get("set-cookie", []):
            ck_name = raw_ck.split("=", 1)[0].strip()
            ck_low = raw_ck.lower()
            if SENSITIVE_COOKIE_RE.search(ck_name):
                if "httponly" not in ck_low:
                    rec(
                        "PASSIVE-05", "HIGH", "V3", "V3.1",
                        f"Cookie phiên '{ck_name}' thiếu cờ HttpOnly",
                        ep_label,
                        f"Set-Cookie: {ck_name}=*** (thiếu HttpOnly)",
                        "CWE-1004",
                        "Thêm thuộc tính HttpOnly cho mọi cookie phiên/xác thực để chống đánh cắp qua XSS.",
                    )
                if "secure" not in ck_low:
                    rec(
                        "PASSIVE-06", "HIGH", "V3", "V3.1",
                        f"Cookie phiên '{ck_name}' thiếu cờ Secure",
                        ep_label,
                        f"Set-Cookie: {ck_name}=*** (thiếu Secure)",
                        "CWE-614",
                        "Thêm thuộc tính Secure để cookie chỉ được gửi qua kết nối HTTPS.",
                    )
                if "samesite" not in ck_low or ("samesite=none" in ck_low and "secure" not in ck_low):
                    rec(
                        "PASSIVE-07", "MEDIUM", "V3", "V3.1",
                        f"Cookie phiên '{ck_name}' thiếu hoặc cấu hình SameSite yếu",
                        ep_label,
                        f"Set-Cookie: {ck_name}=*** (thiếu SameSite=Lax/Strict)",
                        "CWE-1275",
                        "Thiết lập SameSite=Lax hoặc Strict để chống tấn công CSRF.",
                    )

        # PASSIVE-08: CORS Wildcard / Origin Reflection + Credentials
        acao = (resp_h.get("access-control-allow-origin") or [""])[0].strip()
        acac = (resp_h.get("access-control-allow-credentials") or [""])[0].strip().lower()
        if acao == "*" and acac == "true":
            rec(
                "PASSIVE-08", "CRITICAL", "V14", "V14.2",
                "CORS Wildcard (*) kết hợp Access-Control-Allow-Credentials: true",
                ep_label,
                f"ACAO: {acao} | ACAC: {acac}",
                "CWE-942",
                "Không kết hợp wildcard với credentials; dùng allowlist domain cụ thể.",
            )
        elif acao and acac == "true" and req_h.get("origin") and acao == req_h["origin"][0] and "null" in acao.lower():
            rec(
                "PASSIVE-08", "HIGH", "V14", "V14.2",
                "CORS tin tưởng Origin 'null' kèm Credentials",
                ep_label,
                f"ACAO: {acao} | ACAC: {acac}",
                "CWE-942",
                "Chặn Origin: null trong cấu hình CORS.",
            )

        # PASSIVE-10: Server / Framework Version Disclosure
        for hdr in ("server", "x-powered-by", "x-aspnet-version"):
            for val in resp_h.get(hdr, []):
                if VERSION_HEADER_RE.search(val):
                    rec(
                        "PASSIVE-10", "LOW", "V14", "V14.3",
                        f"Lộ thông tin phiên bản Server/Framework qua header '{hdr}'",
                        ep_label,
                        f"{hdr}: {val}",
                        "CWE-200",
                        "Tắt server_tokens trên Nginx / xóa header X-Powered-By trên IIS/Express.",
                    )

        # PASSIVE-11: Missing Security Headers (evaluate once per host on HTML/API 200 responses with headers)
        host_key = parsed.hostname or "default"
        if resp_h and status in (200, 201, 302) and host_key not in hosts_checked_headers:
            hosts_checked_headers.add(host_key)
            missing = []
            if "x-content-type-options" not in resp_h:
                missing.append("X-Content-Type-Options")
            if "x-frame-options" not in resp_h and "frame-ancestors" not in " ".join(resp_h.get("content-security-policy", [])):
                missing.append("X-Frame-Options/CSP-frame-ancestors")
            if "content-security-policy" not in resp_h:
                missing.append("Content-Security-Policy")
            if url.startswith("https://") and "strict-transport-security" not in resp_h:
                missing.append("Strict-Transport-Security")
            if missing:
                rec(
                    "PASSIVE-11", "MEDIUM", "V14", "V14.1",
                    f"Thiếu Security Headers quan trọng ({len(missing)} header)",
                    ep_label,
                    f"Thiếu: {', '.join(missing)}",
                    "CWE-693",
                    "Bổ sung HSTS, CSP, X-Content-Type-Options: nosniff và X-Frame-Options: DENY/SAMEORIGIN tại Nginx/WAF.",
                )

        # PASSIVE-12: Sensitive JSON/Auth response missing Cache-Control: no-store
        if ("json" in flow["mime"].lower() or path_only.startswith("/api")) and req_h.get("authorization") and status == 200:
            cc = " ".join(resp_h.get("cache-control", [])).lower()
            if "no-store" not in cc:
                rec(
                    "PASSIVE-12", "MEDIUM", "V8", "V8.2",
                    "API có xác thực thiếu header Cache-Control: no-store",
                    ep_label,
                    f"Cache-Control hiện tại: '{cc or '(trống)'}'",
                    "CWE-524",
                    "Thiết lập Cache-Control: no-store, no-cache cho mọi API trả về dữ liệu người dùng.",
                )

        # PASSIVE-14: Sensitive Endpoint Returning 200 OK
        if status == 200 and SENSITIVE_PATH_RE.search(path_only):
            rec(
                "PASSIVE-14", "HIGH", "V4", "V4.2",
                f"Endpoint nhạy cảm mở công khai (HTTP 200 OK)",
                ep_label,
                f"HTTP 200 trên đường dẫn nhạy cảm: {path_only}",
                "CWE-284",
                "Chặn truy cập công khai tại Nginx/WAF hoặc yêu cầu VPN/RBAC chặt chẽ.",
            )

        # Run Hot-Reload Passive Plugins (Pha 4)
        for plug in (extra_plugins or []):
            try:
                hits = plug(flow)
                for h in (hits or []):
                    rec(
                        h.get("rule_id", "PLUGIN-PASSIVE"),
                        h.get("severity", "MEDIUM"),
                        h.get("asvs_chapter", "V14"),
                        h.get("control_id", "V14.1"),
                        h.get("title", "Custom Plugin Finding"),
                        ep_label,
                        h.get("evidence", ""),
                        h.get("cwe", ""),
                        h.get("remediation", ""),
                    )
            except Exception:
                pass

    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    findings.sort(key=lambda x: (sev_rank.get(x["severity"], 9), x["rule_id"]))

    by_sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1

    result = {
        "schema_version": "aisec-passive-v7.5",
        "target": target_name,
        "detected_format": detected_fmt,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "stats": {
            "flows_analyzed": len(flows),
            "unique_endpoints": len(unique_endpoints),
            "openapi_endpoints_declared": len(declared_eps),
            "total_findings": len(findings),
            "by_severity": by_sev,
        },
        "findings": findings,
    }

    md_lines = [
        f"# Báo cáo Kiểm toán Thụ động (Passive Flow / HAR / Log Auditor — v7.5.0)",
        f"- **Mục tiêu:** `{target_name}`",
        f"- **Định dạng đầu vào:** `{detected_fmt}` | **Tác động Production:** `0% (Passive Read-Only)`",
        f"- **Số luồng HTTP đã phân tích:** `{len(flows)}` | **Endpoint duy nhất:** `{len(unique_endpoints)}` | **OpenAPI khai báo:** `{len(declared_eps)}`",
        f"- **Tổng phát hiện:** `{len(findings)}` (CRITICAL: `{by_sev['CRITICAL']}`, HIGH: `{by_sev['HIGH']}`, MEDIUM: `{by_sev['MEDIUM']}`, LOW: `{by_sev['LOW']}`)",
        "",
        "## Danh sách Phát hiện",
        "",
    ]
    if not findings:
        md_lines.append("> Không phát hiện vấn đề bảo mật nào trong dữ liệu lưu lượng đã nạp.")
    else:
        md_lines.append("| Mức độ | Rule | ASVS | Endpoint | Mô tả | Bằng chứng (đã che bí mật) |")
        md_lines.append("|---|---|---|---|---|---|")
        for f in findings:
            md_lines.append(
                f"| **{f['severity']}** | `{f['rule_id']}` | `{f['control_id']}` | `{f['endpoint']}` | {f['title']} | {f['evidence']} |"
            )

    md_text = "\n".join(md_lines)
    result["markdown"] = md_text

    if out_dir:
        out_dir = Path(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "07f_passive_har_audit.json").write_text(
            json.dumps({k: v for k, v in result.items() if k != "markdown"}, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        (out_dir / "07f_passive_har_audit.md").write_text(md_text, encoding="utf-8")

    return result

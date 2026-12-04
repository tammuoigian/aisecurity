"""
Hot-Reload Passive Plugin Example (v7.5.0)
Detects debug/profiling headers leaked by ERP/API gateways on Production.
"""

def check_flow(flow: dict) -> list:
    hits = []
    headers = flow.get("resp_headers") or {}
    for dbg_hdr in ("x-debug-token", "x-debug-token-link", "x-erp-trace", "x-aspnetmvc-version"):
        if dbg_hdr in headers:
            hits.append({
                "rule_id": "PLUGIN-DEBUG-HDR",
                "severity": "MEDIUM",
                "asvs_chapter": "V14",
                "control_id": "V14.3",
                "title": f"Lộ Header Debug/Profiler '{dbg_hdr}' trên Production",
                "evidence": f"{dbg_hdr}: {str(headers[dbg_hdr])[:80]}",
                "cwe": "CWE-215",
                "remediation": "Tắt chế độ Debug/Profiler và xóa header gỡ lỗi tại Nginx Reverse Proxy.",
            })
    return hits

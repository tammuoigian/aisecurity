"""
Hot-Reload Passive HAR Plugin (ACEFOODS v14.0 — 0% Production Load)
Detects potential ERP/DMS business-logic tampering fields sent from client
(negative price/discount, client-supplied isApproved/totalAmount/role)
and missing Authorization on sensitive ERP/DMS API endpoints.
"""

SENSITIVE_CLIENT_FIELDS = (
    '"isapproved":true',
    '"is_approved":true',
    '"approved":true',
    '"role":"admin"',
    '"isadmin":true',
    '"discount":-',
    '"price":-',
    '"unitprice":-',
    '"totalamount":-',
)


def check_flow(flow: dict) -> list:
    hits = []
    url = str(flow.get("url") or "")
    url_l = url.lower()
    req_body = str(flow.get("req_body") or "").lower().replace(" ", "")
    req_headers = {str(k).lower(): str(v) for k, v in (flow.get("req_headers") or {}).items()}
    status = int(flow.get("status") or 0)

    # 1. Detect suspicious client-controlled business logic / approval / negative price fields
    for marker in SENSITIVE_CLIENT_FIELDS:
        if marker in req_body:
            hits.append({
                "rule_id": "PLUGIN-ERP-DMS-LOGIC-01",
                "severity": "HIGH",
                "asvs_chapter": "V11",
                "control_id": "V11.1",
                "title": f"Payload ERP/DMS chứa trường nhạy cảm do Client gửi ({marker})",
                "evidence": f"{url[:90]} | matched={marker}",
                "cwe": "CWE-840",
                "remediation": "Tính lại đơn giá/chiết khấu/trạng thái duyệt 100% ở phía Server từ bảng giá DB và Claims phiên đăng nhập; dùng DTO whitelist bỏ qua trường nhạy cảm từ client.",
            })
            break

    # 2. Detect sensitive ERP/DMS order/invoice endpoints returning 200 without Authorization or Cookie
    if status == 200 and any(k in url_l for k in ("/api/order", "/api/invoice", "/api/dms", "/exportpdf", "/getinvoice")):
        has_auth = bool(req_headers.get("authorization") or req_headers.get("cookie"))
        if not has_auth:
            hits.append({
                "rule_id": "PLUGIN-ERP-DMS-AUTH-02",
                "severity": "HIGH",
                "asvs_chapter": "V4",
                "control_id": "V4.1",
                "title": "Endpoint ERP/DMS nhạy cảm trả HTTP 200 không kèm Authorization/Cookie",
                "evidence": f"HTTP 200 without Auth/Cookie -> {url[:100]}",
                "cwe": "CWE-306",
                "remediation": "Bắt buộc kiểm tra JWT/Session hợp lệ và ràng buộc quyền sở hữu chi nhánh trên mọi endpoint đơn hàng/hóa đơn.",
            })
    return hits

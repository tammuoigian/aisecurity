---
id: jwt-cors-vn-pii-nd13
name: JWT, CORS & Vietnam PII Protection (Nghị định 13/2023/NĐ-CP)
description: Verify API token hygiene, cookie security flags, strict CORS policies, and masking of Vietnamese PII (CCCD, MST, bank accounts).
stacks: [api, owasp, dotnet, nodejs]
mitre_attack: [T1550.001, T1530, T1190]
mitre_d3fend: [D3-AC, D3-SICA, D3-ED]
nist_csf: [PR.DS-01, PR.DS-02, GV.OC-03]
asvs_focus: [V3, V6, V8, V14]
triggers: [jwt, cors, pii, cccd, nghi dinh 13, cookie, hsts, secret]
---
# JWT, CORS & Vietnam PII Protection (Nghị định 13/2023/NĐ-CP)

## Mục tiêu
Ngăn chặn rò rỉ dữ liệu cá nhân (CCCD 12 số, STK, mật khẩu), lộ JWT trong URL/log và cấu hình CORS nguy hiểm trên API ERP/Web.

## Plugin liên kết trong Tab 9
- `passive_erp_vn_pii_leak.yaml`
- `passive_jwt_weak_check.py`
- `passive_modern_headers_cors.py`
- `passive_secret_token_leak.py`

## Tiêu chí đạt chuẩn
1. Không truyền `token`/`jwt` qua URL query string; từ chối `alg: none`.
2. Cookie xác thực có đủ `HttpOnly; Secure; SameSite=Lax/Strict`.
3. Không bao giờ trả `Access-Control-Allow-Origin: *` kèm `Access-Control-Allow-Credentials: true`.
4. Mask dữ liệu CCCD/STK ở tầng DTO trước khi xuất JSON/log.

---
id: owasp-api-top10
name: OWASP API Top 10 (2023) Defensive Audit
description: Check BOLA/IDOR, broken auth, mass assignment, SSRF, shadow APIs, Swagger/OpenAPI exposure, and rate limits.
stacks: [api, owasp, dotnet, nodejs]
mitre_attack: [T1190, T1550, T1212]
mitre_d3fend: [D3-AC, D3-NTF, D3-SICA]
nist_csf: [PR.AA-05, PR.DS-01, DE.AE-02]
asvs_focus: [V2, V3, V4, V13]
triggers: [api, bola, idor, swagger, openapi, graphql, shadow api]
---
# OWASP API Security Top 10 (2023) Defensive Audit Skill

## Mục tiêu kiểm toán
Phát hiện lỗ hổng logic API, Shadow API và rò rỉ dữ liệu qua kết hợp SAST + Passive HAR/OpenAPI Auditor.

## Điểm kiểm tra trọng yếu (Defensive Checklist)
1. **API1 — BOLA / IDOR (V4.1):** Kiểm tra đối tượng sở hữu (`owner_id`, `tenant_id`) trên mọi thao tác `GET/PUT/DELETE /api/*/{id}`.
2. **API2 — Broken Authentication (V2.3, V3.2):** Không truyền JWT/API Key qua URL query; kiểm tra thuật toán ký JWT (`alg: none`), thời hạn token.
3. **API3 — Broken Object Property Level Authorization (V7.2):** Không trả thừa trường nhạy cảm (CCCD, password_hash, internal_role) trong JSON response (Mass Assignment / Excessive Data Exposure).
4. **API8 — Security Misconfiguration (V14.1, V14.2):** Rà soát CORS, Cache-Control: no-store cho API có xác thực, tắt Stack Trace.
5. **API9 — Improper Inventory Management (V13.1):** Đối chiếu HAR / Nginx Access Log với OpenAPI/Swagger để phát hiện Shadow API và Zombie API (`/v1/` cũ).

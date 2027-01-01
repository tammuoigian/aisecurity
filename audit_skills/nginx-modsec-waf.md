---
id: nginx-modsec-waf
name: Nginx, ModSecurity v3 & OWASP CRS WAF
description: Tune ModSecurity 3.0, OWASP CRS 4.x, CrowdSec rate limiting, AI Labyrinth deception, and proxy headers.
stacks: [nginx, haproxy, waf]
mitre_attack: [T1190, T1595.002, T1498]
mitre_d3fend: [D3-NTF, D3-ITF, D3-DN]
nist_csf: [PR.IR-01, DE.AE-02, RS.MI-01]
asvs_focus: [V9, V14]
triggers: [nginx, modsecurity, crs, waf, proxyha, rate-limit, crowdsec]
---
# Nginx Reverse Proxy & ModSecurity WAF Hardening Skill

## Mục tiêu kiểm toán
Kiểm toán lớp biên Nginx/HAProxy và ModSecurity CRS nhằm tối ưu phòng thủ, chống rò rỉ thông tin và đảm bảo tương thích TLS đa thiết bị.

## Điểm kiểm tra trọng yếu (Defensive Checklist)
1. **TLS & Android Cross-Chain (V9.1):** Bắt buộc `TLSv1.2 TLSv1.3`, tắt cipher CBC/RC4/3DES, kiểm tra đủ 3-cert fullchain tương thích Android/iOS cũ.
2. **Security Headers & CORS (V14.1, V14.2):** Bắt buộc `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options`, `Content-Security-Policy`; cấm `Access-Control-Allow-Origin: *` đi kèm `Credentials: true`.
3. **Server Tokens & Sensitive Paths (V4.2, V14.3):** Bật `server_tokens off;`, chặn truy cập `/.git`, `/.env`, `/swagger`, `/actuator`, `/server-status`.
4. **Rate Limiting & Bot Protection (V2.2):** Cấu hình `limit_req_zone` cho `/login`, `/api/auth`, chặn User-Agent scanner tự động.
5. **Passive JSON Access Logging (V7.2):** Chuẩn hóa log JSON (`erp_access.json`) không ghi mật khẩu/token nhưng đủ dữ liệu cho Passive Auditor & Wazuh SOC.

---
id: crowdsec-falco-ebpf-tuning
name: CrowdSec WAAP & Falco eBPF Runtime Tuning
description: Tune CrowdSec route-specific rate limits, reduce Falco eBPF noise on container healthchecks, and correlate alerts into Wazuh v5.0.0.
stacks: [nginx, docker, ubuntu, linux]
mitre_attack: [T1190, T1595.002, T1059.004, T1611]
mitre_d3fend: [D3-NTF, D3-PSA, D3-EAL]
nist_csf: [DE.CM-01, DE.AE-02, RS.MI-01]
asvs_focus: [V7, V14]
triggers: [crowdsec, falco, ebpf, web-marketing, 10.7.0.17, rate-limit, bouncer]
---
# CrowdSec WAAP & Falco eBPF Runtime Tuning

## Mục tiêu
Ngăn dò quét/brute-force tốc độ cao trên `ProxyHA-01/02` và phát hiện hành vi container bất thường trên `Web-Marketing (10.7.0.17)` với tỷ lệ báo giả thấp.

## Danh mục kiểm tra
1. **CrowdSec:** Kiểm tra `cscli metrics`, `cscli decisions list`, phân tách ngưỡng tốc độ cho `/login`, `/api/` và tài nguyên tĩnh.
2. **Falco `modern_ebpf`:** Loại trừ healthcheck chuẩn (vd `pg_isready`), giữ nguyên cảnh báo shell tương tác / ghi file `/etc` / đọc secret trong container.
3. **Liên thông Wazuh v5.0.0:** Xác nhận log CrowdSec/Falco đẩy về `siemace (10.7.0.3)` và gắn thẻ `MITRE T-code`.

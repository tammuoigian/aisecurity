---
id: mssql-dlp-ple-audit
name: MSSQL Memory, Performance & Server-Side DLP Audit
description: Read-only audit of SQL Server max server memory, PLE, Buffer Cache Hit Ratio, Native Audit DLP 33205, and unauthorized remote tools on DB host.
stacks: [mssql, windows-app, dlp]
mitre_attack: [T1530, T1041, T1078]
mitre_d3fend: [D3-DAM, D3-AC, D3-FE]
nist_csf: [PR.DS-01, DE.CM-01, PR.IR-01]
asvs_focus: [V6, V8]
triggers: [mssql, acefoodsdb, ple, max server memory, dlp, 33205, db-sse, 10.7.0.8]
---
# MSSQL Memory, Performance & Server-Side DLP Audit

## Mục tiêu
Đảm bảo `DB-SSE (10.7.0.8)` vừa chạy tối ưu (không hụt RAM cho OS/Wazuh/Sysmon), vừa chặn rò rỉ dữ liệu ở tầng Server mà không cần cài DLP kiểu workstation.

## Danh mục kiểm tra chỉ-đọc
1. **Bộ nhớ SQL Server (PerfMon không cần `sa`):**
   - `Total Server Memory` <= `max server memory (MB)` (đặt `45056 MB` trên máy `56 GB` để chừa `~12 GB` OS).
   - `Page Life Expectancy (PLE)` > `300s` · `Buffer Cache Hit Ratio` >= `99%` · `Memory Grants Pending` = `0`.
2. **DLP tầng DB:** Bật **SQL Server Native Audit (`33205`)** + **Canarytoken** tài liệu mồi.
3. **Bề mặt thoát dữ liệu:** Rà soát gỡ/tắt `GoogleDriveFS`, `UltraViewer_Desktop` khỏi máy chủ DB lõi nếu không bắt buộc.

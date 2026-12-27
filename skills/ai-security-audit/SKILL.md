---
name: ai-security-audit
description: Defensive White-Box, Grey-Box, Passive HAR/Log, OWASP AIVSS v1.0 (13/13 Conformance, RH:X), AIDR-Lite v2 (Prompt Gateway ALLOW/REDACT/BLOCK, ASI01-ASI10, Semantic DLP 0đ), Zero-Key CVE Triage (NVD+EPSS+CISA KEV Hard Override+SSVC v2), SQLite WAL Job State & Orphan Reaper, Dual Graph Memory (Fact->proves->Finding), Zero-Intent Planner v14, OCSF-lite v1.3, 17 MITRE/D3FEND/NIST/ATLAS Playbooks, 15 Hot-Reload Plugins, Wazuh v5.0.0 Read-Only Bridge (alerts/agents/vulnerabilities/FIM), SCA Reachability, NOC 8/8 Production Monitor, NetAlertX LAN MAC/ARP, Velociraptor Go DFIR, MISP, TheHive 5, and Local/Colab GPU Auto-Failover powered by ACEFOODS AI Security Audit Platform (v14.0) & mcp-aisecurityaudit (50 MCP Tools). Use when auditing source code, servers, containers, web surfaces, HAR/Nginx logs, git diffs, CVEs/SBOMs, CBOM/PQC, DFIR hunts, or OWASP LLM/MCP/Agentic systems with zero source-code leakage.
---

# AI Security Audit Skill (v14.0 — 50 MCP Tools · OWASP AIVSS v1.0 · AIDR-Lite v2 · Dual Graph · 17 MITRE Playbooks · 15 Plugins)

Use this skill to operate **100% defensive, evidence-based security audits & SOC monitoring** via **`mcp-aisecurityaudit` (50 MCP Tools)** connected to `http://10.7.0.3:2810` (`siemace`).

> **Authorization & Zero-Hallucination Gate:** ONLY scan targets authorized in the active **RoE Policy Gate** (`aisec_roe_policy`). Never fabricate CVEs or findings without direct `File:Line`, HTTP receipt, or `Fact --proves--> Finding` evidence in Dual Graph Memory. Never commit secrets, and keep `10.7.0.19` (Lab/Ollama) & `smokyace.vn` excluded from ACEFOODS Production NOC/reports.

---

## 1. Bộ Công Cụ Trọng Tâm Của `v14.0` (50 MCP Tools Tổng Cộng)

| Tool MCP | API Backend (`10.7.0.3:2810`) | Chức năng chính |
| :--- | :--- | :--- |
| `aisec_aivss_fixtures()` | `GET /api/aivss/fixtures` | Kiểm định `13/13` chuẩn **OWASP AIVSS v1.0** Table 15 (`no U=4`, `BOD 26-04`) |
| `aisec_aivss_score(...)` | `POST /api/aivss/score` | Chấm điểm định tính `LC/CP/AP/RH/ES` → `Effect Class (A2>A1>AX>A0)`, `Table 11/12`, `RH:X` |
| `aisec_aidr_inventory()` | `GET /api/aidr/inventory` | Kiểm kê `AI-BOM` (`17` Playbooks, `15` Plugins, `ASI01–ASI10`, Negative Test `RH:X`) |
| `aisec_aidr_inspect(...)` | `POST /api/aidr/inspect` | Cổng Prompt Gateway (`ALLOW / REDACT / BLOCK`) + Semantic DLP (0đ) + nhãn AIVSS |
| `aisec_dual_graph_summary()` | `GET /api/graph/summary` | Trạng thái `Dual Graph Memory` (`20` nút tài sản Prod, `Fact → proves → Finding`) |
| `aisec_planner_cycle()` | `GET /api/graph/plan` | Chạy `Zero-Intent Planner v14` chỉ-đọc trên `.3` (không giữ công cụ thực thi) |
| `aisec_noc_monitor(refresh)` | `GET /api/monitor` | Giám sát sống **8/8 máy chủ Production · 10/10 Domain HTTP 200 · 6/6 SOC UP** |
| `aisec_wazuh_agents()` | `GET /api/wazuh/agents` | Kiểm kê `8/8` Wazuh `v5.0.0` agents (`wazuh:read` chỉ-đọc) |
| `aisec_wazuh_alerts(...)` | `GET /api/wazuh/alerts` | Truy vấn cảnh báo Wazuh `v5.0.0` theo giờ, level & MITRE ATT&CK (`wazuh:read`) |
| `aisec_wazuh_vulnerabilities(...)` | `GET /api/wazuh/vulnerabilities` | Tổng hợp CVE từ Wazuh `v5.0.0` (`wazuh:read`) |
| `aisec_wazuh_fim_events(...)` | `GET /api/wazuh/fim` | Theo dõi thay đổi tệp tin (FIM/syscheck) trên `.5/.21/.6/.7/.8` (`wazuh:read`) |
| `aisec_cve_triage(cve_id, ...)` | `POST /api/cve/triage` | Tra cứu NVD + EPSS + CISA KEV Hard Override (`≥76 CRITICAL`) + SSVC v2 (`0đ`, Zero-Key) |
| `aisec_cve_batch_prioritize(...)` | `POST /api/cve/prioritize` | Xếp hạng tối đa 25 CVE (từ Trivy/Wazuh) thành `P0 (Act) / P1 (Attend) / P2 (Track)` |

---

## 2. Runbook 3 Bước: Tái Kết Nối MCP Vào Antigravity Sau Khi Cài Lại Máy SIEM (`10.7.0.3`)

Khi cài lại máy SIEM hoặc đổi máy trạm quản trị:

1. **Lấy `mcp_api_key` mới trên máy SIEM (`10.7.0.3`)** *(không bao giờ lưu key vào Git)*:
   ```bash
   sudo jq -r '.mcp_api_key' /opt/acefoods-aisecurity-v8/web/auth.json
   ```
2. **Cập nhật `mcp-aisecurityaudit` trong `C:\Users\<USER>\.gemini\antigravity\mcp_config.json`:**
   ```json
   {
     "mcpServers": {
       "mcp-aisecurityaudit": {
         "command": "python",
         "args": ["d:\\IT-ACEFOODS\\ERP\\aisecurity-v8\\mcp\\server.py"],
         "env": {
           "AISEC_URL": "http://10.7.0.3:2810",
           "AISEC_API_KEY": "<DAN_MCP_API_KEY_VUA_LAY>"
         }
       }
     }
   }
   ```
3. **Chạy Self-Check 2 giây** để xác nhận kết nối thông suốt trước khi mở Antigravity:
   ```powershell
   $env:AISEC_URL="http://10.7.0.3:2810"
   $env:AISEC_API_KEY="<DAN_MCP_API_KEY_VUA_LAY>"
   python d:\IT-ACEFOODS\ERP\aisecurity-v8\mcp\server.py --self-check
   ```
   Kết quả chuẩn: `"ok": true`, `"health_version": "14.0.0-purple"`, `"aivss_fixtures": "13/13"`, `"servers_up": 8`.

---

## 3. Quy Trình Kiểm Toán Nhanh (`aisec_scan_local_dir` & 6 Pha)

- **Quét 1 thư mục bất kỳ:** `aisec_scan_local_dir(local_path=..., project_name=..., mode="quick")` → theo dõi `aisec_job_status(job_id)` → `aisec_get_report_summary(report_tag)` → ký Ed25519 bằng `aisec_verify_evidence_bundle(report_tag, sign_if_missing=True)`.
- **Kiểm toán 0% tải Production:** `aisec_passive_har_audit(...)` + `aisec_opplan_run(...)` (nạp `16` MITRE Playbooks & `11` Hot-Reload Plugins).
- **Chấm điểm & Phòng vệ AI Agent:** `aisec_aidr_inventory()` + `aisec_aidr_inspect(...)` + `aisec_aivss_score(...)`.
- **Giám sát & Điều tra SOC:** `aisec_noc_monitor()` → `aisec_threat_intel_sync_and_match(...)` → `aisec_velociraptor_hunt(...)` → `aisec_ir_case_manage(...)`.
- **Xuất báo cáo:** Tab 6 (`http://10.7.0.3:2810`) hỗ trợ **PDF A4**, **Excel 7-Sheet**, **SARIF 2.1.0**, **SBOM/CBOM CycloneDX**.

---

## References
- `references/agent-role-playbook.md` — Phân vai 6 AI Agents (Red/Blue Cluster), ranh giới Human-in-the-Loop & Cẩm nang 1 phút theo tình huống thực tế.
- `references/playbooks-14.md` — Danh mục Playbooks & quy tắc Semgrep/Taint/OWASP-LLM.
- `references/7-question-gate.md` — 7-Question Validation Gate & ánh xạ CWE/CVSS.
- `references/install-all-agents.md` — Hướng dẫn cài đặt MCP & tái kết nối SIEM cho Antigravity, Claude Code, Codex, OpenCode, Cursor.

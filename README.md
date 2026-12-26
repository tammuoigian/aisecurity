# 🛡️ ACEFOODS AI Security Audit & Zero-Trust Agentic SOC Platform (`v14.0`)

**Nền tảng Kiểm toán Bảo mật Đa tầng & Vận hành SOC Tự động — 100% Phòng thủ (Defensive-Only) · Zero Source-Code Leakage · Zero-Secret Repo · 12 Tabs Web Portal (`http://10.7.0.3:2810`) · `50` MCP Tools (`Wazuh v5.0.0` Read-Only Bridge 8/8 Active + Zero-Key CVE EPSS/KEV Triage) · `OWASP AIVSS v1.0` (`13/13` PASS · `RH:X`) · SQLite WAL Job State & Orphan Reaper · Dual Graph Memory (`Fact → proves → Finding`) · Zero-Intent Planner · `AIDR-Lite v2` · `OCSF-lite v1.3` · `17` MITRE Playbooks · `15` Hot-Reload Plugins · `SCA Reachability` · `Semantic DLP` · `X-ACEFOODS-Audit` & Consent Receipt · Ollama Local (0đ).**

> **Phạm vi giám sát Production (chuẩn tách biệt nghiêm ngặt):**
> - Bao gồm **8 máy chủ Production** (`10.7.0.1`, `.3`, `.5`, `.21`, `.6`, `.7`, `.8`, `.17`), **10 Domain HTTPS**, **6 dịch vụ SOC lõi** và **TrueNAS Vault** (`UDP 514 Syslog`).
> - Tách biệt độc lập khỏi hệ thống Production: máy lab **`10.7.0.19`** *(chỉ dùng nghiên cứu/ARTEX độc lập & endpoint Ollama nội bộ)* và domain **`smokyace.vn`**.

---

## 1. Sơ Đồ Kiến Trúc Tổng Thể (`v14.0` — 7 Lớp Phòng Thủ & Hạ Tầng Mạng)

### 0. Mindmap Tổng thể Nền tảng AI Security Audit (`v14.0` — `http://10.7.0.3:2810`)
![Mindmap Tổng thể AI Security Audit ACEFOODS v14](docs/images/09_ACEFOODS_AI_Security_Audit_Mindmap_v14.png)
> 📐 File gốc Draw.io (chỉnh sửa trực tiếp): [09_ACEFOODS_AI_Security_Audit_Mindmap_v14.drawio](docs/diagrams/09_ACEFOODS_AI_Security_Audit_Mindmap_v14.drawio)

### A. Sơ đồ Mạng & Hạ tầng Tổng thể (`v14`)
![Sơ đồ Mạng & Hạ tầng ACEFOODS v14](docs/images/01_ACEFOODS_So_Do_Mang_Ha_Tang_v14.png)
> 📐 File gốc Draw.io (chỉnh sửa trực tiếp): [01_ACEFOODS_So_Do_Mang_Ha_Tang_v14.drawio](docs/diagrams/01_ACEFOODS_So_Do_Mang_Ha_Tang_v14.drawio)

### A2. Mindmap Hạ tầng Mạng Production (`v14` — Nhìn nhanh 5 giây)
![Mindmap Hạ tầng Mạng ACEFOODS v14](docs/images/07_ACEFOODS_Network_Mindmap_v14.png)
> 📐 File gốc Draw.io (chỉnh sửa trực tiếp): [07_ACEFOODS_Network_Mindmap_v14.drawio](docs/diagrams/07_ACEFOODS_Network_Mindmap_v14.drawio)

### B. Mô hình Bảo mật 7 Lớp Phòng thủ Chiều sâu (`v14`)
![Mô hình Bảo mật 7 Lớp ACEFOODS v14](docs/images/02_ACEFOODS_Mo_Hinh_Bao_Mat_7_Lop_v14.png)
> 📐 File gốc Draw.io (chỉnh sửa trực tiếp): [02_ACEFOODS_Mo_Hinh_Bao_Mat_7_Lop_v14.drawio](docs/diagrams/02_ACEFOODS_Mo_Hinh_Bao_Mat_7_Lop_v14.drawio)

### B2. Mindmap Phòng thủ 7 Lớp Chiều sâu (`v14` + `AIDR-Lite v2` + `OWASP AIVSS v1.0`)
![Mindmap Bảo mật 7 Lớp ACEFOODS v14](docs/images/08_ACEFOODS_7Layer_Security_Mindmap_v14.png)
> 📐 File gốc Draw.io (chỉnh sửa trực tiếp): [08_ACEFOODS_7Layer_Security_Mindmap_v14.drawio](docs/diagrams/08_ACEFOODS_7Layer_Security_Mindmap_v14.drawio)

---

## 2. Luồng AI Agent, `Dual Graph Memory` & `Planner Zero-Intent` (`v14`)

![Mô hình AI Agent Dual-Graph ACEFOODS v14](docs/images/03_ACEFOODS_Mo_Hinh_AI_Agent_DualGraph_v14.png)
> 📐 File gốc Draw.io (chỉnh sửa trực tiếp): [03_ACEFOODS_Mo_Hinh_AI_Agent_DualGraph_v14.drawio](docs/diagrams/03_ACEFOODS_Mo_Hinh_AI_Agent_DualGraph_v14.drawio)

---

## 3. Quy Trình Ứng Cứu Sự Cố (IR) & Nạp Nóng Plugin Store

```mermaid
sequenceDiagram
    participant E as "Edge/Host (Wazuh v5.0 / WAF / Canary)"
    participant S as "siemace (10.7.0.3:2810)"
    participant A as "AI Agent (Ollama 0đ / Colab)"
    participant T as "Quản trị An ninh (Telegram)"
    participant H as "TheHive 5 & MISP"

    E->>S: Đẩy sự kiện thật (Log / Sysmon / Honeypot / WAF 403)
    S->>A: Tương quan ngữ cảnh + lọc PII + dựng Storyline
    A-->>S: Đề xuất mức độ P0–P3 & bản vá cấu hình (Unified Diff)
    S->>H: Tạo Alert/Case TheHive 5 + đồng bộ IOC sang MISP
    S->>T: Gửi cảnh báo + bằng chứng gốc & nút /soar_ban (Ed25519 Lease)
    T->>S: Xác nhận /approve (Single-Use Lease, TTL 90s)
    S->>E: Chặn IP trên ProxyHA / CrowdSec + ghi chuỗi Audit Ledger
```

### Quy trình Nạp nóng Plugin Store (Tab 9 — `0` giây restart)
```text
[Nhập Rule .yaml / .yml / .py]
        │
        ▼
[AST Sandbox Validator] ──(Vi phạm os/subprocess/socket/open/eval)──► [Từ chối & báo lý do]
        │
     (Hợp lệ)
        ▼
[Hot-Reload vào Passive Auditor (0s restart)] ──► [Kiểm toán HAR / API / SAST + Audit Ledger]
```

---

## 4. Danh Mục 12 Tab Trên Web Portal (`http://10.7.0.3:2810`)

| Tab | Chức năng chính | Đầu ra / Công nghệ |
| :---: | :--- | :--- |
| **1** | **Dự án & Quét** | Quét mã nguồn (Git / ZIP / Local / SSH Agentless): Gitleaks + Trivy + Semgrep + AI 3-Agent |
| **2** | **Kết nối & Collector** | SSH Key `ed25519`, tải script `win_collector.ps1` / `linux_collector.sh` chỉ-đọc |
| **3** | **So sánh Bản vá** | Phân tích `git diff` tìm Security Regression & biến thể chưa vá |
| **4** | **Tiến trình & Log** | Theo dõi `%` trực tiếp, Resume, lịch quét tự động & cảnh báo Telegram |
| **5** | **Bề mặt Web** | Outside-In `Katana + httpx + Nuclei + Subfinder + Nmap TLS` & Mail SPF/DKIM/DMARC |
| **6** | **Báo cáo & Xuất file** | Điểm CIS, Storyline Dual-Graph, **Purple AI Threat Hunter**, **PDF A4 / Excel / SBOM** |
| **7** | **ATT & RoE Gate** | Khóa phạm vi quét (Deny-Wins SQLite) & OWASP ASVS Audit Task Tree |
| **8** | **Passive HAR & OPPLAN** | Kiểm toán 0% tác động từ `.har` / Nginx JSON / OpenAPI & OPPLAN Multi-Agent |
| **9** | **Plugin Store** | **11 rule nạp nóng** (`YAML` / `Sandboxed Python` / `Semgrep`), bật/tắt 0 giây restart |
| **10** | **Hướng dẫn** | Sơ đồ kiến trúc `v13.0`, SOP vận hành TheHive 5 / MISP & Kiểm chuẩn hệ thống |
| **11** | **NOC Monitor** | **8 máy chủ Production** (biểu đồ `CPU · RAM · Ổ đĩa · TCP`), **10 Domain/SSL**, **6 SOC** |
| **12** | **Purple Team** | Điều phối **6 AI Agents**, **27 Invariants**, Audit Ledger & Hybrid GPU Router |

---

## 5. Bộ 15 Plugin Store Tích Hợp Sẵn (`plugins/`)

| Tên Plugin | Loại | Chuẩn áp dụng |
| :--- | :---: | :--- |
| `passive_erp_vn_pii_leak.yaml` | `passive_yaml` | **Nghị định 13/2023/NĐ-CP** (rò rỉ CCCD / mật khẩu) |
| `passive_dotnet_sqli_trace.yaml` | `passive_yaml` | **ASP.NET / SQL Server** (Stack Trace / Connection String) |
| `passive_jwt_weak_check.py` | `passive_python` | **OWASP API2:2023** (JWT URL / Cookie flags / `alg:none`) |
| `passive_modern_headers_cors.py` | `passive_python` | **OWASP ASVS v5** (CORS `*+Creds`, HSTS, Tech Banner) |
| `passive_ai_llm07_secret.yaml` | `passive_yaml` | **OWASP LLM07 (2025)** (System Prompt / AI API Keys) |
| `passive_shadow_api_swagger.yaml` | `passive_yaml` | **OWASP API9:2023** (Swagger / OpenAPI / `.env` / `web.config`) |
| `passive_secret_token_leak.py` | `passive_python` | **Secret Scanning** (AWS Key, Private Key, Bot Token, Azure) |
| `semgrep_dotnet_raw_sqli.yaml` | `semgrep_yaml` | **Semgrep SAST** (cộng chuỗi `SqlCommand` / `ExecuteSqlRaw`) |
| *(+ các plugin tùy biến nội bộ tại `10.7.0.3`)* | `passive_*` | Kiểm tra header debug ERP & quy tắc riêng |

---

## 6. Cấu Trúc Thư Mục Chính

```text
aisecurity/
├── scripts/
│   ├── noc_monitor_v8.py            # NOC 24/7 (8 máy chủ Prod · 10 Domain · 6 SOC)
│   ├── acefoods_fleet_collector.py  # Thu thập tài nguyên Zero-Secret (cron 5 phút)
│   ├── purple_orchestrator.py       # Điều phối 6 Agents + Digest Telegram HTML + Bar Chart
│   ├── purple_ai_hunter.py          # Hỏi-đáp săn mối đe dọa (OLLAMA_URL env-aware)
│   ├── infra_invariants_v10.py      # 27 luật kiểm chứng sống (0% ảo giác)
│   ├── agent_audit_ledger.py        # Chuỗi bằng chứng SHA-256 + Ed25519
│   ├── gpu_router_v8.py             # Hybrid Colab Pro+ ↔ Local Ollama Auto-Failover
│   ├── enterprise_intel.py          # Storyline / Anti-AI Defense Pack (NA-safe)
│   ├── plugin_store.py              # AST Sandbox + Hot-Reload Plugin Engine
│   └── easm_oasm_scanner.py         # subfinder + httpx + katana + trivy + nuclei
├── plugins/                         # Bộ 8 rule mẫu chuẩn 2026 (AST Sandbox OK)
├── web/app.py                       # FastAPI Web Portal 12 Tabs (Port 2810)
├── mcp/                             # MCP Server mcp-aisecurityaudit
├── audit_skills/                    # Playbooks kiểm toán theo công nghệ
└── skills/                          # Skill chuẩn agentskills.io
```

---

## 7. Vận Hành & Chuẩn Bảo Mật Zero-Secret

### A. Lịch tự động trên `siemace (10.7.0.3)`
| Khung giờ | Tác vụ | Ghi chú |
| :--- | :--- | :--- |
| **Mỗi 5 phút** | `acefoods-fleet-collector.py` | Thu thập `CPU · RAM · Ổ đĩa · TCP` cho 8 máy chủ Production |
| **01:15 AM** | `nuclei -ut` | Cập nhật template CVE mới nhất |
| **02:15 AM** | `acefoods-soc-ledger-backup.sh` | Sao lưu Audit Ledger & cấu hình SOC (giữ 14 ngày + `.sha256`) |
| **02:30 AM** | TrueNAS Pull Backup | Kéo backup chỉ-đọc từ `DB-SSE` → `ZFS Hold 30 ngày` |
| **07:30 AM** | Telegram Daily Digest | Báo cáo tổng hợp + bảng/thanh RAM 8 máy chủ Production |

### B. Baseline Hardening đang áp dụng trên cụm Windows Server 2025 (`.6`, `.7`, `.8`)
- **Microsoft Defender Full:** Real-Time, Behavior, Cloud Advanced, PUA Block, Tamper Protection.
- **5 ASR Rules:** `3` luật `Block` (driver lỗi, LSASS, WMI persistence) + `2` luật `Audit` (PSExec/WMI, **chống Ransomware `c1db55ab-...`**).
- **`Controlled Folder Access` & `Network Protection`:** `AuditMode (2)` (chờ theo dõi 7 ngày trước khi chuyển `Block`).
- **Mạng & Xác thực:** `SMBv1 = False`, **`SMB Signing = True`**, `RDP NLA = 1`, chặn DNS Public & DoT `TCP 853`, `Sysmon64` + `Wazuh v5.0.0`.
- **DB-SSE (`10.7.0.8`):** `SQL max server memory = 45056 MB (44 GB)` trên `56 GB` RAM (`PLE > 768,000s`, `Buffer Cache Hit Ratio = 100%`).

### C. Nguyên tắc bảo mật kho mã nguồn & Colab Pro+
- **Zero-Secret Repo:** Tuyệt đối không commit mật khẩu SSH, API key, token Telegram, `fleet_ssh.json`, `auth.json` hoặc báo cáo chứa PII.
- **Quản lý chi phí Colab Pro+:** Notebook tại repo `gadoi/ace-config` đều tích hợp chốt **`AUTO_STOP_MINUTES = 45` + `runtime.unassign()`** để tránh Background Execution trừ hết Compute Units.
- **Giới hạn truy cập:** Không expose cổng `2810`, `443 (Wazuh)`, `9000 (TheHive)`, `8443 (MISP)`, `8889 (Velociraptor)` ra Internet công cộng — chỉ truy cập qua dải quản trị/VPN `10.7.0.0/24`.
- **Phạm vi hợp pháp:** Chỉ kiểm thử trên tài sản thuộc quyền sở hữu hoặc có văn bản cấp phép (RoE Policy Gate).

---

## 8. Cài Đặt Nhanh Skill & MCP (`mcp-aisecurityaudit`)

```bash
# 1. Cài bộ Skill cho AI Agent (chuẩn agentskills.io):
npx skills add tammuoigian/aisecurity

# 2. Cài dependency MCP Server:
pip install -r mcp/requirements-mcp.txt
```

```json
{
  "mcpServers": {
    "mcp-aisecurityaudit": {
      "command": "python",
      "args": ["/path/to/aisecurity/mcp/server.py"],
      "env": {
        "AISEC_URL": "http://10.7.0.3:2810",
        "AISEC_API_KEY": "<YOUR_API_KEY_FROM_AUTH_JSON>"
      }
    }
  }
}
```


---

## 9. `AIDR-Lite v2` — Quản Trị Bảo Mật AI / MCP (Zero-Trust AI Gateway)

Lấy cảm hứng từ **CrowdStrike Falcon AIDR** và **CyberServal AIDR** nhưng chạy **100% nội bộ trên `siemace (10.7.0.3:2810)`** (**`0đ`**, **`0%` tải lên máy chủ Production**):

![Kiến trúc AIDR-Lite v2 — Zero-Trust AI Detection & Response](docs/images/04_ACEFOODS_AIDR_Lite_v2_Architecture.png)
> 📐 File gốc Draw.io (chỉnh sửa trực tiếp): [04_ACEFOODS_AIDR_Lite_v2_Architecture.drawio](docs/diagrams/04_ACEFOODS_AIDR_Lite_v2_Architecture.drawio)

### Thành phần & API chính (`scripts/aidr_lite.py`)
| Tính năng | Endpoint / Module | Cơ chế bảo vệ |
| :--- | :--- | :--- |
| **AI Asset Inventory (`AI-BOM`)** | `GET /api/aidr/inventory` | Kiểm kê sống `17` MITRE playbooks (gồm ERP Business Logic), `15` plugins (`sha256`), trạng thái Ollama & supply-chain (`CLEAN`) |
| **Prompt Gateway (3 phán quyết)** | `POST /api/aidr/inspect` | Lọc ký tự vô hình / comment HTML ẩn → trả **`ALLOW` / `REDACT` / `BLOCK`** trước khi rời LAN |
| **Semantic DLP (Local Ollama 0đ)** | `scripts/semantic_dlp.py` | Phân loại ngữ nghĩa bảng lương, CCCD, STK, hợp đồng mật, secrets (0 byte rời LAN) |
| **MCP Tool-Call Policy (`T6/T7`)** | `MCP_TOOL_POLICY` | Phân tách rõ tool `READ_ONLY`, `ALLOW_ROE_SCOPED` và **`ED25519_LEASE_REQUIRED`** (`/ban`, `/isolate`) |
| **SCA Reachability (Trivy)** | `scripts/sca_reachability.py` | Lọc CVE `REACHABLE` vs `INDIRECT_UNVERIFIED` giảm báo động giả |
| **`OWASP AIVSS v1.0` Scorer** | `GET /api/aivss/fixtures` · `POST /api/aivss/score` | Bảng tra định tính `LC/CP/AP/RH/ES` → `Effect Class (A2>A1>AX>A0)`, `Table 11/12`, `BOD 26-04` (`13/13 PASS`) |
| **`ASI01–ASI10` & Negative Test `rh_evidence`** | `GET /api/aidr/inventory` → `aivss_v1_summary` | Ánh xạ 10 rủi ro Agentic với nhãn `ES:N/M/W`; thiếu bằng chứng `RH` bắt buộc trả `RH:X` & `reassess_required=true` |
| **Wazuh `v5.0.0` Read-Only Bridge (`48` MCP)** | `GET /api/wazuh/{agents,alerts,vulnerabilities,fim}` | Hấp thụ tinh hoa `wazuh:read` của `Wazuh-MCP-Server` trực tiếp vào `mcp-aisecurityaudit` (không cần container riêng) |
| **Traffic Tagging & Consent Receipt** | `POST /api/katana-scan` → `Audit Ledger` | Gắn header `X-ACEFOODS-Audit` (chỉ nhận diện log, không bypass WAF) & lưu `ACTIVE_SCAN_CONSENT_RECEIPT` SHA-256 |
| **Zero-Key CVE Triage (`50` MCP)** | `POST /api/cve/triage` · `POST /api/cve/prioritize` | Fan-out NIST NVD + FIRST.org EPSS + **CISA KEV Hard Override (`≥76 CRITICAL`)** + SSVC v2 (`Act/Attend/Track`) + liên kết AIVSS v1.0 |
| **SQLite WAL Job State & Reaper** | `GET /api/orchestrator/state` · `POST /api/orchestrator/reap` | Lưu bền vững tiến trình quét trong SQLite WAL (sống sót qua restart), dọn tiến trình treo & hàng đợi Reaction cho Quản trị An ninh |

---

## 10. Sơ Đồ Luồng & Mindmap Hệ Thống AI Agent (`v14.0` + `OWASP AIVSS v1.0`)

### A. Sơ đồ Luồng Vận hành Hệ thống AI Agent End-to-End
![Sơ đồ Luồng AI Agent ACEFOODS v14](docs/images/05_ACEFOODS_AI_Agent_Flow_v14.png)
> 📐 File gốc Draw.io (chỉnh sửa trực tiếp): [05_ACEFOODS_AI_Agent_Flow_v14.drawio](docs/diagrams/05_ACEFOODS_AI_Agent_Flow_v14.drawio)

### B. Mindmap Toàn cảnh Kiến trúc Hệ thống AI Agent (6 Trụ cột)
![Mindmap Toàn cảnh AI Agent ACEFOODS v14](docs/images/06_ACEFOODS_AI_Agent_Mindmap_v14.png)
> 📐 File gốc Draw.io (chỉnh sửa trực tiếp): [06_ACEFOODS_AI_Agent_Mindmap_v14.drawio](docs/diagrams/06_ACEFOODS_AI_Agent_Mindmap_v14.drawio)

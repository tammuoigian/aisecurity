# 🛡️ ACEFOODS AI Security Audit & Zero-Trust Agentic SOC Platform (`v13.0`)

**Nền tảng Kiểm toán Bảo mật Đa tầng & Vận hành SOC Tự động — 100% Phòng thủ (Defensive-Only) · Zero Source-Code Leakage · Zero-Secret Repo · 12 Tabs Web Portal (`http://10.7.0.3:2810`) · Wazuh `v5.0.0` (8/8 Active) · Purple Team 6 AI Agents · 27 Infra-Invariants · SHA-256 + Ed25519 Audit Ledger · OASM EASM · Hot-Reload Plugin Store (11 Rules) · Hybrid GPU (Local Ollama 0đ + Colab Pro+ Auto-Stop 45p).**

> **Phạm vi giám sát Production (chuẩn tách biệt nghiêm ngặt):**
> - Bao gồm **8 máy chủ Production** (`10.7.0.1`, `.3`, `.5`, `.21`, `.6`, `.7`, `.8`, `.17`), **10 Domain HTTPS**, **6 dịch vụ SOC lõi** và **TrueNAS Vault** (`UDP 514 Syslog`).
> - Tách biệt độc lập khỏi hệ thống Production: máy lab **`10.7.0.19`** *(chỉ dùng nghiên cứu/ARTEX độc lập & endpoint Ollama nội bộ)* và domain **`smokyace.vn`**.

---

## 1. Sơ Đồ Kiến Trúc Tổng Thể (`v13.0` — 7 Lớp Phòng Thủ)

```mermaid
flowchart TB
    WAN["🌐 Internet / Người dùng & Đối tác"] --> LB["☁️ TPCloud Avi LB & Edge FW<br/>(HTTP/HTTPS · TLS Termination)"]

    subgraph EDGE ["LỚP 1–2: EDGE & WAAP"]
        HA1["🛡️ ProxyHA-01 (10.7.0.5)<br/>Nginx + ModSec 3.0.17 + CRS 4.28<br/>CrowdSec · AI Labyrinth"]
        HA2["🛡️ ProxyHA-02 (10.7.0.21)<br/>HA Sync · DNS Sinkhole Backup"]
    end

    LB --> HA1
    HA1 <--> HA2

    subgraph CORE ["LỚP 3–4: APP · API · DB · WEB · MAIL · VPN"]
        APP["🖥️ APP-SSE (10.7.0.7)<br/>Win2025 · IIS ERP/HRM<br/>Defender + 5 ASR + Sysmon64"]
        API["⚙️ API-ACEFOODS (10.7.0.6)<br/>Win2025 · IIS API<br/>Defender + 5 ASR + Sysmon64"]
        DB["🗄️ DB-SSE (10.7.0.8)<br/>Win2025 · SQL ACEFOODSDB<br/>Max Mem 44GB · DLP 33205 · Canary"]
        WEB["🌐 Web-Marketing (10.7.0.17)<br/>demo.acefoods.vn · Falco eBPF"]
        VPN["🔐 VPN-Monitor (10.7.0.1)<br/>WireGuard Hub · Zabbix Server"]
    end

    HA1 --> APP
    HA1 --> API
    HA1 --> WEB
    APP --> DB
    API --> DB

    subgraph SOC ["LỚP 5–7: SOC ALL-IN-ONE — siemace (10.7.0.3)"]
        PORTAL["🧠 AI Security Portal (:2810)<br/>12 Tabs · Plugin Store · Purple Team"]
        WAZUH["👁️ Wazuh SIEM v5.0.0 (:443)<br/>8/8 Agents Active · Sigma"]
        HIVE["🐝 TheHive 5 (:9000) & MISP (:8443)<br/>Case Mgmt · Feeds · IOCs"]
        VELO["🔬 Velociraptor DFIR (:8889)<br/>VQL Threat Hunting"]
        NETA["📡 NetAlertX (:20211) · OpenCanary<br/>LAN Inventory · 10 Honeypot Ports"]
        DNS["🕳️ AdGuard DNS Sinkhole (:53)<br/>Chặn C2 · DoT 853 Blocked"]
        LEDGER["⛓️ Audit Ledger (SHA-256 + Ed25519)<br/>Backup 02:15 AM (14 ngày)"]
    end

    BACKUP["🧊 TrueNAS Vault (20.0.0.134)<br/>ZFS Hold 30 ngày Immutable<br/>Pull Read-Only 02:30 AM"]

    EDGE -- "Telemetry & Logs" --> WAZUH
    CORE -- "Wazuh Agent v5.0 + Sysmon" --> WAZUH
    BACKUP -- "Syslog UDP 514" --> WAZUH
    WAZUH --> PORTAL
    PORTAL --> HIVE
    PORTAL --> VELO
    PORTAL --> LEDGER
    DNS -. "Bảo vệ DNS" .-> CORE
    NETA --> WAZUH
    DB -. "Backup 02:30 AM" .-> BACKUP
```

---

## 2. Luồng Điều Phối Purple Team 6 AI Agents & Hybrid GPU

```mermaid
flowchart LR
    CRON["⏰ Scheduler / Trigger<br/>(Quét đêm & 07:30 AM Digest)"] --> ORCH["🟣 Purple Orchestrator<br/>(siemace 10.7.0.3:2810)"]

    subgraph RED ["🔴 CỤM RED TEAM (Safe-Sim)"]
        R1["Agent 1: Edge & WAAP<br/>8 Regression + 4 Dynamic Mutation"]
        R2["Agent 2: OASM EASM & App<br/>subfinder · httpx · katana · trivy · nuclei"]
        R3["Agent 3: Core Data & Vault<br/>DNS HA · Canary · TrueNAS 514"]
    end

    subgraph BLUE ["🔵 CỤM BLUE TEAM (Telemetry & SOAR)"]
        B1["Agent 4: SOC Triage & Watchdog<br/>Wazuh v5.0 (8/8) · RAM/Disk 8/8"]
        B2["Agent 5: DFIR & Threat Hunter<br/>Velociraptor VQL · MISP · Purple AI"]
        B3["Agent 6: SOAR & Hardening<br/>Patch Diff · TheHive Case · Ed25519"]
    end

    subgraph GPU ["🧠 HYBRID GPU AUTO-FAILOVER"]
        COLAB["☁️ Colab Pro+ (L4/A100)<br/>Bearer Auth · AUTO_STOP = 45p<br/>(Tắt để tiết kiệm CU)"]
        LOCAL["🖥️ Local Ollama Fallback (0đ)<br/>deepseek-v4-pro-9b-32k · qwen3<br/>keep_alive = 60s"]
    end

    ORCH --> R1 & R2 & R3
    ORCH --> B1 & B2 & B3
    R1 & R2 & R3 --> INV["✅ 27 Infra-Invariants<br/>+ Scorecard 100 điểm"]
    B1 & B2 & B3 --> INV
    ORCH <--> GPU
    COLAB -. "Offline -> Tự chuyển 0đ" .-> LOCAL
    INV --> OUT["📲 Telegram Group (07:30 AM)<br/>+ Báo cáo Tab 6 (PDF/XLSX)<br/>+ Audit Ledger (Ed25519)"]
```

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
```mermaid
flowchart LR
    U["✍️ Nhập Rule<br/>.yaml / .yml / .py"] --> V{"🔒 AST Sandbox Validator<br/>Chặn os/subprocess/socket/open/eval"}
    V -- "❌ Vi phạm" --> R["⛔ Từ chối & báo lý do"]
    V -- "✅ Hợp lệ" --> L["⚡ Hot-Reload vào Passive Auditor<br/>(Không restart cổng 2810)"]
    L --> G["🔍 Kiểm toán HTTP/HAR/API/SAST<br/>& đồng bộ Audit Ledger"]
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

## 5. Bộ 11 Plugin Store Tích Hợp Sẵn (`plugins/`)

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

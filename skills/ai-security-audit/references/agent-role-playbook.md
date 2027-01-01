# ACEFOODS AI Agent Role Playbook & 1-Minute Operator Reference (v14.0)

> Tài liệu **Tầng 2 (Progressive Disclosure)** — AI Agent chỉ mở đọc khi cần phân vai chi tiết hoặc hướng dẫn vận hành; con người dùng để đối chiếu trách nhiệm từng AI Agent và giới hạn phê duyệt.

## 1. Phân Vai 6 AI Agents Trong Hệ Thống Purple Team (`01:45 AM` + On-Demand)

| Cụm | Agent | Nhiệm vụ cốt lõi | Dữ liệu thực tế sử dụng (0% Ảo giác) | Giới hạn cấm tuyệt đối |
| :--- | :--- | :--- | :--- | :--- |
| **RED** *(Mô phỏng an toàn)* | **1. Edge & WAAP Agent** | Kiểm thử hồi quy `8` CVE + `4` biến thể payload động qua ModSec/CRS/CrowdSec | Mã HTTP thật (`403`/`200`) trên `ProxyHA (.5/.21)` | Không gửi payload phá hủy / DoS Production |
| **RED** *(Mô phỏng an toàn)* | **2. App, SAST & Recon Agent** | Tổng hợp báo cáo SAST/Semgrep tĩnh (`15` Plugins), kiểm tra bề mặt Web | `File:Line` thật, HAR thụ động (0% tải ERP) | Không tự động khai thác lên DB/ERP Production |
| **RED** *(Mô phỏng an toàn)* | **3. Core Data & Canary Agent** | Kiểm chứng OpenCanary (`10` cổng bẫy), TrueNAS Syslog UDP 514, Backup 30 ngày | Socket thật & số dòng `/var/log/truenas-syslog.log` | Không chạm dữ liệu SQL Server Production |
| **BLUE** *(Giám sát & SOAR)* | **4. SOC Triage & Alert Agent** | Tương quan cảnh báo Wazuh `v5.0.0` (`8/8` agents), NOC Monitor, Kernel Hygiene | API Wazuh `wazuh:read` + `monitor_state.json` | Chỉ đọc, không tắt/xóa rule Wazuh |
| **BLUE** *(Giám sát & SOAR)* | **5. DFIR & CTI Hunting Agent** | Săn chỉ dấu tiền-Ransomware, đối chiếu Velociraptor `:8889`, MISP `:8443`, Zero-Key CVE | Log thật + NVD/EPSS/CISA KEV/SSVC v2 | Không tự cách ly host khi chưa có người duyệt |
| **BLUE** *(Giám sát & SOAR)* | **6. SOAR & Hardening Agent** | Dựng Scorecard `100đ`, Dual Graph (`Fact → proves → Finding`), ký Audit Ledger & gửi Telegram `07:30` | `27` Invariants + chữ ký `SHA-256 + Ed25519` | Mọi lệnh `/soar_ban` bắt buộc qua `/approve` (TTL 90s) |

## 2. Ranh Giới Human-in-the-Loop (Việc AI KHÔNG Tự Làm)
1. **Chặn IP / Đổi Firewall:** AI chỉ cấp Single-Use Ed25519 Lease (`90s`); quản trị viên gõ `/approve <LEASE_ID>` để thực thi. Cấm tuyệt đối chặn IP nội bộ (`10.7.0.0/24`, `20.0.0.0/24`, `127.0.0.0/8`).
2. **Nâng cấp Kernel / Reboot Production / Đổi cấu hình Nginx:** Luôn qua bước `/plan` có xác nhận của người vận hành và tuân thủ `acefoods-linux-kernel-patch-sop` (giữ `apt-mark hold` cho `nginx/1.30.7`).
3. **Cài đặt Agent Skill mới:** Bắt buộc quét qua `skill_supply_chain_guard.py` và khóa SHA-256 vào `skills-lock.json` để chặn chuỗi cung ứng kiểu *LeaderboardCoup*.

## 3. Cẩm Nang 1 Phút Theo Tình Huống Thực Tế
- **Kiểm tra sáng (5 phút):** Telegram `/monitor` → `/kernel` → `/ledger` (hoặc Web `:2810` Tab 11 & Tab 12).
- **Có tin CVE mới:** Telegram `/cve <CVE-ID>` + `/wazuh` (hoặc Antigravity `aisec_cve_triage` + `aisec_wazuh_vulnerabilities`).
- **ERP / DMS / Web báo chậm hoặc lỗi:** Telegram `/monitor` (so độ trễ `acefoods.vn` vs `sse.net.vn` để khoanh vùng DNS đối tác vs hạ tầng nội bộ).
- **Nghi tấn công / quét lỗ hổng:** `/triage` → `/dfir` → `/soar_ban <IP>` → `/approve <LEASE_ID>` → mở Case TheHive 5 (`:9000`).
- **Kiểm định lớp phòng vệ AI:** `/aivss` (kiểm `13/13` OWASP AIVSS + `NEG-TEST RH:X` + `17` Playbooks / `15` Plugins).

---
id: erp-feature-business-logic
name: ERP / DMS Feature-Based Business Logic Defensive Review
description: Two-stage Recon -> Feature-Based Logic Audit (inspired by OpenHack dual-axis hunting) for read-only source code and Passive HAR review of ERP/DMS workflows (Order Approval, Pricing/Discount, Branch Isolation, Invoice PDF).
stacks: [dotnet, api, erp, dms, owasp]
mitre_attack: [T1078, T1190, T1565]
mitre_d3fend: [D3-SICA, D3-ACL, D3-IAA]
nist_csf: [PR.AA-05, PR.DS-02, DE.CM-09]
asvs_focus: [V4, V5, V11]
triggers: [business-logic, idor, bola, workflow, approval, discount, invoice, dms, erp, feature-hunt, har]
---
# ERP / DMS Feature-Based Business Logic Defensive Review Skill

## Mục tiêu kiểm toán (100% Chỉ-đọc · 0% Tải Production · Ollama Local 0đ)
Bổ sung trục săn lỗi **theo Tính năng Nghiệp vụ (`Feature-Based`)** bên cạnh trục truyền thống theo loại lỗ hổng (`Category-Based`), phân tích thụ động trên mã nguồn hoặc file `.har` (Chrome/ProxyHA) để phát hiện các lỗi logic mà SAST/SCA thông thường không bắt được.

## Giai đoạn 1 — Recon & Lập Bản Đồ Tính Năng (`Feature Map`)
Trích xuất và nhóm các endpoint / controller theo 5 luồng nghiệp vụ trọng yếu của ERP/DMS:
1. **Xác thực & Phiên làm việc:** Đăng nhập công ty (`CompanyCode`), cấp/gia hạn JWT, chuyển chi nhánh.
2. **Đơn hàng DMS & Kho:** Tạo đơn, sửa số lượng, tính chiết khấu/khuyến mãi, hủy đơn.
3. **Quy trình Phê duyệt (`State Machine`):** Nháp → Chờ duyệt → Đã duyệt → Xuất kho / Hạch toán.
4. **Hóa đơn & Báo cáo PDF:** Xuất hóa đơn theo `InvoiceId`, tải chứng từ, tra cứu công nợ.
5. **Quản trị & Phân quyền Chi nhánh:** Danh mục khách hàng, nhân viên, bảng giá theo đơn vị.

## Giai đoạn 2 — Danh Mục Kiểm Tra Logic Nghiệp Vụ (`Feature-Based Audit`)
Với mỗi tính năng đã lập bản đồ, kiểm tra tĩnh trong mã nguồn / Passive HAR:
1. **Cách ly Chi nhánh / Đối tượng (BOLA / IDOR — ASVS V4.2):** Endpoint nhận `orderId`, `customerId`, `invoiceId`, `companyId` có kiểm tra ràng buộc quyền sở hữu từ JWT/Session phía server hay tin tham số client gửi lên?
2. **Nhảy cóc Trạng thái Duyệt (Workflow Bypass — ASVS V11.1):** API chuyển trạng thái (ví dụ `ApproveOrder`, `ExportInvoice`) có xác minh trạng thái hợp lệ trước đó và đúng vai trò người duyệt không?
3. **Toàn vẹn Giá / Số lượng / Chiết khấu (ASVS V5.1, V11.1):** Server có tự tính lại tổng tiền/chiết khấu từ bảng giá DB hay tin giá trị `totalAmount` / `discount` client gửi trong JSON?
4. **Chống Lặp giao dịch / Race Condition (ASVS V11.1.4):** Các tác vụ trừ kho, áp mã khuyến mãi, chốt thanh toán có khóa giao dịch (`Idempotency-Key` hoặc transaction isolation) không?
5. **Rò rỉ Dữ liệu Liên chi nhánh (Mass Assignment / Over-posting — ASVS V4.1):** DTO/Model binding có chặn client tự chèn trường nhạy cảm (`role`, `isApproved`, `branchId`, `price`) không?

## Cổng Bằng Chứng Bắt Buộc (Zero-Hallucination Gate)
- Mọi phát hiện phải gắn bằng chứng trực tiếp **`File:Line`** (từ mã nguồn) hoặc **HTTP Request/Response** (từ Passive HAR) thỏa mãn `Fact --proves--> Finding` trong `Dual Graph Memory`.
- Kèm khuyến nghị vá phòng thủ cụ thể (server-side authorization check, state-machine guard, DTO whitelist) và chấm điểm ưu tiên theo **CVSS + OWASP AIVSS v1.0** nếu liên quan tác vụ AI/Agent.

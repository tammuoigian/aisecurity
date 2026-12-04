---
id: erp-iis-dotnet
name: ERP IIS / ASP.NET & MSSQL Defensive Audit
stacks: [dotnet, mssql, windows-app, owasp]
asvs_focus: [V2, V3, V4, V5, V7, V14]
---
# ERP IIS / ASP.NET & MSSQL Defensive Audit Skill

## Mục tiêu kiểm toán
Đánh giá an toàn toàn diện cho hệ thống ERP chạy IIS, ASP.NET WebForms/MVC/.NET Core và Microsoft SQL Server mà không gây gián đoạn sản xuất.

## Điểm kiểm tra trọng yếu (Defensive Checklist)
1. **SQL Injection & Stored Procedures (V5.1):** Kiểm tra `SqlCommand`, `FromSqlRaw`, nối chuỗi `SELECT/EXEC` động trong C# và decompiled DLL.
2. **Authentication & Session Cookies (V2, V3):** Xác minh `ASP.NET_SessionId` và `.ASPXAUTH` có đủ `HttpOnly`, `Secure`, `SameSite=Lax/Strict`; kiểm tra `ViewStateMac` bật.
3. **IIS Hardening & Error Leakage (V7.1, V14.3):** Đảm bảo `<customErrors mode="On"/>`, `<compilation debug="false"/>`, ẩn header `Server: Microsoft-IIS/*`, `X-Powered-By: ASP.NET`, `X-AspNet-Version`, chặn `trace.axd` và `elmah.axd`.
4. **Access Control / BOLA (V4.1):** Kiểm tra endpoint `.asmx`, `.ashx`, `/api/*` có xác thực quyền theo đơn vị/chi nhánh hay không.
5. **MSSQL & Connection Strings (V2.1, V6.2):** Không hardcode tài khoản `sa` hoặc mật khẩu plain-text trong `Web.config` / `appsettings.json` (dùng mã hóa hoặc vault).

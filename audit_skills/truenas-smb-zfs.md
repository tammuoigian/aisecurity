---
id: truenas-smb-zfs
name: TrueNAS / Storage SMB & ZFS Infrastructure Audit
stacks: [ubuntu, docker, powershell]
asvs_focus: [V1, V2, V6, V10, V12]
---
# TrueNAS / Storage SMB & ZFS Infrastructure Audit Skill

## Mục tiêu kiểm toán
Kiểm toán an toàn máy chủ lưu trữ NAS/TrueNAS, giao thức SMB/NFS, phân quyền dataset ZFS và khả năng chống Ransomware.

## Điểm kiểm tra trọng yếu (Defensive Checklist)
1. **SMB Signing & Protocol Hardening (V9.1, V14.3):** Tắt hoàn toàn SMBv1, bắt buộc SMBv3 với Encryption/Signing cho thư mục kế toán/ERP.
2. **Immutable ZFS Snapshots (V10.2):** Xác minh lịch snapshot tự động + chính sách giữ bản sao bất biến (WORM/Replication) chống mã hóa Ransomware.
3. **Management Plane Isolation (V1.1, V4.2):** Giao diện Web UI TrueNAS và SSH chỉ mở trên VLAN quản trị / Tailscale VPN, tắt đăng nhập mật khẩu root.
4. **Least Privilege ACLs (V4.1):** Rà soát quyền share SMB không cấp `Everyone: Full Control`, tách biệt tài khoản backup read-only / append-only.
5. **CVE & Audit Trail (V12.1):** Rà soát phiên bản TrueNAS/Samba/OpenSSH với CISA KEV và đẩy log xác thực về SIEM/Wazuh.

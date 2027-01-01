---
id: win-asr-controlled-folder-access
name: Windows Server 2025 Defender ASR & Controlled Folder Access
description: Roll out and audit Defender ASR rules (incl. Ransomware c1db55ab), Controlled Folder Access, and Network Protection safely via Audit-to-Block workflow.
stacks: [windows-app, powershell, defender]
mitre_attack: [T1486, T1003.001, T1546.003, T1047, T1569.002]
mitre_d3fend: [D3-PSEP, D3-FE, D3-OTF, D3-NTF]
nist_csf: [PR.PS-01, PR.DS-01, DE.CM-09]
asvs_focus: [V14]
triggers: [asr, defender, cfa, controlled folder, network protection, c1db55ab, ransomware]
---
# Windows Server 2025 Defender ASR & Controlled Folder Access

## Mục tiêu
Giảm bề mặt tấn công trên `API-ACEFOODS (.6)`, `APP-SSE (.7)`, `DB-SSE (.8)` mà không gây gián đoạn ERP/SQL/Backup.

## Quy trình Audit → Block (Zero Downtime)
1. Xác nhận `Get-MpComputerStatus`: `RealTimeProtectionEnabled`, `BehaviorMonitorEnabled`, `IsTamperProtected = True`.
2. Bật ở chế độ **`AuditMode (2)`** trước tối thiểu 7 ngày:
   - `c1db55ab-c21a-4637-bb3f-a1256810b292` (Advanced protection against ransomware)
   - `EnableControlledFolderAccess = 2`
   - `EnableNetworkProtection = 2`
3. Theo dõi Event Log Defender (`1121`, `1122`, `1126`, `5007`) trên Wazuh `v5.0.0`.
4. Sau khi không có false positive → chuyển từng luật sang **`Block (1)`**.

## Bằng chứng chuẩn
- Output `Get-MpPreference` & `Get-SmbServerConfiguration` (`RequireSecuritySignature = True`, `EnableSMB1Protocol = False`).

---
id: windows-smb-ad-posture
name: Windows Server, SMB Signing & AD Posture
description: Audit SMBv1 disablement, SMB signing, RDP NLA, LSASS protection, Event IDs 4625/4720, and lateral movement controls.
stacks: [windows-app, powershell, ad]
mitre_attack: [T1021.002, T1003.001, T1557.001, T1021.001]
mitre_d3fend: [D3-PSEP, D3-NTF, D3-MFA]
nist_csf: [PR.AA-01, PR.PS-01, DE.CM-09]
asvs_focus: [V2, V14]
triggers: [windows, smb, ad, rdp, lsass, nla, 4625, 4720]
---
# Defensive Audit Skill: Read-Only Windows SMB, LDAP/LDAPS & Active Directory Hygiene
- **Triggers:** `16_smb_ad_posture_audit.md`, PingCastle `ad_hc_*.xml`, ports `139/389/445/636/3389`.
- **Static Checklist (100% Read-Only — Zero Brute-Force):**
  1. Verify **SMBv1** is disabled (`Set-SmbServerConfiguration -EnableSMB1Protocol $false`).
  2. Verify **SMB Signing** is `REQUIRED` (`RequireSecuritySignature=1`) to prevent NTLM Relay.
  3. Verify **LDAPS (636)** with valid TLS + LDAP Signing & Channel Binding instead of cleartext LDAP `389`.
  4. Verify RDP `3389` enforces NLA and is restricted behind VPN/Jump Host.
  5. Review PingCastle Global Score & top Stale/Privileged/Trust/Anomaly risk rules.
- **Evidence Required:** Read-only posture report or PingCastle XML RiskId.

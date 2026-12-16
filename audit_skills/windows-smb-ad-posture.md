# Defensive Audit Skill: Read-Only Windows SMB, LDAP/LDAPS & Active Directory Hygiene
- **Triggers:** `16_smb_ad_posture_audit.md`, PingCastle `ad_hc_*.xml`, ports `139/389/445/636/3389`.
- **Static Checklist (100% Read-Only — Zero Brute-Force):**
  1. Verify **SMBv1** is disabled (`Set-SmbServerConfiguration -EnableSMB1Protocol $false`).
  2. Verify **SMB Signing** is `REQUIRED` (`RequireSecuritySignature=1`) to prevent NTLM Relay.
  3. Verify **LDAPS (636)** with valid TLS + LDAP Signing & Channel Binding instead of cleartext LDAP `389`.
  4. Verify RDP `3389` enforces NLA and is restricted behind VPN/Jump Host.
  5. Review PingCastle Global Score & top Stale/Privileged/Trust/Anomaly risk rules.
- **Evidence Required:** Read-only posture report or PingCastle XML RiskId.

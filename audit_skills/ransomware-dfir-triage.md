---
id: ransomware-dfir-triage
name: Ransomware Readiness & Velociraptor VQL DFIR
description: Read-only DFIR hunting for vssadmin/wbadmin shadow copy deletion, LOLBins, persistence, and immutable backups.
stacks: [windows-app, ubuntu, dfir]
mitre_attack: [T1486, T1490, T1547.001, T1059.001]
mitre_d3fend: [D3-FE, D3-DR, D3-PSA, D3-RBR]
nist_csf: [DE.CM-09, RS.AN-03, RC.RP-01]
asvs_focus: [V7]
triggers: [ransomware, dfir, vql, velociraptor, vssadmin, wbadmin, yara]
---
# Defensive Audit Skill: Ransomware Readiness & Velociraptor Go VQL DFIR Triage
- **Triggers:** `14_velociraptor_dfir_hunt.md`, `yara`, `dfir`, incident triage.
- **Static Checklist:**
  1. Run read-only Velociraptor VQL packs (`win_ransomware_persistence` / `linux_dfir_triage`) checking suspicious command lines (`vssadmin`, `wbadmin`, `bcdedit`, encoded PowerShell), startup Run keys, and deleted running binaries.
  2. Correlate deleted binaries against pending OS/Kernel reboots (`CIS-LNX-06`) before escalating to avoid false positives.
  3. Verify offline/immutable backups (ZFS snapshots / 3-2-1 rule) and CrowdSec/WAF blocking rules.
  4. Sign DFIR evidence bundle with Ed25519 and open an IR Case if verified IOCs exist.
- **Evidence Required:** VQL JSONL row + SHA-256 / Ed25519 manifest receipt.

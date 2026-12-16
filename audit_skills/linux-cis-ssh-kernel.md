# Defensive Audit Skill: Linux Server CIS, SSH, UFW & Kernel Patch Hygiene
- **Triggers:** `sshd_config`, `00_live_system_audit.md`, `ufw`, Ubuntu/Debian/RHEL servers.
- **Static Checklist:**
  1. SSH hardening: `PasswordAuthentication no`, `PermitRootLogin prohibit-password` (or `no`), `MaxAuthTries 3`.
  2. Firewall (UFW/nftables): active, default deny incoming, restrict monitoring ports (`10050` Zabbix, `9100` node_exporter) to management IPs only.
  3. Kernel & OS Security Patches: verify pending `*-security` packages and schedule HA rolling reboot when `reboot-required` is set.
  4. Kernel sysctl: `randomize_va_space=2`, `tcp_syncookies=1`, clean `/etc/ld.so.preload`.
- **Evidence Required:** Exact `CIS-LNX-*` check result and `sshd_config` / `ss -tulpn` lines.

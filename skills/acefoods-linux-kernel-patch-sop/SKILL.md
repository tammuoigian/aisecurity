---
name: acefoods-linux-kernel-patch-sop
description: Safe rolling Linux kernel patching SOP for ACEFOODS Ubuntu 24.04 LTS Production servers (.1 VPN-Monitor, .3 SIEM-SOC, .5 ProxyHA-01, .17 Web-Marketing, .21 ProxyHA-02, .22 Mailcow). Enforces kernel-only upgrades, nginx/1.30.7 apt-mark hold preservation, /boot pre-flight checks, WireGuard VPN ordering, and post-reboot NOC verification.
---

# ACEFOODS Linux Kernel Patching SOP (Zero-Breakage Rolling HA)

Use this skill whenever auditing Ubuntu kernel CVEs (e.g., USN notices, `uname -r` drift vs installed kernels) or executing controlled kernel patching & reboots on ACEFOODS Production Linux servers.

## 1. Non-Negotiable Guardrails
1. **NEVER touch `nginx` on ProxyHA (`.5` & `.21`):** Both run custom-compiled `nginx/1.30.7 + ModSecurity 3.0.17` pinned via `apt-mark hold`. Always install kernel packages explicitly with `--only-upgrade linux-generic linux-image-generic linux-headers-generic linux-libc-dev`.
2. **NEVER trust package scanners alone for running kernel status:** Always compare live `uname -r` against `/var/run/reboot-required` & `/var/run/reboot-required.pkgs` — a server unrebooted for weeks can run a vulnerable kernel in RAM even when patched packages sit on disk.
3. **NEVER reboot `VPN-Monitor (10.7.0.1)` first:** It hosts WireGuard VPN (`wg-quick@wg0`, 21 peers). Always verify `systemctl is-enabled wg-quick@wg0` before rebooting it **last** outside business hours.
4. **Always check `/boot` free space (`>= 300 MB`)** and confirm `/boot/vmlinuz-<new>` + `/boot/initrd.img-<new>` exist before calling `reboot`.

## 2. Standard Rolling Sequence
1. **Read-Only Audit:** Check `uname -r`, `/var/run/reboot-required`, `apt-cache policy linux-image-generic`, and `aisec_cve_triage(cve_id)`.
2. **Edge & App Order:** `Web-Marketing (.17)` → `ProxyHA-02 (.21)` (backup HA first!) → verify `nginx -t` + `crowdsec` → `ProxyHA-01 (.5)` → verify `10/10` Domains `HTTP 200` → `Mailcow (.22)` (`18/18` Docker) → `SIEM-SOC (.3)` (`6/6` SOC UP) → `VPN-Monitor (.1)` (`wg show` peers + `zabbix-server`).
3. **Post-Flight Sign-Off:** Run `aisec_noc_monitor(refresh=True)` + `aisec_wazuh_agents()` and confirm **`8/8` Prod UP · `10/10` Domain `HTTP 200` · `6/6` SOC UP · `8/8` Wazuh Active · `0` stale kernel alerts**.

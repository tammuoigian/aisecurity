---
name: acefoods-docker-hardening-audit
description: Read-only Docker & Docker Compose security hardening audit for ACEFOODS Production Linux hosts (Mailcow 10.7.0.22, SIEM-SOC 10.7.0.3, Web-Marketing 10.7.0.17, VPN-Monitor 10.7.0.1). Verifies restart policies, internal LAN-only port bindings (10.7.0.x / 127.0.0.1), Falco modern_ebpf runtime visibility, DOCKER-USER firewall isolation, and container health.
---

# ACEFOODS Docker & Container Hardening Audit

Use this skill when auditing Docker deployments, Compose files, or container runtime posture on ACEFOODS Linux servers.

## 1. Read-Only Audit Checklist
1. **Restart Resilience:** Verify every Production container has `RestartPolicy` set to `always` or `unless-stopped` before any host maintenance (`docker inspect --format '{{.Name}} -> {{.HostConfig.RestartPolicy.Name}}'`).
2. **Zero Unintended WAN Exposure:** Confirm database/internal ports (`5432`, `3306`, `5000`, `6379`, `9200`, `9000`, `2810`) bind strictly to `127.0.0.1` or `10.7.0.x` (never `0.0.0.0` on WAN-routable interfaces) and `DOCKER-USER` iptables rules remain intact.
3. **Runtime eBPF Detection:** On `Web-Marketing (10.7.0.17)`, confirm `falco-modern-bpf.service` is `active` and emitting telemetry into SIEM without kernel module breakage.
4. **No Secret Leakage:** Verify `.env` and credential files are `chmod 600`, excluded from Git, and never baked into image layers.

## 2. Verification & Reporting
- Never restart or prune live Production containers (`docker system prune` / `docker compose down`) without explicit operator confirmation.
- Cross-check post-change health via `aisec_noc_monitor(refresh=True)` and `docker ps` healthcheck states.

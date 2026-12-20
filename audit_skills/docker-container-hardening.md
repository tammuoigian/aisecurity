---
id: docker-container-hardening
name: Docker & Container Hardening
description: Defensive audit of container privileges, capabilities, read-only rootfs, secrets in ENV, and DOCKER-USER firewall.
stacks: [docker, ubuntu, linux]
mitre_attack: [T1611, T1610, T1552.001]
mitre_d3fend: [D3-CH, D3-EAL, D3-ITF]
nist_csf: [PR.PS-01, PR.AA-05, DE.CM-01]
asvs_focus: [V14]
triggers: [docker, container, compose, privileged, sys_admin, docker-user]
---
# Defensive Audit Skill: Docker & Container Runtime CIS Hardening
- **Triggers:** `Dockerfile`, `docker-compose.yml`, container runtime audits.
- **Static Checklist:**
  1. Never run containers with `--privileged` or `cap_add: [ALL]` / `SYS_ADMIN`.
  2. Never mount `/var/run/docker.sock` into application containers.
  3. Enforce non-root `USER` in `Dockerfile`, `read_only: true`, and `no-new-privileges:true`.
  4. Pin base image digests/versions (avoid `:latest` in production) and scan with Trivy.
- **Evidence Required:** Exact `Dockerfile:Line` or `docker-compose.yml:Line` + remediation snippet.

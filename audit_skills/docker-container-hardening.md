# Defensive Audit Skill: Docker & Container Runtime CIS Hardening
- **Triggers:** `Dockerfile`, `docker-compose.yml`, container runtime audits.
- **Static Checklist:**
  1. Never run containers with `--privileged` or `cap_add: [ALL]` / `SYS_ADMIN`.
  2. Never mount `/var/run/docker.sock` into application containers.
  3. Enforce non-root `USER` in `Dockerfile`, `read_only: true`, and `no-new-privileges:true`.
  4. Pin base image digests/versions (avoid `:latest` in production) and scan with Trivy.
- **Evidence Required:** Exact `Dockerfile:Line` or `docker-compose.yml:Line` + remediation snippet.

---
id: redis-mssql-postgres-hardening
name: Database Hardening (MSSQL, PostgreSQL, Redis)
description: Restrict DB network exposure, enforce strong auth, audit logging, disable xp_cmdshell, and protect backups.
stacks: [mssql, postgresql, redis]
mitre_attack: [T1190, T1078, T1041]
mitre_d3fend: [D3-AC, D3-NTF, D3-DAM]
nist_csf: [PR.DS-01, PR.AC-04, DE.CM-01]
asvs_focus: [V2, V6, V8]
triggers: [mssql, sql server, postgres, redis, xp_cmdshell, 1433, 14343]
---
# Defensive Audit Skill: Database Security (Redis, MS SQL Server, PostgreSQL, MongoDB)
- **Triggers:** `redis.conf`, `postgresql.conf`, `pg_hba.conf`, connection strings, ports `6379/1433/5432/27017`.
- **Static Checklist:**
  1. **Redis:** Bind `127.0.0.1` only (never `0.0.0.0`), require `requirepass` / ACLs, `protected-mode yes`, disable dangerous commands (`FLUSHALL`, `CONFIG`, `EVAL` if unused).
  2. **MS SQL Server:** Disable `xp_cmdshell` and `Ole Automation Procedures`, enforce TLS (`Force Encryption`), never use `sa` in application connection strings.
  3. **PostgreSQL / MongoDB:** Reject `trust` auth in `pg_hba.conf` (use `scram-sha-256`), require TLS and authentication on all non-loopback listeners.
- **Evidence Required:** Exact config file/line or `edge_cve_auditor` finding ID (`DB-REDIS-*`, `DB-MSSQL-*`).

---
name: ai-security-audit
description: Defensive White-Box, Grey-Box, Passive HAR/Log, NetAlertX LAN MAC/ARP Rogue Device & Topology Monitor, Local/Colab Pro+ GPU Auto-Failover Switcher, Web X-Ray (web-check), Defensive Patch Diff & CI/CD CLI Gate (Strix), AI/LLM Security (NVIDIA garak + Promptfoo), Velociraptor Go DFIR, MISP Threat Intel IOC, IR Case/TheHive 5 Webhook, Read-Only SMB/LDAP/AD PingCastle Posture, AI Labyrinth Active Deception, The Stele 3-Layer Fact-Intent Memory & 12 Auto-Routing Defensive Skills powered by AI Security Audit Platform (v7.14.0) & mcp-aisecurityaudit (37 MCP Tools). Use when auditing any local source folder, servers, containers, web surfaces, HAR/Nginx logs, OpenAPI specs, git diffs, CVEs/SBOMs, CBOM/PQC, DFIR hunts, SMB/AD posture, or OWASP LLM/MCP systems with zero source-code leakage.
---

# AI Security Audit Skill (v7.14.0 — 37 MCP Tools · NetAlertX MAC/ARP · Colab Pro+ GPU · Web X-Ray · The Stele · 12 Auto-Skills)

Use this skill to perform **100% defensive, evidence-based security audits** across application source code, Linux/Windows servers, Docker containers, external web surfaces, production HTTP traffic (`.har` / Nginx JSON / OpenAPI), and AI/LLM/MCP systems — directly through the **`mcp-aisecurityaudit`** MCP server (20 tools) or via manual white-box methodology when offline.

> **Authorization & RoE Policy Gate (Deny-Wins):** ONLY scan, crawl, or probe systems, domains, repositories, and IP addresses explicitly authorized in the active **RoE Policy Gate** (`aisec_roe_policy`). Never fabricate findings without direct `File:Line`, HTTP receipt, or command-output evidence (`STRICT_0_LEAKS_VERIFIED_OK`).

---

## Spec: 1-Command Audit for ANY Local Folder (`aisec_scan_local_dir`)

Whenever the user points to **any local project directory** (e.g., `"Quét thư mục D:\2026\DIPNET-Staging giúp tôi"`):
1. Call `aisec_scan_local_dir(local_path=..., project_name=..., mode="quick", audit_model="deepseek-v4-pro-9b-32k:latest")` (use `mode="full"` when the user asks for deep AI reasoning).
2. Poll progress with `aisec_job_status(job_id)` until `COMPLETED`.
3. Optionally run `aisec_ai_supply_chain_audit(project_id)` (BiDi Trojan Source, Pickle backdoors, malicious `postinstall`, Copyleft licenses) and `aisec_cbom_pqc_audit(project_id)` (CycloneDX CBOM & PQC Score).
4. Summarize verified findings via `aisec_get_report_summary(report_tag)` and sign with `aisec_verify_evidence_bundle(report_tag, sign_if_missing=True)`.

## Role Split: AI Security Audit (`:2810`) vs ARTEX (`:8787`)
- **AI Security Audit (`:2810`)**: Fast deterministic scanning (30–90s) for `10.7.0.0/24` LAN Subnet Drift (scheduled 23:00 Tue/Sat), SAST/Trivy/Gitleaks/YARA, Passive HAR (0% Production load), Edge CVE/Ransomware/Redis/MSSQL, CBOM/PQC, AI Supply-Chain, and PDF/Excel/SARIF/Ed25519 reports. Always auto-releases 100% Ollama VRAM (`keep_alive=0`).
- **ARTEX (`:8787`)**: Narrow, targeted dynamic verification on **1 specific endpoint/service** (e.g. testing a suspected IDOR or interactive Shared Browser flow), then pull results into `:2810` via `aisec_sync_artex_findings(folder)`.

---

## 6-Phase Audit Workflow (`v7.8.0`)

Follow these phases in order (CTEM + PentestGPT ATT + Decepticon OPPLAN/RoE + Yakit Passive):

1. **Phase 1 — RoE Scope Gate & Health Check**
   - Call `aisec_status()` to verify local Ollama models and GPU/VRAM availability, and `aisec_list_projects()` to identify target projects.
   - Call `aisec_roe_policy(action="check", target=..., mode=...)` (or `action="get"`) to verify the target is inside the authorized Rules of Engagement scope before running any active or outside-in scan.
   - Run `aisec_run_calibration()` after upgrades to verify **9/9 PASS** and `STRICT_0_LEAKS_VERIFIED_OK`.

2. **Phase 2 — Multi-Layer Automated Discovery (Active & 0%-Impact Passive)**
   - **Code & Infrastructure (`aisec_start_scan`):**
     - `mode="quick"` (~30–60s): Gitleaks (allowlisted secrets) + Trivy Fast Staging (App SCA + Linux OS `dpkg` CVE + CISA KEV + SBOM CycloneDX) + **85+ Semgrep/Taint/OWASP-LLM rules (22 ecosystems)** + YARA Webshell Hunt + DFIR Super-Timeline + Storyline Dual-Graph.
     - `mode="full"`: Adds **14 Auto-Adaptive AI Playbooks** with Sink-Centered ±22-line context, Zero-Day Auth Matrix, and **7-Question Validation Gate** Critic.
     - *GPU Model Rule:* Default to `qwen3-vl:8b` (`100% GPU` on 8 GB VRAM) for daily scans; use `qwen3:30b-a3b` or `deepseek-r1:14b` for deep core code audits.
   - **0%-Impact Production Passive Audit (`aisec_passive_har_audit`):**
     - Feed Chrome/Firefox `.har`, Nginx JSON access log, or OpenAPI/Swagger spec to detect 16+ issues (JWT/API Key/CCCD PII leaks, Shadow APIs, weak cookies, CORS wildcards + credentials, stack traces, missing security headers) plus active Hot-Reload Plugins with **0% load on Production**.
   - **Multi-Agent OPPLAN Orchestration (`aisec_opplan_run`):**
     - Run a structured OPPLAN contract loading `audit_skills/*.md` (`erp-iis-dotnet`, `nginx-modsec-waf`, `truenas-smb-zfs`, `owasp-api-top10`, `owasp-llm-mcp`), normalizing outputs via **Evidence Parser** (`10_evidence_pack.json`, 60–90% token compression), updating **Cross-Layer Storyline Dual-Graph**, and syncing **Audit Task Tree (OWASP ASVS 4.0)**.
   - **Outside-In Web, OSINT/TLS & Mail (`aisec_web_surface_scan`, `aisec_osint_domain_audit`, `aisec_mail_audit`):**
     - Safe profile `-rl 10 req/s`, High-Value Target Ranking, Android TLS Cross-Chain check, SPF/DKIM/DMARC/MTA-STS/DNSBL.
   - **Pre-Merge Patch-Diff (`aisec_patch_diff_audit`):**
     - Pass `git diff` directly to catch **Security Regressions** and **Variant Analysis** before merging PRs.

3. **Phase 3 — Enterprise Intelligence, ATT Coverage & Cross-Layer Triage**
   - Call `aisec_get_report_summary(folder)` for CIS Scorecard (`0–100`), Wiz Attack Paths, CISA KEV CVEs, and DefectDojo Delta.
   - Call `aisec_att_status(att_id, sync_folder)` to track OWASP ASVS 4.0 coverage % across all audit phases.
   - Call `aisec_storyline_graph(folder)` and `aisec_purple_hunt(question, folder)` for cross-layer correlation (SAST + Passive HAR + Web Surface + Infrastructure).

4. **Phase 4 — 7-Question Validation Gate (Zero False Positives)**
   - Before reporting any vulnerability as **`[CONFIRMED]`**, validate all 7 criteria in `references/7-question-gate.md`: exact `File:Line` or HTTP evidence, reproducibility, auth/WAF reachability, non-test code, CIA impact, root cause, and accurate **CWE + CVSS v3.1** score.

5. **Phase 5 — Remediation, Virtual Patching & Hot-Reload Rules**
   - Always deliver actionable fixes ranked **P0 (24h) / P1 (7d) / P2 (30d)** with exact code diff / config fix and **ModSecurity / Nginx Virtual Patch**.
   - Update finding status with `aisec_triage_finding(fingerprint, status)` (`FIXED`, `IN_PROGRESS`, `FALSE_POSITIVE`, `RISK_ACCEPTED`).

6. **Phase 6 — Executive Reporting**
   - Direct the user to 1-click **PDF A4**, **Excel 7-Sheet**, and **SBOM CycloneDX** exports in Tab 6 (`Báo cáo & Xuất file`) of the Web Portal (`http://<AUDIT_SERVER>:2810`).

---

## References
- `references/playbooks-14.md` — Full matrix of all 14 Playbooks & Semgrep/Taint/OWASP-LLM rules.
- `references/7-question-gate.md` — 7-Question Validation Gate & CWE/CVSS v3.1 mapping table.
- `references/install-all-agents.md` — Setup guide for Claude Code, Codex, Antigravity, OpenCode, Cursor, Windsurf & Freebuf.

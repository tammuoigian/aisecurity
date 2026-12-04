---
name: ai-security-audit
description: Defensive White-Box, Grey-Box, Passive HAR/Log, and On-Premise Infrastructure Security Audit skill powered by AI Security Audit Platform (v7.5.1) & mcp-aisecurityaudit (20 MCP Tools). Use when auditing codebases, servers, containers, web surfaces, HAR/Nginx logs, OpenAPI specs, git diffs, CVEs/SBOMs, or OWASP LLM/MCP systems with zero source-code leakage.
---

# AI Security Audit Skill (v7.5.1 — RoE Gate · ATT · Passive HAR · OPPLAN · 20 MCP Tools)

Use this skill to perform **100% defensive, evidence-based security audits** across application source code, Linux/Windows servers, Docker containers, external web surfaces, production HTTP traffic (`.har` / Nginx JSON / OpenAPI), and AI/LLM/MCP systems — directly through the **`mcp-aisecurityaudit`** MCP server (20 tools) or via manual white-box methodology when offline.

> **Authorization & RoE Policy Gate (Deny-Wins):** ONLY scan, crawl, or probe systems, domains, repositories, and IP addresses explicitly authorized in the active **RoE Policy Gate** (`aisec_roe_policy`). Never fabricate findings without direct `File:Line`, HTTP receipt, or command-output evidence (`STRICT_0_LEAKS_VERIFIED_OK`).

---

## 6-Phase Audit Workflow (`v7.5.1`)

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

"""
mcp-aisecurityaudit — Model Context Protocol (MCP) Server for AI Security Audit Platform (v14.0 — 44 Tools)
Connects Claude Code, Antigravity, Codex, OpenCode, Cursor, Windsurf, Cline, Freebuf/Cherry Studio
directly to your 100% On-Premise AI Security Audit server (Port 2810).

Environment variables:
  AISEC_URL      Base URL of AI Security Audit Web Portal (default: http://127.0.0.1:2810)
  AISEC_API_KEY  MCP API Key from web/auth.json ("mcp_api_key")
"""
import argparse
import io
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Optional

try:
    from mcp.server.mcpserver import MCPServer as FastMCP
except ImportError:
    from mcp.server.fastmcp import FastMCP

AISEC_URL = os.environ.get("AISEC_URL", "http://127.0.0.1:2810").rstrip("/")
AISEC_API_KEY = os.environ.get("AISEC_API_KEY", "").strip()

mcp = FastMCP(
    "mcp-aisecurityaudit",
    instructions=(
        "MCP Server for AI Security Audit Platform (100% On-Premise). "
        "Use these tools to run authorized Agentless SSH/Local SAST+Taint+SCA+OS-CVE audits, "
        "Katana/httpx/Nuclei/Nmap web surface scans (with Scope Guardrail), Patch-Diff regression analysis, "
        "read CIS Scorecards & Wiz Attack Paths, and triage findings."
    ),
)

def _api(method: str, path: str, body: Optional[dict] = None, timeout: int = 30) -> dict:
    if not AISEC_API_KEY:
        return {"error": "Missing AISEC_API_KEY environment variable. Set AISEC_API_KEY from web/auth.json."}
    url = f"{AISEC_URL}{path}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"X-API-Key": AISEC_API_KEY, "Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", errors="replace")[:500]
        return {"error": f"HTTP {e.code}: {detail}"}
    except Exception as ex:
        return {"error": f"{type(ex).__name__}: {ex}"}

@mcp.tool()
def aisec_status() -> dict:
    """Check AI Security Audit server health, installed Ollama models (with sizes), and live GPU/VRAM telemetry."""
    st = _api("GET", "/api/status")
    tel = _api("GET", "/api/telemetry")
    return {"server": AISEC_URL, "ollama": st, "telemetry": tel}

@mcp.tool()
def aisec_list_projects() -> dict:
    """List all configured projects and remote servers (Agentless SSH, 1-Line Push, Local) on the audit server."""
    res = _api("GET", "/api/projects")
    return {"projects": res} if isinstance(res, list) else res

@mcp.tool()
def aisec_test_ssh(project_id: str) -> dict:
    """Test read-only Agentless SSH connectivity to a configured project_id."""
    return _api("POST", f"/api/projects/{urllib.parse.quote(project_id)}/test-ssh", timeout=25)

@mcp.tool()
def aisec_start_scan(
    project_id: str,
    mode: str = "quick",
    audit_model: str = "qwen3-vl:8b",
    critic_model: str = "deepseek-r1:14b",
) -> dict:
    """Start a security audit job on a project. mode='quick' runs Gitleaks + Trivy (App+OS CVE+SBOM) + 52 Semgrep/Taint/OWASP-LLM rules; mode='full' also runs 14 AI Playbooks + 7-Question Critic."""
    return _api("POST", "/api/scan", {
        "project_id": project_id,
        "mode": mode,
        "audit_model": audit_model,
        "critic_model": critic_model,
    })

@mcp.tool()
def aisec_web_surface_scan(
    url: str,
    name: str = "web-surface",
    depth: int = 3,
    with_nuclei: bool = True,
    with_nmap: bool = True,
    with_ai: bool = True,
    audit_model: str = "qwen3-vl:8b",
) -> dict:
    """Run an authorized outside-in web surface scan (Katana + httpx + Nuclei Safe Profile + Nmap TLS Cipher Audit + AI Shadow API analysis). Enforces Allowed Scope Guardrail."""
    return _api("POST", "/api/katana-scan", {
        "url": url,
        "name": name,
        "depth": depth,
        "with_nuclei": with_nuclei,
        "with_nmap": with_nmap,
        "with_ai": with_ai,
        "audit_model": audit_model,
    })

@mcp.tool()
def aisec_patch_diff_audit(
    diff_text: str,
    name: str = "patch-diff-mcp",
    model: str = "qwen3-vl:8b",
) -> dict:
    """Analyze a unified git diff for Security Regressions and Variant Analysis using local Ollama AI before merging."""
    return _api("POST", "/api/patch-diff", {"name": name, "model": model, "diff_text": diff_text})

@mcp.tool()
def aisec_job_status(job_id: str) -> dict:
    """Get live progress %, status, elapsed time, and recent terminal log output for an audit job."""
    jobs = _api("GET", "/api/jobs")
    meta = next((j for j in jobs if j.get("id") == job_id), {}) if isinstance(jobs, list) else {}
    log_data = _api("GET", f"/api/jobs/{urllib.parse.quote(job_id)}/log")
    return {
        "id": job_id,
        "status": meta.get("status", log_data.get("status")),
        "progress": meta.get("progress"),
        "step_label": meta.get("step_label"),
        "started": meta.get("started"),
        "finished": meta.get("finished"),
        "log_tail": (log_data.get("log") or "")[-4000:],
    }

@mcp.tool()
def aisec_list_reports() -> dict:
    """List all saved audit report folders (newest first)."""
    res = _api("GET", "/api/reports")
    return {"reports": res[:30]} if isinstance(res, list) else res

@mcp.tool()
def aisec_get_report_summary(folder: str) -> dict:
    """Get Enterprise Intelligence summary for a report folder: CIS Scorecard (0-100), Wiz Attack Paths, CISA KEV CVEs, DefectDojo Delta (+new/-fixed), and KPI counts."""
    return _api("GET", f"/api/reports/{urllib.parse.quote(folder)}/summary")

@mcp.tool()
def aisec_read_report(folder: str, filename: str = "05_ai_deep_audit_report.md") -> dict:
    """List files in a report folder (if filename='') or read a specific report file (e.g., 05_ai_deep_audit_report.md, 00_live_system_audit.md, 04b_auth_matrix_zeroday.md, 03_semgrep_sast.json)."""
    if not filename:
        return {"files": _api("GET", f"/api/reports/{urllib.parse.quote(folder)}")}
    res = _api("GET", f"/api/reports/{urllib.parse.quote(folder)}/{urllib.parse.quote(filename)}")
    if isinstance(res, dict) and "html" in res:
        return {"folder": folder, "filename": filename, "content_preview": res["html"][:12000]}
    return res

@mcp.tool()
def aisec_triage_finding(fingerprint: str, status: str) -> dict:
    """Update DefectDojo finding lifecycle status. status must be one of: OPEN, IN_PROGRESS, FIXED, FALSE_POSITIVE, RISK_ACCEPTED."""
    return _api("POST", "/api/triage", {"fingerprint": fingerprint, "status": status.upper()})

@mcp.tool()
def aisec_purple_hunt(question: str, folder: str = "", model: str = "qwen3-vl:8b") -> dict:
    """Run SentinelOne Purple AI-style natural language threat hunting across saved audit reports using local Ollama (evidence-backed Investigation Notebook)."""
    return _api("POST", "/api/ai/hunt", {"question": question, "folder": folder, "model": model}, timeout=95)

@mcp.tool()
def aisec_storyline_graph(folder: str) -> dict:
    """Build SentinelOne Storyline + ARTEX Dual-Graph (Asset Graph + Causal Storylines with Containment Playbooks) for a report folder."""
    return _api("POST", f"/api/reports/{urllib.parse.quote(folder)}/storyline", timeout=30)

@mcp.tool()
def aisec_osint_domain_audit(target: str) -> dict:
    """Run Passive OSINT, Email Security (SPF/DMARC/MX), crt.sh Certificate Transparency, and TLS Android Cross-Chain Compatibility audit for an authorized domain/URL."""
    return _api("POST", "/api/osint-domain", {"target": target}, timeout=45)

@mcp.tool()
def aisec_run_calibration() -> dict:
    """Run the built-in Zero-FP Calibration Suite (YARA Webshell, TLS Android Cross-Chain, SPF/DMARC, ARTEX Guardrails) to verify scanner accuracy."""
    return _api("GET", "/api/calibration", timeout=30)

@mcp.tool()
def aisec_mail_audit(domain: str) -> dict:
    """Run a read-only Mail Server & Email Domain security audit (SPF, DKIM, DMARC, MTA-STS, CAA, SMTP STARTTLS, VRFY, DNSBL blacklist check)."""
    return _api("POST", "/api/mail-audit", {"domain": domain}, timeout=60)


@mcp.tool()
def aisec_passive_har_audit(
    target: str,
    raw_text: str = "",
    input_format: str = "auto",
    openapi_text: str = "",
    report_folder: str = "",
) -> dict:
    """Run 0%-Production-impact Passive Flow / HAR / Nginx JSON Access Log / OpenAPI security audit (v7.5.0). Detects JWT/API Key/PII leaks, Shadow APIs, weak cookies, CORS wildcards, and stack traces."""
    return _api(
        "POST",
        "/api/passive-audit",
        {
            "target": target,
            "raw_text": raw_text,
            "input_format": input_format,
            "openapi_text": openapi_text,
            "report_folder": report_folder,
        },
        timeout=60,
    )


@mcp.tool()
def aisec_opplan_run(
    target: str,
    objective: str = "Defensive Multi-Agent Security Audit",
    report_folder: str = "",
    skill_ids: Optional[list] = None,
    agents: Optional[list] = None,
    passive_input: str = "",
    openapi_spec: str = "",
    att_id: str = "",
) -> dict:
    """Execute an OPPLAN Multi-Agent Defensive Orchestrator contract (v7.5.0): enforces RoE Policy Gate, loads audit_skills/*.md, runs Evidence Parser + Cross-Layer Storyline Dual-Graph + Audit Task Tree sync."""
    return _api(
        "POST",
        "/api/opplan/run",
        {
            "target": target,
            "objective": objective,
            "report_folder": report_folder,
            "skill_ids": skill_ids,
            "agents": agents,
            "passive_input": passive_input,
            "openapi_spec": openapi_spec,
            "att_id": att_id,
        },
        timeout=90,
    )


@mcp.tool()
def aisec_roe_policy(
    action: str = "get",
    target: str = "",
    mode: str = "web_surface",
    name: str = "default-enterprise-roe",
    allowed_targets: Optional[list] = None,
    denied_targets: Optional[list] = None,
    enforce_strict: bool = False,
) -> dict:
    """Manage or verify Rules of Engagement (RoE) Policy Gate (v7.5.0). action='get' returns active policy, action='check' evaluates target+mode, action='set' updates policy."""
    act = (action or "get").strip().lower()
    if act == "check":
        return _api("POST", "/api/roe/check", {"target": target, "mode": mode})
    if act == "set":
        return _api(
            "POST",
            "/api/roe",
            {
                "name": name,
                "allowed_targets": allowed_targets or [],
                "denied_targets": denied_targets or [],
                "enforce_strict": enforce_strict,
                "is_active": True,
            },
        )
    return _api("GET", "/api/roe")


@mcp.tool()
def aisec_att_status(att_id: str = "", sync_folder: str = "") -> dict:
    """List Audit Task Trees (OWASP ASVS coverage), inspect a specific att_id, or sync an ATT from a report folder's Evidence Pack (v7.5.0)."""
    if att_id and sync_folder:
        return _api("POST", f"/api/att/{urllib.parse.quote(att_id)}/sync", {"folder": sync_folder})
    if att_id:
        return _api("GET", f"/api/att/{urllib.parse.quote(att_id)}")
    return _api("GET", "/api/att")


@mcp.tool()
def aisec_ai_supply_chain_audit(project_id: str) -> dict:
    """Audit a project for AI Agent Config poisoning (.cursorrules/CLAUDE.md/.mcp.json BiDi Trojan Source), ML Pickle model backdoors (.pkl/.pt), malicious npm postinstall scripts, and Copyleft license risks (v7.6.0)."""
    return _api("POST", "/api/ai-supply-chain", {"project_id": project_id}, timeout=60)


@mcp.tool()
def aisec_cbom_pqc_audit(project_id: str) -> dict:
    """Generate a CycloneDX CBOM (Cryptographic Bill of Materials) and Post-Quantum Cryptography (PQC) Readiness Score (0-100) for a project (v7.6.0)."""
    return _api("POST", "/api/cbom-pqc", {"project_id": project_id}, timeout=60)


@mcp.tool()
def aisec_verify_evidence_bundle(folder: str, sign_if_missing: bool = False) -> dict:
    """Cryptographically sign (Ed25519) or verify tamper-evident SHA-256 integrity of a report folder's Evidence Bundle (v7.6.0)."""
    if sign_if_missing:
        _api("POST", f"/api/reports/{urllib.parse.quote(folder)}/sign", {})
    return _api("GET", f"/api/reports/{urllib.parse.quote(folder)}/verify-signature")


@mcp.tool()
def aisec_sync_artex_findings(folder: str, task_id: str = "", artex_url: str = "") -> dict:
    """Sync verified dynamic findings ([ARTEX-VERIFIED]) read-only from /opt/artex into an AI Security Audit report folder and rebuild the 4-layer Storyline Dual-Graph (v7.7.0)."""
    return _api("POST", "/api/artex/sync", {"folder": folder, "task_id": task_id, "artex_url": artex_url}, timeout=45)


@mcp.tool()
def aisec_scan_local_dir(
    local_path: str,
    project_name: str = "",
    mode: str = "quick",
    audit_model: str = "deepseek-v4-pro-9b-32k:latest",
) -> dict:
    """One-command audit for ANY local source directory (v7.8.0): cleanly zips source code (excluding .git/node_modules/dist/binaries), pushes to the On-Premise Audit server (/api/push-source), and starts a quick or full security scan immediately."""
    p = Path(local_path).expanduser().resolve()
    if not p.exists() or not p.is_dir():
        return {"error": f"Local directory not found: {local_path}"}
    skip_dirs = {".git", "node_modules", ".next", "dist", "build", "venv", ".venv", "web-venv", "__pycache__", "vendor", "bin", "obj", "target", ".idea", ".vs"}
    skip_ext = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".mp4", ".mov", ".avi", ".mp3", ".wav", ".pdf", ".zip", ".tar", ".gz", ".7z", ".rar", ".exe", ".pdb", ".iso", ".woff", ".woff2", ".ttf"}

    buf = io.BytesIO()
    files_packed = 0
    total_bytes = 0
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, dirs, files in os.walk(p):
            dirs[:] = [d for d in dirs if d not in skip_dirs]
            for fn in files:
                fp = Path(root) / fn
                if fp.suffix.lower() in skip_ext:
                    continue
                try:
                    sz = fp.stat().st_size
                except OSError:
                    continue
                if sz > 4 * 1024 * 1024 or (total_bytes + sz) > 45 * 1024 * 1024 or files_packed >= 6000:
                    continue
                rel = str(fp.relative_to(p)).replace("\\", "/")
                try:
                    zf.write(fp, arcname=rel)
                    files_packed += 1
                    total_bytes += sz
                except Exception:
                    continue
    if files_packed == 0:
        return {"error": f"No eligible source files found in {p}"}

    info = _api("GET", "/api/collector-info")
    tok = info.get("token") or ""
    if not tok:
        return {"error": f"Unable to obtain collector token from {AISEC_URL}: {info}"}

    pname = (project_name or p.name or "local-project").strip()
    qs = urllib.parse.urlencode({"token": tok, "name": pname, "mode": mode, "audit_model": audit_model})
    url = f"{AISEC_URL}/api/push-source?{qs}"
    req = urllib.request.Request(
        url,
        data=buf.getvalue(),
        headers={"Content-Type": "application/zip", "X-API-Key": AISEC_API_KEY},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            out = json.loads(resp.read().decode("utf-8", errors="replace"))
        out["files_packed"] = files_packed
        out["archive_kb"] = round(len(buf.getvalue()) / 1024.0, 1)
        return out
    except urllib.error.HTTPError as e:
        return {"error": f"HTTP {e.code}: {e.read().decode('utf-8', errors='replace')[:400]}"}
    except Exception as ex:
        return {"error": f"{type(ex).__name__}: {ex}"}


@mcp.tool()
def aisec_llm_security_audit(
    model: str = "deepseek-v4-pro-9b-32k:latest",
    endpoint: str = "http://127.0.0.1:11434",
    engine: str = "promptfoo",
    profile: str = "quick",
) -> dict:
    """Run defensive AI/LLM/RAG/MCP security audit using Promptfoo and/or NVIDIA garak (v7.9.0) against an internal LLM endpoint, with guaranteed 100% Ollama VRAM auto-unload and Ed25519 report signing."""
    return _api("POST", "/api/llm-audit/run", {"model": model, "endpoint": endpoint, "engine": engine, "profile": profile}, timeout=300)


@mcp.tool()
def aisec_velociraptor_hunt(
    pack_id: str = "win_ransomware_persistence",
    custom_vql: str = "",
    target_os: str = "windows",
) -> dict:
    """Run a read-only Velociraptor (Go) VQL DFIR & Threat Hunting pack (win_ransomware_persistence | linux_dfir_triage) or custom SELECT/LET VQL query (v7.9.0), with Ed25519 signed evidence."""
    return _api("POST", "/api/velociraptor/hunt", {"pack_id": pack_id, "custom_vql": custom_vql, "target_os": target_os}, timeout=120)


@mcp.tool()
def aisec_threat_intel_sync_and_match(
    action: str = "status",
    folder: str = "",
    misp_url: str = "",
    misp_api_key: str = "",
) -> dict:
    """Manage lightweight MISP & Threat Intel IOC Feeds (Feodo C2, URLhaus, CISA KEV, optional MISP REST API) and match IOCs against a report folder (action=status|sync|match)."""
    act = (action or "status").lower().strip()
    if act == "sync":
        return _api("POST", "/api/threat-intel/misp/sync", {"misp_url": misp_url, "misp_api_key": misp_api_key}, timeout=90)
    if act == "match":
        return _api("POST", "/api/threat-intel/misp/match", {"folder": folder}, timeout=90)
    return _api("GET", "/api/threat-intel/misp/status")


@mcp.tool()
def aisec_ir_case_manage(
    action: str = "list",
    case_id: str = "",
    title: str = "",
    severity: str = "HIGH",
    status: str = "",
    report_folder: str = "",
    note: str = "",
    thehive_url: str = "",
) -> dict:
    """Manage lightweight SQLite Incident Response Cases & TheHive 5 Alert Webhook export (action=list|create|update|export_thehive)."""
    act = (action or "list").lower().strip()
    if act == "create":
        return _api("POST", "/api/cases", {"title": title, "severity": severity, "report_folder": report_folder})
    if act == "update":
        return _api("PATCH", f"/api/cases/{urllib.parse.quote(case_id)}", {"status": status, "note": note})
    if act == "export_thehive":
        return _api("POST", f"/api/cases/{urllib.parse.quote(case_id)}/export-thehive", {"thehive_url": thehive_url})
    return _api("GET", f"/api/cases?status={urllib.parse.quote(status)}")


@mcp.tool()
def aisec_smb_ad_posture_audit(target: str = "10.7.0.0/24") -> dict:
    """Run 100% read-only SMBv1, SMB Signing (NTLM Relay), LDAP/LDAPS, and RDP posture audit on an authorized LAN target/CIDR (safe defensive alternative to NetExec, 0 brute-force)."""
    return _api("POST", "/api/smb-ad-posture/scan", {"target": target}, timeout=150)


@mcp.tool()
def aisec_ai_labyrinth_generate(
    maze_prefix: str = "/_archive-ref",
    page_count: int = 32,
    tarpit_rate: str = "2k",
    ban_duration: str = "24h",
) -> dict:
    """Generate a production-safe AI Labyrinth Active Cyber Deception bundle (v7.11.0): static noindex HTML decoy maze + Nginx tarpit snippet + CrowdSec Zero-FP Auto-Ban scenario ZIP, signed with Ed25519."""
    return _api("POST", "/api/ai-labyrinth/generate", {
        "maze_prefix": maze_prefix,
        "page_count": page_count,
        "tarpit_rate": tarpit_rate,
        "ban_duration": ban_duration,
    }, timeout=60)


@mcp.tool()
def aisec_stele_memory(
    action: str = "recall",
    target: str = "",
    folder: str = "",
    title: str = "",
    summary: str = "",
    priority: str = "P1",
    status: str = "VERIFIED",
) -> dict:
    """Interact with 'The Stele' 3-Layer Fact-Intent Cross-Session Memory Graph (v7.12.0, inspired by nvwabase): recall L1/L2 memory, upsert_fact, upsert_intent, or auto-ingest from a report folder (action=recall|ingest|upsert_fact|upsert_intent)."""
    act = (action or "recall").lower().strip()
    if act == "ingest":
        return _api("POST", "/api/stele/ingest", {"folder": folder})
    if act == "upsert_fact":
        return _api("POST", "/api/stele/fact", {"target": target, "layer1_title": title, "layer2_summary": summary, "status": status})
    if act == "upsert_intent":
        return _api("POST", "/api/stele/intent", {"target": target, "title": title, "priority": priority, "status": status})
    return _api("GET", f"/api/stele/recall?target={urllib.parse.quote(target)}")


@mcp.tool()
def aisec_auto_route_skills(
    project_id: str = "",
    hint_text: str = "",
    max_skills: int = 3,
) -> dict:
    """Progressive Defensive Skill Router (v7.12.0): automatically selects only the top 1-3 relevant defensive audit skills (out of 12) for a project or target hint to save 60-80% LLM context tokens."""
    return _api("POST", "/api/skills/auto-route", {"project_id": project_id, "hint_text": hint_text, "max_skills": max_skills})


@mcp.tool()
def aisec_web_xray_audit(url: str, connect_ip: str = "") -> dict:
    """Run passive Web X-Ray audit (v7.13.0, inspired by lissy93/web-check): TLS, HTTP Security Headers Scorecard (A+-F), Cookie flags, external script SRI, Mixed Content, DNS CAA/DNSSEC/SPF/DMARC, robots.txt & security.txt. Auto-ingests into The Stele & signs Ed25519."""
    return _api("POST", "/api/web-xray", {"url": url, "connect_ip": connect_ip}, timeout=60)


@mcp.tool()
def aisec_generate_defensive_patches(folder: str) -> dict:
    """Generate reviewable Unified Diff defensive remediation patches (v7.13.0, inspired by Strix auto-remediation) from verified findings in a 2810 report folder and sign with Ed25519."""
    return _api("POST", f"/api/reports/{urllib.parse.quote(folder)}/defensive-patches", {}, timeout=60)


@mcp.tool()
def aisec_netalert_lan_scan(cidr: str = "10.7.0.0/24", notify_telegram: bool = True) -> dict:
    """Run NetAlertX-style read-only LAN MAC/OUI asset discovery, Rogue MAC detection, ARP Spoofing (IP-MAC drift) check, Critical Asset Down monitoring, and Mermaid topology map (v7.14.0)."""
    return _api("POST", "/api/netalert/scan", {"cidr": cidr, "notify_telegram": notify_telegram}, timeout=90)


@mcp.tool()
def aisec_gpu_provider_switch(
    action: str = "status",
    active_mode: str = "local",
    remote_url: str = "",
    remote_bearer_token: str = "",
    remote_model: str = "qwen2.5-coder:32b",
) -> dict:
    """Check or switch active GPU provider between Local RTX 3050 (0 VND) and Remote Google Colab Pro+ (L4/A100) with automatic failover back to Local (action=status|configure)."""
    if (action or "status").lower().strip() == "configure":
        body = {"active_mode": active_mode, "remote_url": remote_url, "remote_model": remote_model, "auto_failover": True}
        if remote_bearer_token:
            body["remote_bearer_token"] = remote_bearer_token
        return _api("POST", "/api/gpu-provider/config", body, timeout=20)
    return _api("GET", "/api/gpu-provider/status", timeout=20)


@mcp.tool()
def aisec_aivss_fixtures() -> dict:
    """Run all 13 OWASP AIVSS v1.0 Table 15 conformance fixtures (ASI01-ASI10, LOW-1, AX-1, NONE-1) on the SIEM portal (v14.0)."""
    return _api("GET", "/api/aivss/fixtures", timeout=20)


@mcp.tool()
def aisec_aivss_score(
    cvss_score: float,
    vector: str,
    base_bod_tier: str = "",
    reassess_by: str = "",
    finding_id: str = "",
) -> dict:
    """Score a vulnerability using OWASP AIVSS v1.0 categorical lookup tables (LC/CP/AP/RH/ES -> Effect Class A2>A1>AX>A0, Table 11 U, Table 12 Score, BOD 26-04 overlay)."""
    body = {"cvss_score": cvss_score, "vector": vector}
    if base_bod_tier:
        body["base_bod_tier"] = base_bod_tier
    if reassess_by:
        body["reassess_by"] = reassess_by
    if finding_id:
        body["finding_id"] = finding_id
    return _api("POST", "/api/aivss/score", body, timeout=20)


@mcp.tool()
def aisec_aidr_inventory() -> dict:
    """Retrieve AIDR-Lite v2 AI-BOM inventory: 16 MITRE playbooks, 11 plugins, supply-chain scan, ASI01-ASI10 catalog, and RH:X negative test (v14.0)."""
    return _api("GET", "/api/aidr/inventory", timeout=20)


@mcp.tool()
def aisec_aidr_inspect(text: str, destination: str = "external_colab", use_llm: bool = False) -> dict:
    """Inspect a prompt/payload through AIDR-Lite v2 Prompt Gateway returning ALLOW / REDACT / BLOCK verdict with OWASP AIVSS v1.0 tag (v14.0)."""
    return _api("POST", "/api/aidr/inspect", {"text": text, "destination": destination, "use_llm": use_llm}, timeout=45)


@mcp.tool()
def aisec_dual_graph_summary() -> dict:
    """Return ARTEX-inspired Dual Graph Memory summary (Asset Graph + Exploration Graph + Fact->proves->Finding anti-hallucination gate) (v14.0)."""
    return _api("GET", "/api/graph/summary", timeout=20)


@mcp.tool()
def aisec_planner_cycle() -> dict:
    """Run read-only Zero-Intent Planner v14 cycle on siemace (holds no execution tools) to identify real verification gaps (v14.0)."""
    return _api("GET", "/api/graph/plan", timeout=25)


@mcp.tool()
def aisec_noc_monitor(refresh: bool = False) -> dict:
    """Get live NOC 24/7 telemetry for 8 Production servers, 10 HTTPS domains, and 6 SOC services (v14.0)."""
    path = "/api/monitor?refresh=true" if refresh else "/api/monitor"
    return _api("GET", path, timeout=45 if refresh else 20)


@mcp.tool()
def aisec_wazuh_agents() -> dict:
    """Read-only Wazuh v5.0.0 agent inventory (status, IP, OS, version across 8/8 Production hosts; wazuh:read scope only)."""
    return _api("GET", "/api/wazuh/agents", timeout=20)


@mcp.tool()
def aisec_wazuh_alerts(hours: int = 24, min_level: int = 7, limit: int = 30) -> dict:
    """Read-only Wazuh v5.0.0 alert query filtered by hours, minimum rule level, and MITRE ATT&CK metadata (wazuh:read scope only)."""
    return _api("GET", f"/api/wazuh/alerts?hours={int(hours)}&min_level={int(min_level)}&limit={int(limit)}", timeout=20)


@mcp.tool()
def aisec_wazuh_vulnerabilities(severity: str = "Critical,High", limit: int = 30) -> dict:
    """Read-only Wazuh v5.0.0 vulnerability summary across Production agents (wazuh:read scope only)."""
    q = urllib.parse.urlencode({"severity": severity, "limit": int(limit)})
    return _api("GET", f"/api/wazuh/vulnerabilities?{q}", timeout=20)


@mcp.tool()
def aisec_wazuh_fim_events(hours: int = 24, limit: int = 30) -> dict:
    """Read-only Wazuh v5.0.0 File Integrity Monitoring (syscheck) events on Production hosts (wazuh:read scope only)."""
    return _api("GET", f"/api/wazuh/fim?hours={int(hours)}&limit={int(limit)}", timeout=20)


@mcp.tool()
def aisec_cve_triage(cve_id: str, agentic_vector: str = "") -> dict:
    """Zero-Key multi-source CVE triage (NIST NVD + FIRST.org EPSS + CISA KEV Hard Override >=76 CRITICAL + SSVC v2 Act/Attend/Track + optional OWASP AIVSS v1.0) (v14.0)."""
    body = {"cve_id": cve_id}
    if agentic_vector:
        body["agentic_vector"] = agentic_vector
    return _api("POST", "/api/cve/triage", body, timeout=30)


@mcp.tool()
def aisec_cve_batch_prioritize(cve_ids: list) -> dict:
    """Triage and rank up to 25 CVEs (from Trivy/Wazuh) by CISA KEV -> Composite Risk Score -> EPSS -> CVSS into P0/P1/P2 (v14.0)."""
    return _api("POST", "/api/cve/prioritize", {"cve_ids": cve_ids}, timeout=60)


@mcp.tool()
def aisec_skillspector_scan(target_path: str = "", project_id: str = "", use_llm: bool = False) -> dict:
    """Scan AI Agent Skills, MCP configs, or a project folder with NVIDIA/SkillSpector (71 rules across 17 categories: MCP LP1-LP4, TP1-TP4, SC10, OSV SC4, AST/Taint/YARA) (v14.0)."""
    body = {"use_llm": bool(use_llm)}
    if target_path:
        body["target_path"] = target_path
    if project_id:
        body["project_id"] = project_id
    return _api("POST", "/api/skillspector/scan", body, timeout=240)


@mcp.tool()
def aisec_soc_detection_trust() -> dict:
    """Check Tameng-style Detection Trust & Blind-Spot status across 6 live telemetry pipelines (Wazuh v5.0, TrueNAS Syslog, Fleet Collector, MISP/KEV, OpenCanary, Ed25519 Ledger) (v14.0)."""
    return _api("GET", "/api/soc/detection-trust", timeout=25)


@mcp.tool()
def aisec_soc_live_incidents(hours: int = 24, min_level: int = 5) -> dict:
    """Correlate live Wazuh v5.0 alerts into Tameng-style Unified Incidents with explainable Risk (Severity x Confidence x AssetWeight = 1-100), 6 sequence rules, and SOAR Leash policy (v14.0)."""
    return _api("GET", f"/api/soc/incidents?hours={int(hours)}&min_level={int(min_level)}", timeout=30)


def _run_self_check() -> int:
    """Verify connectivity and authentication to AISEC_URL without printing any secrets."""
    health = _api("GET", "/api/health", timeout=10)
    fx = _api("GET", "/api/aivss/fixtures", timeout=10)
    mon = _api("GET", "/api/monitor", timeout=10)
    orch = _api("GET", "/api/orchestrator/state", timeout=10)
    ok = bool(health.get("ok")) and bool(fx.get("all_pass")) and isinstance(mon.get("summary"), dict) and bool(orch.get("ok"))
    out = {
        "ok": ok,
        "server": AISEC_URL,
        "api_key_configured": bool(AISEC_API_KEY),
        "health_version": health.get("version"),
        "aivss_fixtures": f"{fx.get('passed')}/{fx.get('total')}",
        "orchestrator_wal": orch.get("journal_mode"),
        "noc_summary": mon.get("summary"),
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(description="mcp-aisecurityaudit MCP Server (v14.0 — 53 Tools)")
    ap.add_argument("--transport", choices=["stdio", "streamable-http"], default="stdio")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=2811)
    ap.add_argument("--self-check", action="store_true", help="Verify live connection to AISEC_URL and exit")
    args = ap.parse_args()
    if args.self_check:
        sys.exit(_run_self_check())
    if args.transport == "streamable-http":
        mcp.settings.host = args.host
        mcp.settings.port = args.port
        mcp.run(transport="streamable-http")
    else:
        mcp.run(transport="stdio")

if __name__ == "__main__":
    main()

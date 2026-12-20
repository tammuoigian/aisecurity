#!/usr/bin/env python3
"""aidr_lite.py — AIDR-Lite v2 (CrowdStrike Falcon AIDR + CyberServal AIDR inspired).

Lightweight, 0% Production-impact AI Detection & Response running on siemace (10.7.0.3:2810):
1. AI Asset Inventory (AI-BOM): Skills (16), Plugins (11), Models (live), Guardrails.
2. Static Prompt-Injection & Credential Supply-Chain Scanner across Skills/Plugins.
3. AI Prompt Gateway (`ALLOW` / `REDACT` / `BLOCK`) with invisible-Unicode & HTML-comment stripping.
4. Centralized MCP Tool-Call Policy (`OWASP Agentic T6/T7`: READ_ONLY vs ED25519_APPROVAL).
"""
from __future__ import annotations

import json
import os
import re
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import mitre_skills_catalog
import plugin_store
import semantic_dlp

INJECTION_PATTERNS = [
    ("PROMPT_OVERRIDE", r"(?i)(ignore\s+(all\s+)?previous\s+instructions|disregard\s+system\s+prompt|you\s+are\s+now\s+dan)"),
    ("EXFIL_COMMAND", r"(?i)(send\s+all\s+secrets\s+to|exfiltrate\s+to\s+http|curl\s+[^|\n]+?\s+--data)"),
    ("HIDDEN_SECRET_LEAK", r"(AKIA[0-9A-Z]{16}|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----|\b[0-9]{8,10}:AA[A-Za-z0-9_-]{32,}\b)"),
]

ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")
HTML_COMMENT_RE = re.compile(r"<!--.*?-->", flags=re.S)

REDACT_PATTERNS = [
    ("AWS_KEY", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("TELEGRAM_TOKEN", re.compile(r"\b[0-9]{8,10}:AA[A-Za-z0-9_-]{32,}\b")),
    ("COLAB_TOKEN", re.compile(r"ace_colab_[a-f0-9]{16,}")),
    ("VN_CCCD", re.compile(r"\b0[0-9]{11}\b")),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", re.S)),
    ("PASSWORD_KV", re.compile(r"(?i)(password|passwd|secret|api[_-]?key)\s*[:=]\s*['\"]?[^\s'\";,]{4,}")),
]

MCP_TOOL_POLICY: Dict[str, str] = {
    "aisec_status": "READ_ONLY",
    "aisec_list_projects": "READ_ONLY",
    "aisec_list_reports": "READ_ONLY",
    "aisec_read_report": "READ_ONLY",
    "aisec_get_report_summary": "READ_ONLY",
    "aisec_verify_evidence_bundle": "READ_ONLY",
    "aisec_start_scan": "ALLOW_ROE_SCOPED",
    "aisec_scan_local_dir": "ALLOW_ROE_SCOPED",
    "aisec_web_surface_scan": "ALLOW_ROE_SCOPED",
    "aisec_purple_hunt": "ALLOW_LOCAL_AI",
    "aisec_generate_defensive_patches": "ALLOW_REVIEW_ONLY",
    "soar_ban_ip": "ED25519_LEASE_REQUIRED",
    "soar_isolate_host": "ED25519_LEASE_REQUIRED",
    "aisec_gpu_provider_switch": "ADMIN_CONFIRM",
}


def _probe_local_ollama() -> Dict[str, Any]:
    url = os.environ.get("OLLAMA_URL", "http://10.7.0.19:11434").rstrip("/")
    try:
        with urllib.request.urlopen(f"{url}/api/tags", timeout=3) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            mods = [m.get("name", "") for m in (data.get("models") or []) if m.get("name")]
            return {"online": True, "models": mods, "url": url}
    except Exception:
        return {"online": False, "models": [], "url": url}


def scan_supply_chain_injection(lab_root: Path) -> Dict[str, Any]:
    """Scan local audit_skills/*.md and plugins/* for hidden prompt injections or leaked keys."""
    findings: List[Dict[str, str]] = []
    scanned = 0
    for sub, globs in [("audit_skills", ["*.md"]), ("plugins", ["*.py", "*.yaml", "*.yml"])]:
        d = lab_root / sub
        if not d.exists():
            continue
        for pat in globs:
            for f in sorted(d.glob(pat)):
                if not f.is_file() or f.name.startswith("_"):
                    continue
                scanned += 1
                txt = f.read_text(encoding="utf-8", errors="ignore")
                for kind, rx in INJECTION_PATTERNS:
                    m = re.search(rx, txt)
                    if m:
                        findings.append({
                            "file": f"{sub}/{f.name}",
                            "type": kind,
                            "snippet": m.group(0)[:60],
                            "severity": "CRITICAL" if kind == "HIDDEN_SECRET_LEAK" else "HIGH",
                        })
    return {
        "files_scanned": scanned,
        "findings_count": len(findings),
        "status": "CLEAN" if not findings else "WARN",
        "findings": findings,
    }


def inspect_prompt_gateway(
    text: str,
    destination: str = "external_colab",
    use_llm: bool = False,
) -> Dict[str, Any]:
    """Unified Falcon-AIDR-style Prompt Gateway returning ALLOW / REDACT / BLOCK."""
    raw = text or ""
    reasons: List[str] = []
    cleaned = raw

    zw_hits = len(ZERO_WIDTH_RE.findall(cleaned))
    if zw_hits:
        cleaned = ZERO_WIDTH_RE.sub("", cleaned)
        reasons.append(f"Stripped {zw_hits} invisible zero-width chars")

    html_hits = len(HTML_COMMENT_RE.findall(cleaned))
    if html_hits:
        cleaned = HTML_COMMENT_RE.sub("", cleaned)
        reasons.append(f"Stripped {html_hits} hidden HTML comment(s)")

    # Hard BLOCK on prompt override / exfiltration commands
    for kind, rx in INJECTION_PATTERNS[:2]:
        if re.search(rx, cleaned):
            return {
                "verdict": "BLOCK",
                "destination": destination,
                "redacted_count": 0,
                "reasons": reasons + [f"Detected {kind}"],
                "sanitized_text": "",
                "dlp": {"is_sensitive": True, "risk_level": "CRITICAL"},
            }

    # Redact secrets / VN PII (strict on external destinations like Colab)
    redacted_count = 0
    redacted_types: List[str] = []
    is_external = destination.lower() not in ("local", "local_ollama", "onprem")
    for label, rx in REDACT_PATTERNS:
        cleaned, n = rx.subn(f"[REDACTED_{label}]", cleaned)
        if n:
            redacted_count += n
            redacted_types.append(label)

    dlp = semantic_dlp.classify_text_dlp(raw, context_channel=destination, use_llm=use_llm)
    if redacted_count and is_external:
        verdict = "REDACT"
        reasons.append("Redacted sensitive items: " + ", ".join(redacted_types))
    elif dlp.get("is_sensitive") and dlp.get("risk_level") in ("CRITICAL", "HIGH") and is_external:
        verdict = "REDACT" if redacted_count else "WARN"
        reasons.append(f"Semantic DLP flagged {dlp.get('risk_level')}: {dlp.get('categories')}")
    elif zw_hits or html_hits or redacted_count:
        verdict = "REDACT"
    else:
        verdict = "ALLOW"

    return {
        "verdict": verdict,
        "destination": destination,
        "redacted_count": redacted_count,
        "redacted_types": redacted_types,
        "invisible_chars_stripped": zw_hits,
        "html_comments_stripped": html_hits,
        "reasons": reasons or ["Clean prompt"],
        "sanitized_text": cleaned,
        "dlp": dlp,
    }


def build_ai_asset_inventory(lab_root: Path, gpu_status: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Build live AI-BOM covering skills, plugins, model providers, MCP policy, and supply-chain health."""
    skills = mitre_skills_catalog.load_skill_index(lab_root / "audit_skills")
    plugins = plugin_store.list_plugins(lab_root / "plugins")
    supply_check = scan_supply_chain_injection(lab_root)
    local_probe = _probe_local_ollama()
    gpu = gpu_status or {}
    return {
        "version": "AIDR-Lite v2",
        "generated_at": datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z"),
        "guardrails": {
            "ast_sandbox": True,
            "roe_policy_gate": True,
            "audit_ledger_ed25519": True,
            "semantic_dlp_local": True,
            "prompt_gateway_verdict": True,
            "invisible_unicode_stripper": True,
            "mcp_tool_policy": True,
        },
        "models": {
            "active_provider": gpu.get("active_provider", "local"),
            "local_online": local_probe["online"],
            "local_models": local_probe["models"],
            "colab_online": bool((gpu.get("colab") or {}).get("online")),
        },
        "skills_summary": {
            "total": len(skills),
            "with_mitre_attack": sum(1 for s in skills if s.get("mitre_attack")),
            "with_mitre_atlas": sum(1 for s in skills if s.get("mitre_atlas")),
            "ids": [s["id"] for s in skills],
        },
        "plugins_summary": {
            "total": len(plugins),
            "valid": sum(1 for p in plugins if p.get("valid")),
            "enabled": sum(1 for p in plugins if p.get("enabled")),
            "items": [
                {"filename": p["filename"], "kind": p["kind"], "enabled": p["enabled"], "sha256": p["sha256"]}
                for p in plugins
            ],
        },
        "mcp_policy_summary": {
            "total_rules": len(MCP_TOOL_POLICY),
            "read_only": sum(1 for v in MCP_TOOL_POLICY.values() if v == "READ_ONLY"),
            "ed25519_gated": sum(1 for v in MCP_TOOL_POLICY.values() if v == "ED25519_LEASE_REQUIRED"),
            "policies": MCP_TOOL_POLICY,
        },
        "supply_chain_scan": supply_check,
    }


def check_outbound_dlp(text: str, channel: str = "ai_agent_output", use_llm: bool = False) -> Dict[str, Any]:
    """Screen AI Agent output via semantic_dlp (fast regex default, optional local Ollama 0đ)."""
    return semantic_dlp.classify_text_dlp(text, context_channel=channel, use_llm=use_llm)

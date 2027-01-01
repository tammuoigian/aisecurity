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

import aivss_scorer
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

# OWASP AIVSS v1.0 (ASI01-ASI10) mapping for ACEFOODS AI SecOps v14.0
# Each entry uses categorical ES (N=Narrow, M=Moderate, W=Wide) — zero arithmetic on labels.
ASI_AIVSS_CATALOG: List[Dict[str, Any]] = [
    {"id": "ASI01", "title": "Agent Goal Hijack (Prompt Injection)", "cvss_baseline": 9.2, "vector": "LC:D/CP:S/AP:C/RH:N/ES:M", "control": "Prompt Gateway (BLOCK) + Invisible-Unicode Stripper"},
    {"id": "ASI02", "title": "Tool Misuse & Exploitation", "cvss_baseline": 8.3, "vector": "LC:I/CP:N/AP:N/RH:N/ES:M", "control": "MCP_TOOL_POLICY (READ_ONLY / RoE Gate)"},
    {"id": "ASI03", "title": "Identity & Privilege Abuse", "cvss_baseline": 9.4, "vector": "LC:M/CP:N/AP:N/RH:N/ES:M", "control": "Ed25519 Single-Use SOAR Lease (TTL 90s)"},
    {"id": "ASI04", "title": "Agentic Supply Chain Vulnerabilities", "cvss_baseline": 8.8, "vector": "LC:I/CP:N/AP:N/RH:N/ES:W", "control": "Supply-Chain Scan + AST Sandbox + SHA-256 Plugins"},
    {"id": "ASI05", "title": "Unexpected Code Execution", "cvss_baseline": 8.9, "vector": "LC:D/CP:N/AP:N/RH:P/ES:M", "control": "Zero-Intent Planner (no exec) + AST Sandbox"},
    {"id": "ASI06", "title": "Memory & Context Poisoning", "cvss_baseline": 7.8, "vector": "LC:D/CP:C/AP:N/RH:N/ES:W", "control": "Dual Graph Anti-Hallucination Gate (Fact->proves->Finding)"},
    {"id": "ASI07", "title": "Insecure Inter-Agent Communication", "cvss_baseline": 7.1, "vector": "LC:I/CP:S/AP:L/RH:N/ES:W", "control": "Audit Ledger SHA-256 Chain + LAN Isolation"},
    {"id": "ASI08", "title": "Cascading Failures", "cvss_baseline": 7.9, "vector": "LC:I/CP:S/AP:L/RH:P/ES:W", "control": "Hybrid GPU Auto-Failover + Colab 45m Auto-Stop"},
    {"id": "ASI09", "title": "Human-Agent Trust Exploitation", "cvss_baseline": 5.7, "vector": "LC:D/CP:N/AP:C/RH:D/ES:N", "control": "Human-in-the-Loop Telegram /approve + Evidence Bundle"},
    {"id": "ASI10", "title": "Rogue Agents", "cvss_baseline": 9.4, "vector": "LC:D/CP:C/AP:L/RH:D/ES:W", "control": "RoE Deny-Wins + 27 Invariants + Audit Ledger"},
]


def _destination_to_es(destination: str) -> str:
    """Map inference destination to OWASP AIVSS v1.0 Exposure Scale (ES: N/M/W)."""
    d = (destination or "").strip().lower()
    if d in ("local", "local_ollama", "onprem"):
        return "N"
    if d in ("lan", "internal", "siem", "purple"):
        return "M"
    return "W"


def evaluate_rh_evidence_negative_test(rh_evidence: str | None = None) -> Dict[str, Any]:
    """
    Negative test enforcing OWASP AIVSS v1.0 Section 6.9:
    When Recovery/Human-in-the-loop (RH) evidence is missing, scorer MUST emit
    RH:X, evidence_incomplete=True, and reassess_required=True (never assume RH:N).
    """
    has_evidence = bool((rh_evidence or "").strip())
    rh_val = "N" if has_evidence else "X"
    scored = aivss_scorer.score_aivss(
        cvss_score=5.7,
        metrics={"LC": "D", "CP": "N", "AP": "C", "RH": rh_val, "ES": "N"},
        finding_id="NEG-TEST-RH-EVIDENCE",
        base_bod_tier="60D",
    )
    ok = (
        not has_evidence
        and scored["metrics"]["RH"] == "X"
        and scored["evidence_incomplete"] is True
        and scored["reassess_required"] is True
        and scored["agentic_effect_class_min"] == "A1"
        and scored["agentic_effect_class_max"] == "A2"
    )
    return {
        "test_id": "NEG-TEST-RH-EVIDENCE",
        "rh_evidence_provided": has_evidence,
        "expected_rh_when_missing": "X",
        "actual_rh": scored["metrics"]["RH"],
        "effect_class": scored["agentic_effect_class"],
        "effect_class_range": f"{scored['agentic_effect_class_min']}..{scored['agentic_effect_class_max']}",
        "evidence_incomplete": scored["evidence_incomplete"],
        "reassess_required": scored["reassess_required"],
        "pass": ok,
    }


def build_aivss_summary() -> Dict[str, Any]:
    """Compute read-only OWASP AIVSS v1.0 posture over ASI01-ASI10 + negative test."""
    items: List[Dict[str, Any]] = []
    es_counts = {"N": 0, "M": 0, "W": 0, "X": 0}
    class_counts = {"A0": 0, "A1": 0, "A2": 0, "AX": 0}
    for entry in ASI_AIVSS_CATALOG:
        sc = aivss_scorer.score_aivss(
            cvss_score=entry["cvss_baseline"],
            vector=entry["vector"],
            finding_id=entry["id"],
            base_bod_tier="60D",
        )
        es = sc["metrics"]["ES"]
        es_counts[es] = es_counts.get(es, 0) + 1
        cls = sc["agentic_effect_class"]
        class_counts[cls] = class_counts.get(cls, 0) + 1
        items.append({
            "id": entry["id"],
            "title": entry["title"],
            "es": es,
            "vector": sc["vector"],
            "cvss_baseline": sc["cvss_score"],
            "effect_class": cls,
            "aivss_u": sc["aivss_u"],
            "aivss_score": sc["aivss_score"],
            "bod2604_adjusted_tier": sc["bod2604_adjusted_tier"],
            "control": entry["control"],
        })
    fixtures = aivss_scorer.run_conformance_tests()
    neg_test = evaluate_rh_evidence_negative_test(rh_evidence=None)
    return {
        "spec_version": aivss_scorer.SPEC_VERSION,
        "conformance": {
            "passed": fixtures["passed"],
            "total": fixtures["total"],
            "all_pass": fixtures["all_pass"],
        },
        "rh_evidence_negative_test": neg_test,
        "es_distribution": es_counts,
        "effect_class_distribution": class_counts,
        "asi_catalog": items,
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
    es_label = _destination_to_es(destination)
    for kind, rx in INJECTION_PATTERNS[:2]:
        if re.search(rx, cleaned):
            asi_id = "ASI01" if kind == "PROMPT_OVERRIDE" else "ASI02"
            aivss_tag = aivss_scorer.score_aivss(
                cvss_score=9.2 if asi_id == "ASI01" else 8.3,
                metrics={"LC": "D" if asi_id == "ASI01" else "I", "CP": "S" if asi_id == "ASI01" else "N", "AP": "C" if asi_id == "ASI01" else "N", "RH": "N", "ES": es_label},
                finding_id=asi_id,
                base_bod_tier="14D",
            )
            return {
                "verdict": "BLOCK",
                "destination": destination,
                "redacted_count": 0,
                "reasons": reasons + [f"Detected {kind}"],
                "sanitized_text": "",
                "dlp": {"is_sensitive": True, "risk_level": "CRITICAL"},
                "aivss_assessment": {
                    "asi_id": asi_id,
                    "es": es_label,
                    "vector": aivss_tag["vector"],
                    "effect_class": aivss_tag["agentic_effect_class"],
                    "aivss_u": aivss_tag["aivss_u"],
                    "aivss_score": aivss_tag["aivss_score"],
                    "bod2604_adjusted_tier": aivss_tag["bod2604_adjusted_tier"],
                },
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

    aivss_assessment = None
    if verdict in ("REDACT", "WARN"):
        sc = aivss_scorer.score_aivss(
            cvss_score=7.5 if redacted_count else 5.5,
            metrics={"LC": "M", "CP": "S" if is_external else "N", "AP": "N", "RH": "N", "ES": es_label},
            finding_id="ASI06" if redacted_count else "ASI04",
            base_bod_tier="60D",
        )
        aivss_assessment = {
            "asi_id": "ASI06" if redacted_count else "ASI04",
            "es": es_label,
            "vector": sc["vector"],
            "effect_class": sc["agentic_effect_class"],
            "aivss_u": sc["aivss_u"],
            "aivss_score": sc["aivss_score"],
            "bod2604_adjusted_tier": sc["bod2604_adjusted_tier"],
        }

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
        "aivss_assessment": aivss_assessment,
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
        "aivss_v1_summary": build_aivss_summary(),
    }


def check_outbound_dlp(text: str, channel: str = "ai_agent_output", use_llm: bool = False) -> Dict[str, Any]:
    """Screen AI Agent output via semantic_dlp (fast regex default, optional local Ollama 0đ)."""
    return semantic_dlp.classify_text_dlp(text, context_channel=channel, use_llm=use_llm)

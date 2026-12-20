#!/usr/bin/env python3
"""aidr_lite.py — CyberServal AIDR-inspired Lightweight AI Detection & Response (0% Prod impact).

Provides:
1. AI Asset Inventory (AI-BOM): Skills, Plugins, LLM Providers, Guardrails.
2. Static Prompt-Injection & Credential Supply-Chain Scanner across Skills/Plugins.
3. Outbound Semantic DLP check wrapper (reuses semantic_dlp.py, local Ollama 0đ).
"""
from __future__ import annotations

import re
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


def build_ai_asset_inventory(lab_root: Path, gpu_status: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Build live AI-BOM covering skills, plugins, model providers, and supply-chain health."""
    skills = mitre_skills_catalog.load_skill_index(lab_root / "audit_skills")
    plugins = plugin_store.list_plugins(lab_root / "plugins")
    supply_check = scan_supply_chain_injection(lab_root)
    gpu = gpu_status or {}
    return {
        "generated_at": datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z"),
        "guardrails": {
            "ast_sandbox": True,
            "roe_policy_gate": True,
            "audit_ledger_ed25519": True,
            "semantic_dlp_local": True,
        },
        "models": {
            "active_provider": gpu.get("active_provider", "local"),
            "local_online": bool((gpu.get("local") or {}).get("online")),
            "local_models": (gpu.get("local") or {}).get("models", []),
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
        "supply_chain_scan": supply_check,
    }


def check_outbound_dlp(text: str, channel: str = "ai_agent_output", use_llm: bool = False) -> Dict[str, Any]:
    """Screen AI Agent output via semantic_dlp (fast regex default, optional local Ollama 0đ)."""
    return semantic_dlp.classify_text_dlp(text, context_channel=channel, use_llm=use_llm)

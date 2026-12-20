"""mitre_skills_catalog.py — Progressive-Disclosure Security Skills Loader.

Inspired by Anthropic-Cybersecurity-Skills (agentskills.io standard):
1. Scans ONLY YAML frontmatter (MITRE ATT&CK, D3FEND, NIST CSF 2.0, ATLAS, triggers) first.
2. Routes & loads the full Markdown body ONLY for top matching skills (keeps Ollama 9B fast & focused).
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List

DEFAULT_SKILLS_DIR = Path(__file__).resolve().parent.parent / "audit_skills"


def _parse_frontmatter(text: str) -> tuple[Dict[str, Any], str]:
    m = re.match(r"^---\r?\n(.*?)\r?\n---\r?\n?(.*)$", text, flags=re.S)
    if not m:
        return {}, text
    raw_fm, body = m.group(1), m.group(2)
    meta: Dict[str, Any] = {}
    for line in raw_fm.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or ":" not in s:
            continue
        k, v = s.split(":", 1)
        k, v = k.strip(), v.strip()
        if v.startswith("[") and v.endswith("]"):
            meta[k] = [x.strip().strip("'\"") for x in v[1:-1].split(",") if x.strip()]
        else:
            meta[k] = v.strip("'\"")
    return meta, body.strip()


def load_skill_index(skills_dir: Path = DEFAULT_SKILLS_DIR) -> List[Dict[str, Any]]:
    """Return lightweight metadata index only (progressive disclosure stage 1)."""
    out: List[Dict[str, Any]] = []
    if not skills_dir.exists():
        return out
    for p in sorted(skills_dir.glob("*.md")):
        meta, _ = _parse_frontmatter(p.read_text(encoding="utf-8", errors="ignore"))
        if not meta.get("id"):
            continue
        out.append({
            "id": meta.get("id"),
            "name": meta.get("name", p.stem),
            "description": meta.get("description", ""),
            "stacks": meta.get("stacks", []),
            "mitre_attack": meta.get("mitre_attack", []),
            "mitre_d3fend": meta.get("mitre_d3fend", []),
            "mitre_atlas": meta.get("mitre_atlas", []),
            "nist_csf": meta.get("nist_csf", []),
            "triggers": meta.get("triggers", []),
            "path": str(p),
        })
    return out


def route_relevant_skills(query: str, top_k: int = 2, skills_dir: Path = DEFAULT_SKILLS_DIR) -> List[Dict[str, Any]]:
    """Match query against YAML triggers, stacks, and MITRE IDs; load body ONLY for top_k matches."""
    q = (query or "").lower()
    scored: List[tuple[int, Dict[str, Any]]] = []
    for item in load_skill_index(skills_dir):
        score = 0
        for tok in item["triggers"]:
            if str(tok).lower() in q:
                score += 3
        for tok in item["stacks"]:
            if str(tok).lower() in q:
                score += 2
        for tid in item["mitre_attack"] + item["mitre_atlas"] + item["mitre_d3fend"]:
            if str(tid).lower() in q:
                score += 4
        if score > 0:
            scored.append((score, item))
    scored.sort(key=lambda x: x[0], reverse=True)
    results = []
    for score, item in scored[:top_k]:
        _, body = _parse_frontmatter(Path(item["path"]).read_text(encoding="utf-8", errors="ignore"))
        results.append({**item, "score": score, "body": body})
    return results

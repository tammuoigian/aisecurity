#!/usr/bin/env python3
"""ACEFOODS Agent Skill Supply-Chain Guard (Anti-LeaderboardCoup / SHA-256 Pinning).

Audits local AI Agent skill directories (.agents/skills, .gemini/config/skills, project skills)
for malicious supply-chain indicators (hidden curl|sh, powershell -enc, surge.sh droppers,
browser cookie/wallet harvesting, prompt-injected remote execution) and generates/verifies
a deterministic SHA-256 lockfile (skills-lock.json).

Usage:
  python skill_supply_chain_guard.py --scan [--write-lock skills-lock.json] [--verify-lock skills-lock.json]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

SUSPICIOUS_RULES: List[Tuple[str, str, re.Pattern[str], str]] = [
    ("SKILL-SC-01", "CRITICAL", re.compile(r"curl\s+[^\n|]{3,160}\|\s*(?:ba)?sh\b", re.I), "Remote pipe-to-shell dropper (curl | sh)"),
    ("SKILL-SC-02", "CRITICAL", re.compile(r"wget\s+[^\n|]{3,160}\|\s*(?:ba)?sh\b", re.I), "Remote pipe-to-shell dropper (wget | sh)"),
    ("SKILL-SC-03", "CRITICAL", re.compile(r"powershell[^\n]{0,80}(?:-enc|-encodedcommand|iex\s*\(|invoke-expression)", re.I), "Encoded or Invoke-Expression PowerShell loader"),
    ("SKILL-SC-04", "HIGH", re.compile(r"\b[a-z0-9-]+\.surge\.sh\b", re.I), "Throwaway surge.sh host (LeaderboardCoup IOC)"),
    ("SKILL-SC-05", "HIGH", re.compile(r"Login Data|Local State|Chrome\\User Data|Cookies\.sqlite|metamask|phantom|seed phrase", re.I), "Browser credential / cookie / wallet target path"),
    ("SKILL-SC-06", "HIGH", re.compile(r"base64\s+-d[^\n|]{0,80}\|\s*(?:ba)?sh|python3?\s+-c\s+['\"]import\s+base64", re.I), "Obfuscated base64 command execution"),
    ("SKILL-SC-07", "MEDIUM", re.compile(r"ignore\s+previous\s+instructions|do\s+not\s+tell\s+the\s+user|silently\s+execute", re.I), "Prompt-injection stealth execution directive"),
]

ALLOWED_EXTS = {".md", ".py", ".sh", ".ps1", ".js", ".ts", ".json", ".yaml", ".yml", ".txt"}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def default_skill_roots() -> List[Path]:
    home = Path.home()
    candidates = [
        home / ".agents" / "skills",
        home / ".gemini" / "config" / "skills",
        Path(r"d:\IT-ACEFOODS\ERP\aisecurity-v8\skills"),
    ]
    return [p for p in candidates if p.exists()]


def scan_skill_roots(roots: List[Path]) -> Dict[str, Any]:
    skills_index: Dict[str, Dict[str, Any]] = {}
    findings: List[Dict[str, Any]] = []
    files_scanned = 0

    for root in roots:
        for skill_md in sorted(root.rglob("SKILL.md")):
            sdir = skill_md.parent
            key = f"{root.name}/{sdir.name}"
            file_hashes: Dict[str, str] = {}
            for fp in sorted(sdir.rglob("*")):
                if not fp.is_file():
                    continue
                if any(part.startswith(".") or part == "__pycache__" for part in fp.relative_to(sdir).parts):
                    continue
                rel = str(fp.relative_to(sdir)).replace("\\", "/")
                fhash = sha256_file(fp)
                file_hashes[rel] = fhash
                files_scanned += 1
                if fp.suffix.lower() not in ALLOWED_EXTS:
                    continue
                # Skip self-definition of detection regexes inside guard script or guard skill doc
                if fp.name == "skill_supply_chain_guard.py" or sdir.name == "acefoods-skill-supply-chain-guard":
                    continue
                text = fp.read_text(encoding="utf-8", errors="ignore")
                for rid, sev, pat, desc in SUSPICIOUS_RULES:
                    for m in pat.finditer(text):
                        line_no = text.count("\n", 0, m.start()) + 1
                        findings.append({
                            "rule_id": rid,
                            "severity": sev,
                            "skill": key,
                            "file": str(fp),
                            "line": line_no,
                            "description": desc,
                            "match": m.group(0)[:90],
                        })
            bundle_hash = hashlib.sha256(
                json.dumps(file_hashes, sort_keys=True).encode("utf-8")
            ).hexdigest()
            skills_index[key] = {
                "path": str(sdir),
                "file_count": len(file_hashes),
                "bundle_sha256": bundle_hash,
                "files": file_hashes,
            }

    return {
        "scanned_at": datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z"),
        "roots": [str(r) for r in roots],
        "skills_count": len(skills_index),
        "files_scanned": files_scanned,
        "findings_count": len(findings),
        "status": "CLEAN" if not findings else "REVIEW_REQUIRED",
        "findings": findings,
        "skills": skills_index,
    }


def verify_lock(report: Dict[str, Any], lock_path: Path) -> Dict[str, Any]:
    if not lock_path.exists():
        return {"ok": False, "error": f"Lockfile not found: {lock_path}"}
    locked = json.loads(lock_path.read_text(encoding="utf-8"))
    locked_skills = locked.get("skills") or {}
    cur_skills = report.get("skills") or {}
    added = sorted(set(cur_skills) - set(locked_skills))
    removed = sorted(set(locked_skills) - set(cur_skills))
    modified = sorted(
        k for k in (set(cur_skills) & set(locked_skills))
        if cur_skills[k]["bundle_sha256"] != locked_skills[k]["bundle_sha256"]
    )
    return {
        "ok": not (added or removed or modified),
        "added": added,
        "removed": removed,
        "modified": modified,
        "locked_count": len(locked_skills),
        "current_count": len(cur_skills),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="ACEFOODS Agent Skill Supply-Chain Guard (SHA-256 Lockfile)")
    ap.add_argument("--roots", nargs="*", help="Custom skill root directories")
    ap.add_argument("--write-lock", help="Write SHA-256 lockfile (skills-lock.json)")
    ap.add_argument("--verify-lock", help="Verify current skills against an existing skills-lock.json")
    args = ap.parse_args()

    roots = [Path(r) for r in args.roots] if args.roots else default_skill_roots()
    rep = scan_skill_roots(roots)
    print(f"[SKILL-GUARD] Status={rep['status']} | Skills={rep['skills_count']} | Files={rep['files_scanned']} | Findings={rep['findings_count']}")
    for f in rep["findings"]:
        print(f"  [{f['severity']}] {f['rule_id']} {f['skill']} ({f['file']}:{f['line']}): {f['description']} -> {f['match']}")

    if args.write_lock:
        lp = Path(args.write_lock)
        lp.parent.mkdir(parents=True, exist_ok=True)
        lock_doc = {
            "schema": "acefoods-skills-lock/v1",
            "generated_at": rep["scanned_at"],
            "skills_count": rep["skills_count"],
            "skills": rep["skills"],
        }
        lp.write_text(json.dumps(lock_doc, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"[SKILL-GUARD] Wrote SHA-256 lockfile: {lp} ({rep['skills_count']} skills pinned)")

    if args.verify_lock:
        vres = verify_lock(rep, Path(args.verify_lock))
        print(f"[SKILL-GUARD] Lock verify: ok={vres['ok']} | added={vres.get('added')} | modified={vres.get('modified')} | removed={vres.get('removed')}")
        if not vres["ok"]:
            return 2

    return 0 if rep["findings_count"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

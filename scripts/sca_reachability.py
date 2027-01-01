#!/usr/bin/env python3
"""sca_reachability.py — Keygraph/Shannon-inspired SCA Reachability Filter for Trivy.

Filters noisy Trivy SCA reports (`02_trivy_sca.json`) by checking whether each
vulnerable package is actually imported/referenced in the target source tree.
Zero impact on Production; safe to run on any saved audit report folder.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Set

SOURCE_EXTS = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".cs", ".go", ".php", ".java", ".cshtml", ".aspx"}
SKIP_DIRS = {"node_modules", ".git", "bin", "obj", "dist", "build", ".next", "vendor", "__pycache__", ".venv", "venv"}


def _norm_pkg_tokens(pkg: str) -> List[str]:
    """Generate likely source-level import/namespace tokens for a package name."""
    raw = (pkg or "").strip()
    if not raw:
        return []
    tokens: Set[str] = set()
    # Strip npm scope if present, e.g. @babel/core -> core
    base = raw.split("/")[-1].strip()
    tokens.add(base.lower())
    tokens.add(base.lower().replace("-", "_"))
    tokens.add(base.lower().replace(".", "_"))
    # For .NET namespaces like Newtonsoft.Json -> Newtonsoft.Json, Newtonsoft
    if "." in raw and raw[0].isupper():
        tokens.add(raw.lower())
        tokens.add(raw.split(".")[0].lower())
    return [t for t in sorted(tokens) if len(t) >= 3]


def _collect_source_corpus(source_dir: Path, max_files: int = 2500, max_bytes_per_file: int = 200_000) -> str:
    """Build lowercase searchable text of imports/usages across project source files."""
    chunks: List[str] = []
    if not source_dir.exists():
        return ""
    count = 0
    for p in source_dir.rglob("*"):
        if count >= max_files:
            break
        if not p.is_file() or p.suffix.lower() not in SOURCE_EXTS:
            continue
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        try:
            if p.stat().st_size > max_bytes_per_file:
                continue
            chunks.append(p.read_text(encoding="utf-8", errors="ignore").lower())
            count += 1
        except Exception:
            continue
    return "\n".join(chunks)


def _is_pkg_reachable(pkg: str, corpus: str, pkg_cache: Dict[str, bool]) -> bool:
    key = (pkg or "").lower()
    if key in pkg_cache:
        return pkg_cache[key]
    if not corpus:
        pkg_cache[key] = False
        return False
    for tok in _norm_pkg_tokens(pkg):
        # Match import/require/using/from patterns or direct namespace references
        pat = re.compile(
            r"(?:import|from|require|using|include|use|package)\b[^\n]{0,80}\b" + re.escape(tok) + r"\b"
            + r"|\b" + re.escape(tok) + r"\s*[\.(/]"
        )
        if pat.search(corpus):
            pkg_cache[key] = True
            return True
    pkg_cache[key] = False
    return False


def analyze_trivy_reachability(
    trivy_json_path: Path,
    source_dir: Path | None = None,
    kev_ids: Set[str] | None = None,
) -> Dict[str, Any]:
    """Classify Trivy CVEs into REACHABLE vs INDIRECT_UNVERIFIED."""
    if not trivy_json_path.exists():
        return {"ok": False, "error": f"Trivy report not found: {trivy_json_path}"}
    data = json.loads(trivy_json_path.read_text(encoding="utf-8", errors="ignore"))
    corpus = _collect_source_corpus(source_dir) if source_dir else ""
    kev_set = {k.upper() for k in (kev_ids or set())}
    pkg_cache: Dict[str, bool] = {}

    items: List[Dict[str, Any]] = []
    for res in data.get("Results") or []:
        target = str(res.get("Target") or "")
        rtype = str(res.get("Type") or "")
        is_os = rtype in ("ubuntu", "debian", "alpine", "redhat", "centos", "rocky", "alma")
        for v in res.get("Vulnerabilities") or []:
            cve = str(v.get("VulnerabilityID") or "")
            pkg = str(v.get("PkgName") or "")
            sev = str(v.get("Severity") or "UNKNOWN").upper()
            reachable = False if is_os else _is_pkg_reachable(pkg, corpus, pkg_cache)
            in_kev = cve.upper() in kev_set
            status = "REACHABLE" if reachable else ("OS_PACKAGE" if is_os else "INDIRECT_UNVERIFIED")
            priority = "P0_NOW" if (reachable and (in_kev or sev == "CRITICAL")) else (
                "P1_SOON" if reachable and sev == "HIGH" else (
                    "P1_KEV" if in_kev else "P3_BACKLOG"
                )
            )
            items.append({
                "cve": cve,
                "package": pkg,
                "installed": v.get("InstalledVersion", ""),
                "fixed": v.get("FixedVersion", ""),
                "severity": sev,
                "target": target,
                "reachability": status,
                "in_kev": in_kev,
                "priority": priority,
            })

    total = len(items)
    reachable_cnt = sum(1 for x in items if x["reachability"] == "REACHABLE")
    indirect_cnt = sum(1 for x in items if x["reachability"] == "INDIRECT_UNVERIFIED")
    os_cnt = sum(1 for x in items if x["reachability"] == "OS_PACKAGE")
    noise_reduced_pct = round((indirect_cnt / total * 100.0), 1) if total else 0.0

    # Actionable first: P0_NOW > P1_KEV > P1_SOON > P3_BACKLOG
    rank = {"P0_NOW": 0, "P1_KEV": 1, "P1_SOON": 2, "P3_BACKLOG": 3}
    items.sort(key=lambda x: (rank.get(x["priority"], 9), x["severity"] != "CRITICAL", x["severity"] != "HIGH"))

    return {
        "ok": True,
        "summary": {
            "total_cves": total,
            "reachable": reachable_cnt,
            "indirect_unverified": indirect_cnt,
            "os_packages": os_cnt,
            "noise_reduced_pct": noise_reduced_pct,
            "source_scanned": bool(corpus),
        },
        "top_actionable": [x for x in items if x["priority"] in ("P0_NOW", "P1_KEV", "P1_SOON")][:25],
        "items": items,
    }


def enrich_report_folder(report_dir: Path, source_dir: Path | None = None, kev_ids: Set[str] | None = None) -> Dict[str, Any]:
    """Read `02_trivy_sca.json` inside `report_dir` and write `02b_trivy_reachability.json`."""
    trivy_file = report_dir / "02_trivy_sca.json"
    res = analyze_trivy_reachability(trivy_file, source_dir=source_dir, kev_ids=kev_ids)
    if res.get("ok"):
        (report_dir / "02b_trivy_reachability.json").write_text(
            json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8"
        )
    return res

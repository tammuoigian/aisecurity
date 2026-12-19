"""ACEFOODS OASM-Inspired External Attack Surface Management (EASM) Scanner v11.

Absorbs the core OASM (oasm.io) Discover -> Assess -> Operate pipeline natively on siemace (10.7.0.3):
  1. Subfinder  : Passive subdomain discovery for *.acefoods.vn (strictly excludes smokyace.vn).
  2. Httpx      : Live HTTP probing, tech-stack fingerprinting, title & IP mapping.
  3. Asset Diff : Compares against easm_baseline.json to alert on Shadow IT / new subdomains / drift.
  4. Katana     : Safe depth-2 endpoint/API crawl on demo.acefoods.vn (rate-limited).
  5. Nuclei     : Auto-updated CVE templates (critical,high, rate-limited 10 req/s).
  6. Trivy      : On-demand Docker/OS vulnerability scanner readiness.
  7. Audit Log  : Every EASM run is signed into the SHA-256 + Ed25519 Audit Ledger.
"""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

from agent_audit_ledger import append_audit_event

DATA_DIR = Path(os.environ.get("AISEC_DATA_DIR", "/opt/acefoods-ai-secops/data"))
EASM_BASELINE_FILE = DATA_DIR / "easm_baseline.json"
EASM_LATEST_FILE = DATA_DIR / "easm_latest.json"

CORE_DOMAINS = [
    "thienvuong2025.acefoods.vn",
    "hr.acefoods.vn",
    "cloud.acefoods.vn",
    "pdf.acefoods.vn",
    "demo.acefoods.vn",
    "qr.acefoods.vn",
    "mail.acefoods.vn",
]


def _run_cmd(cmd: List[str], stdin_text: str | None = None, timeout: int = 45) -> str:
    try:
        p = subprocess.run(
            cmd,
            input=stdin_text,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return p.stdout.strip()
    except Exception as exc:
        return f""


def _tool_ok(name: str) -> bool:
    try:
        return subprocess.run(["which", name], capture_output=True).returncode == 0
    except Exception:
        return False


def get_latest_easm() -> Dict[str, Any]:
    if EASM_LATEST_FILE.exists():
        try:
            return json.loads(EASM_LATEST_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {}


async def run_easm_pipeline(
    root_domain: str = "acefoods.vn",
    run_nuclei: bool = True,
    crawl_demo: bool = True,
) -> Dict[str, Any]:
    """Execute full OASM Discover -> Fingerprint -> Diff -> Crawl -> Nuclei CVE Assess pipeline."""
    t0 = time.monotonic()
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Subfinder passive subdomain discovery (exclude smokyace.vn strictly)
    sub_out = ""
    if _tool_ok("subfinder"):
        sub_out = await asyncio.to_thread(
            _run_cmd, ["subfinder", "-d", root_domain, "-silent", "-timeout", "15"], None, 40
        )
    discovered = sorted({
        ln.strip().lower()
        for ln in (sub_out.splitlines() + CORE_DOMAINS)
        if ln.strip() and "smokyace" not in ln.lower() and root_domain in ln.lower()
    })

    # 2. Httpx live fingerprinting & tech detection
    live_assets: List[Dict[str, Any]] = []
    if _tool_ok("httpx") and discovered:
        httpx_out = await asyncio.to_thread(
            _run_cmd,
            ["httpx", "-silent", "-json", "-title", "-tech-detect", "-status-code", "-ip", "-timeout", "6", "-rl", "15"],
            "\n".join(discovered),
            60,
        )
        for ln in httpx_out.splitlines():
            ln = ln.strip()
            if not ln:
                continue
            try:
                j = json.loads(ln)
                url = str(j.get("url", ""))
                if "smokyace" in url.lower():
                    continue
                live_assets.append({
                    "url": url,
                    "host": j.get("host", ""),
                    "status_code": j.get("status_code", 0),
                    "title": str(j.get("title", ""))[:80],
                    "tech": j.get("tech") or [],
                    "ip": (j.get("a") or [j.get("host", "")])[0] if isinstance(j.get("a"), list) else j.get("host", ""),
                })
            except Exception:
                pass

    # 3. Asset Diffing vs previous baseline (Shadow IT detection)
    prev_subs: List[str] = []
    if EASM_BASELINE_FILE.exists():
        try:
            prev_subs = json.loads(EASM_BASELINE_FILE.read_text(encoding="utf-8")).get("subdomains", [])
        except Exception:
            pass
    prev_set = set(prev_subs)
    new_subdomains = sorted(set(discovered) - prev_set) if prev_subs else []
    EASM_BASELINE_FILE.write_text(
        json.dumps({"updated_at": datetime.now().astimezone().isoformat(timespec="seconds"), "subdomains": discovered}, indent=2),
        encoding="utf-8",
    )

    # 4. Katana safe crawl on demo.acefoods.vn
    demo_endpoints: List[str] = []
    if crawl_demo and _tool_ok("katana"):
        kat_out = await asyncio.to_thread(
            _run_cmd,
            ["katana", "-u", "https://demo.acefoods.vn", "-d", "2", "-silent", "-rl", "10", "-c", "4", "-ct", "15"],
            None,
            25,
        )
        demo_endpoints = sorted({ln.strip() for ln in kat_out.splitlines() if ln.strip()})[:60]

    # 5. Nuclei auto-updated CVE scan (critical,high only, safe rate-limit 10 req/s)
    nuclei_findings: List[Dict[str, Any]] = []
    if run_nuclei and _tool_ok("nuclei"):
        targets = [f"https://{d}" for d in CORE_DOMAINS]
        nuc_out = await asyncio.to_thread(
            _run_cmd,
            [
                "nuclei", "-silent", "-jsonl",
                "-severity", "critical,high",
                "-tags", "cve,misconfig,exposure",
                "-rl", "10", "-c", "5", "-timeout", "5", "-retries", "1",
            ],
            "\n".join(targets),
            90,
        )
        for ln in nuc_out.splitlines():
            ln = ln.strip()
            if not ln:
                continue
            try:
                j = json.loads(ln)
                info = j.get("info") or {}
                nuclei_findings.append({
                    "template_id": j.get("template-id", ""),
                    "name": info.get("name", ""),
                    "severity": info.get("severity", ""),
                    "matched_at": j.get("matched-at", ""),
                })
            except Exception:
                pass

    result = {
        "created_at": datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z"),
        "elapsed_sec": round(time.monotonic() - t0, 2),
        "root_domain": root_domain,
        "tools_ready": {
            "subfinder": _tool_ok("subfinder"),
            "httpx": _tool_ok("httpx"),
            "katana": _tool_ok("katana"),
            "nuclei": _tool_ok("nuclei"),
            "trivy": _tool_ok("trivy"),
        },
        "subdomains_total": len(discovered),
        "subdomains": discovered,
        "new_subdomains_shadow_it": new_subdomains,
        "live_assets_count": len(live_assets),
        "live_assets": live_assets[:30],
        "katana_demo_endpoints_count": len(demo_endpoints),
        "katana_demo_endpoints": demo_endpoints[:25],
        "nuclei_high_crit_count": len(nuclei_findings),
        "nuclei_findings": nuclei_findings[:20],
    }

    EASM_LATEST_FILE.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    append_audit_event(
        actor="easm_oasm_scanner",
        action="easm_scan_completed",
        target=f"*.{root_domain}",
        outcome="PASS" if len(nuclei_findings) == 0 and len(new_subdomains) == 0 else "WARN",
        details={
            "subdomains": len(discovered),
            "shadow_it": len(new_subdomains),
            "live_assets": len(live_assets),
            "katana_demo": len(demo_endpoints),
            "nuclei_high_crit": len(nuclei_findings),
        },
    )
    return result

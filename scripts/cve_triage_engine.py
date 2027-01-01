#!/usr/bin/env python3
"""
cve_triage_engine.py — Zero-Key Multi-Source CVE Triage & Prioritization Engine (v14.0)
Inspired by mukul975/cve-mcp-server, built natively into ACEFOODS AI Security Audit:
  1. Strict CVE ID validation (prevents SSRF/injection; outbound HTTPS only).
  2. Multi-source fan-out (0 VND, no API key required):
       - NIST NVD API v2.0 (with transparent fallback to CIRCL CVE & OSV.dev)
       - FIRST.org EPSS API (30-day exploitation probability & percentile)
       - CISA KEV Catalog (6-hour local cache)
  3. Composite Risk Score (0..100) with CISA KEV Hard Override (>= 76 -> CRITICAL).
  4. SSVC v2 Deployer Decision (Act / Attend / Track* / Track).
  5. Optional OWASP AIVSS v1.0 + BOD 26-04 bridge when an agentic vector is supplied.
"""
from __future__ import annotations

import concurrent.futures
import json
import os
import re
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

DATA_DIR = Path(os.environ.get("AISEC_DATA_DIR", "/opt/acefoods-ai-secops/data"))
KEV_CACHE_FILE = DATA_DIR / "cisa_kev_cache.json"
KEV_CACHE_TTL_SEC = 6 * 3600

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.I)

CISA_KEV_URLS = (
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
)
UA = "ACEFOODS-AI-SecOps/14.0"


def _http_get_json(url: str, timeout: int = 10) -> Optional[Dict[str, Any]]:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", errors="replace"))
    except Exception:
        return None


def _load_kev_map() -> Dict[str, Dict[str, Any]]:
    """Load CISA KEV catalog indexed by CVE ID with 6-hour local disk cache."""
    try:
        if KEV_CACHE_FILE.exists() and (time.time() - KEV_CACHE_FILE.stat().st_mtime) < KEV_CACHE_TTL_SEC:
            raw = json.loads(KEV_CACHE_FILE.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and raw:
                return raw
    except Exception:
        pass

    for url in CISA_KEV_URLS:
        data = _http_get_json(url, timeout=12)
        if data and isinstance(data.get("vulnerabilities"), list):
            kev_map: Dict[str, Dict[str, Any]] = {}
            for v in data["vulnerabilities"]:
                cid = str(v.get("cveID") or "").upper()
                if cid:
                    kev_map[cid] = {
                        "vendor": v.get("vendorProject"),
                        "product": v.get("product"),
                        "name": v.get("vulnerabilityName"),
                        "date_added": v.get("dateAdded"),
                        "due_date": v.get("dueDate"),
                        "ransomware_use": v.get("knownRansomwareCampaignUse"),
                        "required_action": v.get("requiredAction"),
                    }
            try:
                DATA_DIR.mkdir(parents=True, exist_ok=True)
                KEV_CACHE_FILE.write_text(json.dumps(kev_map, ensure_ascii=False), encoding="utf-8")
            except Exception:
                pass
            return kev_map

    # Stale cache fallback if network unavailable
    if KEV_CACHE_FILE.exists():
        try:
            return json.loads(KEV_CACHE_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {}


def _fetch_epss(cve_id: str) -> Dict[str, Any]:
    data = _http_get_json(f"https://api.first.org/data/v1/epss?cve={cve_id}", timeout=8)
    items = (data or {}).get("data") or []
    if items and isinstance(items[0], dict):
        return {
            "ok": True,
            "epss": round(float(items[0].get("epss") or 0.0), 5),
            "percentile": round(float(items[0].get("percentile") or 0.0), 4),
            "date": items[0].get("date"),
        }
    return {"ok": False, "epss": 0.0, "percentile": 0.0, "date": None}


def _fetch_nvd_or_fallback(cve_id: str) -> Dict[str, Any]:
    """Fetch CVSS/CWE/description from NIST NVD v2.0 with fallback to CIRCL & OSV.dev."""
    nvd = _http_get_json(f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}", timeout=10)
    vulns = (nvd or {}).get("vulnerabilities") or []
    if vulns:
        cve_obj = (vulns[0] or {}).get("cve") or {}
        descs = cve_obj.get("descriptions") or []
        summary = next((d.get("value") for d in descs if d.get("lang") == "en"), "") or (descs[0].get("value") if descs else "")
        metrics = cve_obj.get("metrics") or {}
        cvss_score = None
        cvss_vector = None
        cvss_version = None
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
            arr = metrics.get(key) or []
            if arr:
                cd = (arr[0] or {}).get("cvssData") or {}
                if cd.get("baseScore") is not None:
                    cvss_score = float(cd["baseScore"])
                    cvss_vector = cd.get("vectorString")
                    cvss_version = cd.get("version")
                    break
        cwes: List[str] = []
        for w in (cve_obj.get("weaknesses") or []):
            for d in (w.get("description") or []):
                val = str(d.get("value") or "")
                if val.startswith("CWE-") and val not in cwes:
                    cwes.append(val)
        return {
            "source": "NIST_NVD_v2",
            "published": cve_obj.get("published"),
            "cvss_score": cvss_score,
            "cvss_version": cvss_version,
            "cvss_vector": cvss_vector,
            "cwes": cwes[:5],
            "summary": str(summary)[:420],
        }

    # Fallback 1: CIRCL CVE
    circl = _http_get_json(f"https://cve.circl.lu/api/cve/{cve_id}", timeout=8)
    if circl and (circl.get("summary") or circl.get("cvss") or circl.get("containers")):
        cna = ((circl.get("containers") or {}).get("cna")) or {}
        summary = circl.get("summary") or ((cna.get("descriptions") or [{}])[0].get("value") if cna.get("descriptions") else "")
        score = circl.get("cvss")
        if score is None:
            for m in (cna.get("metrics") or []):
                for mk in ("cvssV3_1", "cvssV3_0", "cvssV4_0"):
                    if isinstance(m.get(mk), dict) and m[mk].get("baseScore") is not None:
                        score = float(m[mk]["baseScore"])
                        break
        return {
            "source": "CIRCL_FALLBACK",
            "published": circl.get("Published"),
            "cvss_score": float(score) if score is not None else None,
            "cvss_version": "3.1" if score is not None else None,
            "cvss_vector": circl.get("cvss-vector"),
            "cwes": [circl["cwe"]] if circl.get("cwe") else [],
            "summary": str(summary)[:420],
        }

    # Fallback 2: OSV.dev
    osv = _http_get_json(f"https://api.osv.dev/v1/vulns/{cve_id}", timeout=8)
    if osv and osv.get("id"):
        return {
            "source": "OSV_FALLBACK",
            "published": osv.get("published"),
            "cvss_score": None,
            "cvss_version": None,
            "cvss_vector": None,
            "cwes": [],
            "summary": str(osv.get("summary") or osv.get("details") or "")[:420],
        }

    return {
        "source": "UNAVAILABLE",
        "published": None,
        "cvss_score": None,
        "cvss_version": None,
        "cvss_vector": None,
        "cwes": [],
        "summary": "Không lấy được metadata từ NVD/CIRCL/OSV (có thể đang bị giới hạn mạng).",
    }


def _compute_composite_and_ssvc(cvss: Optional[float], epss: float, in_kev: bool, ransomware_kev: bool) -> Dict[str, Any]:
    """Compute composite 0..100 risk score with CISA KEV Hard Override (>= 76 CRITICAL) and SSVC v2 decision."""
    cvss_norm = (float(cvss) / 10.0) * 55.0 if cvss is not None else 25.0
    epss_norm = min(1.0, max(0.0, float(epss))) * 35.0
    kev_boost = 20.0 if in_kev else 0.0
    ransom_boost = 8.0 if ransomware_kev else 0.0
    score = round(min(100.0, cvss_norm + epss_norm + kev_boost + ransom_boost), 1)

    # Hard Override (from mukul975/cve-mcp-server): Any CISA KEV CVE is guaranteed CRITICAL (>= 76)
    kev_override = False
    if in_kev and score < 76.0:
        score = 76.0
        kev_override = True

    if in_kev or score >= 76.0:
        band = "CRITICAL"
    elif score >= 55.0:
        band = "HIGH"
    elif score >= 30.0:
        band = "MEDIUM"
    else:
        band = "LOW"

    # SSVC v2 Deployer Decision + BOD 26-04 base SLA mapping
    c = float(cvss) if cvss is not None else 0.0
    if in_kev or (epss >= 0.50 and c >= 7.0):
        ssvc = "Act"
        sla = "14D" if in_kev else "3D" if ransomware_kev else "14D"
        if ransomware_kev:
            sla = "3D"
        priority = "P0"
    elif (epss >= 0.15 and c >= 7.0) or c >= 9.0:
        ssvc = "Attend"
        sla = "14D"
        priority = "P1"
    elif c >= 7.0 or epss >= 0.05:
        ssvc = "Track*"
        sla = "60D"
        priority = "P2"
    else:
        ssvc = "Track"
        sla = "FSU"
        priority = "P3"

    return {
        "composite_risk_score": score,
        "risk_band": band,
        "kev_hard_override": kev_override,
        "ssvc_v2_decision": ssvc,
        "priority": priority,
        "suggested_bod2604_tier": sla,
    }


def triage_cve(cve_id: str, agentic_vector: str = "") -> Dict[str, Any]:
    """Single-call multi-source CVE triage (NVD + EPSS + CISA KEV + SSVC v2 + optional AIVSS v1.0)."""
    cid = str(cve_id or "").strip().upper()
    if not CVE_RE.match(cid):
        raise ValueError(f"Invalid CVE ID format: {cve_id!r} (expected CVE-YYYY-NNNN)")

    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
        f_nvd = ex.submit(_fetch_nvd_or_fallback, cid)
        f_epss = ex.submit(_fetch_epss, cid)
        f_kev = ex.submit(_load_kev_map)
        nvd = f_nvd.result()
        epss_res = f_epss.result()
        kev_map = f_kev.result()

    kev_entry = kev_map.get(cid)
    in_kev = kev_entry is not None
    ransomware_kev = str((kev_entry or {}).get("ransomware_use") or "").lower() == "known"
    calc = _compute_composite_and_ssvc(nvd.get("cvss_score"), epss_res.get("epss", 0.0), in_kev, ransomware_kev)

    aivss_res = None
    if (agentic_vector or "").strip() and nvd.get("cvss_score") is not None:
        try:
            import aivss_scorer
            aivss_res = aivss_scorer.score_aivss(
                cvss_score=float(nvd["cvss_score"]),
                vector=agentic_vector.strip(),
                base_bod_tier=calc["suggested_bod2604_tier"],
                finding_id=cid,
            )
        except Exception as e:
            aivss_res = {"error": str(e)}

    return {
        "ok": True,
        "cve_id": cid,
        "triaged_at": datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z"),
        "source": nvd["source"],
        "published": nvd.get("published"),
        "cvss_score": nvd.get("cvss_score"),
        "cvss_version": nvd.get("cvss_version"),
        "cvss_vector": nvd.get("cvss_vector"),
        "cwes": nvd.get("cwes") or [],
        "epss": epss_res.get("epss", 0.0),
        "epss_percentile": epss_res.get("percentile", 0.0),
        "in_cisa_kev": in_kev,
        "kev_details": kev_entry,
        "summary": nvd.get("summary"),
        **calc,
        "aivss_v1": aivss_res,
    }


def batch_prioritize_cves(cve_ids: List[str]) -> Dict[str, Any]:
    """Triage and rank up to 25 CVEs by CISA KEV -> Composite Risk Score -> EPSS -> CVSS."""
    cleaned: List[str] = []
    invalid: List[str] = []
    for raw in (cve_ids or []):
        c = str(raw or "").strip().upper()
        if not c:
            continue
        if CVE_RE.match(c):
            if c not in cleaned:
                cleaned.append(c)
        else:
            invalid.append(c)
    cleaned = cleaned[:25]

    # Warm KEV cache once before parallel fan-out
    _load_kev_map()
    items: List[Dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
        futs = [ex.submit(triage_cve, cid) for cid in cleaned]
        for fut in concurrent.futures.as_completed(futs):
            try:
                items.append(fut.result())
            except Exception as e:
                items.append({"ok": False, "error": str(e)})

    items.sort(
        key=lambda x: (
            1 if x.get("in_cisa_kev") else 0,
            float(x.get("composite_risk_score") or 0.0),
            float(x.get("epss") or 0.0),
            float(x.get("cvss_score") or 0.0),
        ),
        reverse=True,
    )
    counts = {"Act": 0, "Attend": 0, "Track*": 0, "Track": 0}
    for it in items:
        dec = it.get("ssvc_v2_decision")
        if dec in counts:
            counts[dec] += 1

    return {
        "ok": True,
        "total_triaged": len(items),
        "invalid_ids": invalid,
        "kev_count": sum(1 for x in items if x.get("in_cisa_kev")),
        "ssvc_breakdown": counts,
        "ranked_cves": items,
    }

#!/usr/bin/env python3
"""
OWASP AIVSS V1.0 (22 December 2026) Deterministic Lookup-Table Scorer
---------------------------------------------------------------------
Implements the exact categorical OWASP AI Vulnerability Scoring System v1.0
specification for ACEFOODS AI SecOps v14.0:
  - 5 categorical agentic metrics: LC, CP, AP, RH, ES (including unknown "X")
  - Ordered Effect Class ladder: A2 > A1 > AX > A0 (Section 6.6)
  - Lookup Table 11: AIVSS U ordinal 0..10 (Section 6.7, informative only, no 4)
  - Lookup Table 12: AIVSS final score 0.0..10.0 with >= cvss_score floor (6.8)
  - Unknown evidence ("X") completion bounds (Section 6.9)
  - Boundary-adjacent band check (within 0.2 of a CVSS band edge)
  - BOD 26-04 / SSVC 1-tier timeline overlay for A2 (never creates 3DF) (7.3)
  - 13 Table 15 conformance fixtures (ASI01-ASI10, LOW-1, AX-1, NONE-1)

NO arithmetic is performed on ordinal metric labels (zero sums/products/weights).
"""

from __future__ import annotations

import itertools
import json
import sys
from typing import Any, Dict, List, Optional, Tuple

SPEC_VERSION = "OWASP-AIVSS-v1.0 (2026-12-22)"

# Valid domains (ordered low -> high impact, excluding X)
LC_VALUES = ("N", "M", "I", "D")
CP_VALUES = ("N", "S", "C")
AP_VALUES = ("N", "C", "L")
RH_VALUES = ("N", "P", "D")
ES_VALUES = ("N", "M", "W")

METRIC_DOMAINS: Dict[str, Tuple[str, ...]] = {
    "LC": LC_VALUES,
    "CP": CP_VALUES,
    "AP": AP_VALUES,
    "RH": RH_VALUES,
    "ES": ES_VALUES,
}

EFFECT_ORDER = {"A0": 0, "A1": 1, "A2": 2}
BOD_TIERS = ("FSU", "60D", "14D", "3D")

# Lookup Table 11: AIVSS U (Section 6.7) — NO cell equals 4
TABLE_11_U: Dict[Tuple[str, str], int] = {
    ("A0", "N"): 0,
    ("A0", "M"): 1,
    ("A0", "W"): 2,
    ("A1", "N"): 3,
    ("A1", "M"): 5,
    ("A1", "W"): 6,
    ("A2_NON_D", "N"): 7,
    ("A2_NON_D", "M"): 8,
    ("A2_NON_D", "W"): 9,
    ("A2_D", "N"): 8,
    ("A2_D", "M"): 9,
    ("A2_D", "W"): 10,
}

# Lookup Table 12: AIVSS score floors by CVSS band and Effect Class (Section 6.8)
TABLE_12_CELLS: Dict[Tuple[str, str], Optional[float]] = {
    ("None", "A0"): 0.0,
    ("None", "A1"): 0.0,
    ("None", "A2"): 0.0,
    ("Low", "A0"): None,       # None -> pass-through cvss_score
    ("Low", "A1"): 5.5,
    ("Low", "A2"): 7.1,
    ("Medium", "A0"): None,
    ("Medium", "A1"): 7.5,
    ("Medium", "A2"): 8.9,
    ("High", "A0"): None,
    ("High", "A1"): 8.7,
    ("High", "A2"): 9.5,
    ("Critical", "A0"): None,
    ("Critical", "A1"): 9.7,
    ("Critical", "A2"): 10.0,
}

BAND_EDGES = (
    ("None", "Low", 0.0, 0.1),
    ("Low", "Medium", 3.9, 4.0),
    ("Medium", "High", 6.9, 7.0),
    ("High", "Critical", 8.9, 9.0),
)


def cvss_band(score: float) -> str:
    """Map numeric CVSS / CVSS-BT score (0.0..10.0) to its qualitative band."""
    if score < 0.0 or score > 10.0:
        raise ValueError(f"cvss_score must be in [0.0, 10.0], got {score}")
    if score == 0.0:
        return "None"
    if score <= 3.9:
        return "Low"
    if score <= 6.9:
        return "Medium"
    if score <= 8.9:
        return "High"
    return "Critical"


def _normalize_metrics(metrics: Dict[str, str]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for key, allowed in METRIC_DOMAINS.items():
        raw = str(metrics.get(key, "X")).strip().upper()
        if raw not in allowed and raw != "X":
            raise ValueError(f"Invalid metric {key}={raw!r}. Allowed: {allowed + ('X',)}")
        out[key] = raw
    return out


def parse_vector(vector: str) -> Dict[str, str]:
    """Parse an AIVSS vector string like 'LC:D/CP:S/AP:C/RH:N/ES:M'."""
    if not vector or not isinstance(vector, str):
        raise ValueError("Vector string must be non-empty")
    parts = [p.strip() for p in vector.strip().split("/") if p.strip()]
    parsed: Dict[str, str] = {}
    for part in parts:
        if ":" not in part:
            raise ValueError(f"Invalid vector segment: {part!r}")
        k, v = part.split(":", 1)
        k = k.strip().upper()
        if k in ("AIVSS", "V", "AIVSS1.0"):
            continue
        parsed[k] = v.strip().upper()
    return _normalize_metrics(parsed)


def format_vector(metrics: Dict[str, str]) -> str:
    return "/".join(f"{k}:{metrics[k]}" for k in ("LC", "CP", "AP", "RH", "ES"))


def classify_effect_class(lc: str, cp: str, ap: str, rh: str) -> str:
    """
    Ordered Effect Class ladder (OWASP AIVSS v1.0 Section 6.6):
      1. A2: AP == L or (LC in {D, I} and CP == C) or (LC in {D, I} and RH == D)
      2. A1: otherwise, LC in {D, I} or CP in {S, C} or AP == C or RH == D
      3. AX: otherwise, any of LC, CP, AP, RH is X
      4. A0: otherwise
    """
    if ap == "L" or (lc in ("D", "I") and cp == "C") or (lc in ("D", "I") and rh == "D"):
        return "A2"
    if lc in ("D", "I") or cp in ("S", "C") or ap == "C" or rh == "D":
        return "A1"
    if "X" in (lc, cp, ap, rh):
        return "AX"
    return "A0"


def lookup_u(effect_class: str, rh: str, es: str) -> int:
    """Table 11 lookup (AIVSS U ordinal 0..10). Caller guarantees no X in resolved args."""
    if effect_class == "A2":
        row = "A2_D" if rh == "D" else "A2_NON_D"
    elif effect_class == "A1":
        row = "A1"
    else:
        row = "A0"
    return TABLE_11_U[(row, es)]


def lookup_aivss(band: str, effect_class: str, cvss_score: float) -> float:
    """Table 12 lookup with >= cvss_score floor for A1/A2 (None band always returns 0.0)."""
    if band == "None":
        return 0.0
    if effect_class in ("A0", "AX"):
        return round(float(cvss_score), 1)
    cell = TABLE_12_CELLS[(band, effect_class)]
    if cell is None:
        return round(float(cvss_score), 1)
    return round(max(float(cell), float(cvss_score)), 1)


def apply_bod2604_overlay(base_tier: Optional[str], effect_class: str) -> Optional[str]:
    """
    BOD 26-04 / SSVC categorical 1-tier timeline advance for A2 (Section 7.3).
    FSU -> 60D -> 14D -> 3D; 3D stays 3D; NEVER creates 3DF.
    """
    if not base_tier:
        return None
    tier = str(base_tier).strip().upper()
    if tier == "3DF":
        return "3DF"  # preserve only if already assigned externally, never escalate into it
    if tier not in BOD_TIERS:
        return tier
    if effect_class != "A2":
        return tier
    idx = BOD_TIERS.index(tier)
    if idx < len(BOD_TIERS) - 1:
        return BOD_TIERS[idx + 1]
    return "3D"


def _boundary_adjacent(cvss_score: float, effect_class: str, threshold: float = 0.2) -> Optional[Dict[str, Any]]:
    """Report adjacent-band AIVSS if cvss_score is within 0.2 of a band boundary."""
    cur_band = cvss_band(cvss_score)
    for lo_band, hi_band, lo_edge, hi_edge in BAND_EDGES:
        if cur_band == lo_band and abs(cvss_score - lo_edge) <= threshold + 1e-9:
            adj_band = hi_band
            adj_score = lookup_aivss(adj_band, effect_class, cvss_score if adj_band != "None" else 0.0)
            return {
                "current_band": cur_band,
                "adjacent_band": adj_band,
                "edge": hi_edge,
                "distance": round(abs(cvss_score - lo_edge), 2),
                "adjacent_aivss": adj_score,
            }
        if cur_band == hi_band and abs(cvss_score - hi_edge) <= threshold + 1e-9:
            adj_band = lo_band
            adj_score = lookup_aivss(adj_band, effect_class, cvss_score if adj_band != "None" else 0.0)
            return {
                "current_band": cur_band,
                "adjacent_band": adj_band,
                "edge": lo_edge,
                "distance": round(abs(cvss_score - hi_edge), 2),
                "adjacent_aivss": adj_score,
            }
    return None


def score_aivss(
    cvss_score: float,
    metrics: Optional[Dict[str, str]] = None,
    vector: Optional[str] = None,
    base_bod_tier: Optional[str] = None,
    reassess_by: Optional[str] = None,
    finding_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Score a single vulnerability under OWASP AIVSS V1.0.
    Provide either `vector` (e.g. 'LC:D/CP:S/AP:C/RH:N/ES:M') or `metrics` dict.
    """
    cvss = round(float(cvss_score), 1)
    band = cvss_band(cvss)

    if vector is not None:
        m = parse_vector(vector)
    elif metrics is not None:
        m = _normalize_metrics(metrics)
    else:
        raise ValueError("Provide either 'vector' or 'metrics'")

    eff_class = classify_effect_class(m["LC"], m["CP"], m["AP"], m["RH"])
    x_metrics = [k for k in ("LC", "CP", "AP", "RH", "ES") if m[k] == "X"]
    evidence_incomplete = len(x_metrics) > 0

    # Enumerate all consistent completions of X (at most 4*3*3*3*3 = 324 combos)
    choices = [
        METRIC_DOMAINS[k] if m[k] == "X" else (m[k],)
        for k in ("LC", "CP", "AP", "RH", "ES")
    ]
    seen_classes: List[str] = []
    seen_u: List[int] = []
    seen_scores: List[float] = []

    for lc, cp, ap, rh, es in itertools.product(*choices):
        c_cls = classify_effect_class(lc, cp, ap, rh)
        seen_classes.append(c_cls)
        seen_u.append(lookup_u(c_cls, rh, es))
        seen_scores.append(lookup_aivss(band, c_cls, cvss))

    min_cls = min(seen_classes, key=lambda c: EFFECT_ORDER[c])
    max_cls = max(seen_classes, key=lambda c: EFFECT_ORDER[c])
    u_min = min(seen_u)
    u_max = max(seen_u)
    aivss_min = min(seen_scores)
    aivss_max = max(seen_scores)

    provisional_class = min_cls != max_cls
    provisional_u = u_min != u_max

    # Point values when unambiguous (or exact floor for AX)
    aivss_val: Optional[float] = aivss_min if aivss_min == aivss_max else None
    u_val: Optional[int] = u_min if u_min == u_max else None

    if eff_class == "AX":
        point_score = lookup_aivss(band, "AX", cvss)
    elif aivss_val is not None:
        point_score = aivss_val
    else:
        point_score = aivss_min

    effective_class_for_bod = max_cls if provisional_class else eff_class
    bod_adjusted = apply_bod2604_overlay(base_bod_tier, eff_class)
    bod_upper_bound = apply_bod2604_overlay(base_bod_tier, effective_class_for_bod)

    boundary_info = _boundary_adjacent(cvss, eff_class if eff_class != "AX" else min_cls)

    result: Dict[str, Any] = {
        "spec_version": SPEC_VERSION,
        "finding_id": finding_id,
        "cvss_score": cvss,
        "cvss_band": band,
        "vector": format_vector(m),
        "metrics": m,
        "agentic_effect_class": eff_class,
        "agentic_effect_class_min": min_cls,
        "agentic_effect_class_max": max_cls,
        "aivss_u": u_val,
        "u_min": u_min,
        "u_max": u_max,
        "aivss_score": point_score if eff_class != "AX" else None,
        "aivss_min": aivss_min,
        "aivss_max": aivss_max,
        "evidence_incomplete": evidence_incomplete,
        "x_metrics": x_metrics,
        "provisional_class": provisional_class,
        "provisional_u": provisional_u,
        "reassess_by": reassess_by if evidence_incomplete else None,
        "reassess_required": evidence_incomplete and not bool(reassess_by),
        "boundary_adjacent": boundary_info,
        "bod2604_base_tier": base_bod_tier,
        "bod2604_adjusted_tier": bod_adjusted,
        "bod2604_upper_bound_tier": bod_upper_bound if provisional_class else bod_adjusted,
    }
    return result


# 13 Reference Conformance Fixtures (OWASP AIVSS v1.0 Table 15 + conformance cases)
CONFORMANCE_FIXTURES: List[Dict[str, Any]] = [
    {"id": "ASI01", "cvss": 9.2, "vector": "LC:D/CP:S/AP:C/RH:N/ES:M", "expected_class": "A1", "expected_u": 5, "expected_aivss": 9.7},
    {"id": "ASI02", "cvss": 8.3, "vector": "LC:I/CP:N/AP:N/RH:N/ES:M", "expected_class": "A1", "expected_u": 5, "expected_aivss": 8.7},
    {"id": "ASI03", "cvss": 9.4, "vector": "LC:M/CP:N/AP:N/RH:N/ES:M", "expected_class": "A0", "expected_u": 1, "expected_aivss": 9.4},
    {"id": "ASI04", "cvss": 8.8, "vector": "LC:I/CP:N/AP:N/RH:N/ES:W", "expected_class": "A1", "expected_u": 6, "expected_aivss": 8.8},
    {"id": "ASI05", "cvss": 8.9, "vector": "LC:D/CP:N/AP:N/RH:P/ES:M", "expected_class": "A1", "expected_u": 5, "expected_aivss": 8.9},
    {"id": "ASI06", "cvss": 7.8, "vector": "LC:D/CP:C/AP:N/RH:N/ES:W", "expected_class": "A2", "expected_u": 9, "expected_aivss": 9.5},
    {"id": "ASI07", "cvss": 7.1, "vector": "LC:I/CP:S/AP:L/RH:N/ES:W", "expected_class": "A2", "expected_u": 9, "expected_aivss": 9.5},
    {"id": "ASI08", "cvss": 7.9, "vector": "LC:I/CP:S/AP:L/RH:P/ES:W", "expected_class": "A2", "expected_u": 9, "expected_aivss": 9.5},
    {"id": "ASI09", "cvss": 5.7, "vector": "LC:D/CP:N/AP:C/RH:D/ES:N", "expected_class": "A2", "expected_u": 8, "expected_aivss": 8.9},
    {"id": "ASI10", "cvss": 9.4, "vector": "LC:D/CP:C/AP:L/RH:D/ES:W", "expected_class": "A2", "expected_u": 10, "expected_aivss": 10.0},
    {"id": "LOW-1", "cvss": 2.1, "vector": "LC:D/CP:S/AP:L/RH:N/ES:M", "expected_class": "A2", "expected_u": 8, "expected_aivss": 7.1},
    {
        "id": "AX-1",
        "cvss": 2.1,
        "vector": "LC:N/CP:N/AP:N/RH:X/ES:W",
        "expected_class": "AX",
        "expected_class_min": "A0",
        "expected_class_max": "A1",
        "expected_u_min": 2,
        "expected_u_max": 6,
        "expected_aivss_min": 2.1,
        "expected_aivss_max": 5.5,
        "expected_provisional_class": True,
    },
    {"id": "NONE-1", "cvss": 0.0, "vector": "LC:D/CP:C/AP:L/RH:D/ES:W", "expected_class": "A2", "expected_u": 10, "expected_aivss": 0.0},
]


def run_conformance_tests() -> Dict[str, Any]:
    """Run all 13 OWASP AIVSS v1.0 Table 15 conformance fixtures."""
    results: List[Dict[str, Any]] = []
    passed = 0
    for fx in CONFORMANCE_FIXTURES:
        actual = score_aivss(cvss_score=fx["cvss"], vector=fx["vector"], finding_id=fx["id"])
        errors: List[str] = []
        if actual["agentic_effect_class"] != fx["expected_class"]:
            errors.append(f"class={actual['agentic_effect_class']} != {fx['expected_class']}")
        if "expected_u" in fx and actual["aivss_u"] != fx["expected_u"]:
            errors.append(f"u={actual['aivss_u']} != {fx['expected_u']}")
        if "expected_aivss" in fx and actual["aivss_score"] != fx["expected_aivss"]:
            errors.append(f"aivss={actual['aivss_score']} != {fx['expected_aivss']}")
        if "expected_class_min" in fx and actual["agentic_effect_class_min"] != fx["expected_class_min"]:
            errors.append(f"class_min={actual['agentic_effect_class_min']} != {fx['expected_class_min']}")
        if "expected_class_max" in fx and actual["agentic_effect_class_max"] != fx["expected_class_max"]:
            errors.append(f"class_max={actual['agentic_effect_class_max']} != {fx['expected_class_max']}")
        if "expected_u_min" in fx and actual["u_min"] != fx["expected_u_min"]:
            errors.append(f"u_min={actual['u_min']} != {fx['expected_u_min']}")
        if "expected_u_max" in fx and actual["u_max"] != fx["expected_u_max"]:
            errors.append(f"u_max={actual['u_max']} != {fx['expected_u_max']}")
        if "expected_aivss_min" in fx and actual["aivss_min"] != fx["expected_aivss_min"]:
            errors.append(f"aivss_min={actual['aivss_min']} != {fx['expected_aivss_min']}")
        if "expected_aivss_max" in fx and actual["aivss_max"] != fx["expected_aivss_max"]:
            errors.append(f"aivss_max={actual['aivss_max']} != {fx['expected_aivss_max']}")
        if "expected_provisional_class" in fx and actual["provisional_class"] != fx["expected_provisional_class"]:
            errors.append(f"provisional_class={actual['provisional_class']} != {fx['expected_provisional_class']}")

        ok = len(errors) == 0
        if ok:
            passed += 1
        results.append({
            "id": fx["id"],
            "pass": ok,
            "vector": fx["vector"],
            "cvss": fx["cvss"],
            "effect_class": actual["agentic_effect_class"],
            "aivss_u": actual["aivss_u"] if actual["aivss_u"] is not None else f"{actual['u_min']}..{actual['u_max']}",
            "aivss": actual["aivss_score"] if actual["aivss_score"] is not None else f"{actual['aivss_min']}..{actual['aivss_max']}",
            "provisional_class": actual["provisional_class"],
            "errors": errors,
        })

    # Verify Table 11 invariant: no cell equals 4
    no_four = 4 not in TABLE_11_U.values()
    # Verify BOD 26-04 invariant: 3D stays 3D, never 3DF
    bod_ok = (
        apply_bod2604_overlay("FSU", "A2") == "60D"
        and apply_bod2604_overlay("60D", "A2") == "14D"
        and apply_bod2604_overlay("14D", "A2") == "3D"
        and apply_bod2604_overlay("3D", "A2") == "3D"
        and apply_bod2604_overlay("60D", "A1") == "60D"
    )

    return {
        "spec_version": SPEC_VERSION,
        "total": len(CONFORMANCE_FIXTURES),
        "passed": passed,
        "failed": len(CONFORMANCE_FIXTURES) - passed,
        "all_pass": passed == len(CONFORMANCE_FIXTURES) and no_four and bod_ok,
        "invariants": {"table11_no_value_4": no_four, "bod2604_tier_advance_ok": bod_ok},
        "results": results,
    }


if __name__ == "__main__":
    summary = run_conformance_tests()
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    sys.exit(0 if summary["all_pass"] else 1)

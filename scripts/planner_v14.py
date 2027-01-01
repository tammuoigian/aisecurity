#!/usr/bin/env python3
"""planner_v14.py — ARTEX-inspired Zero-Intent Planner (runs on siemace 10.7.0.3:2810).

Design principles from ARTEX_Manual_English.pdf (Ch. 14-15):
1. Strict Role Separation: Planner is READ-ONLY — holds NO shell/HTTP/write tools.
2. Reads Dual Graph Memory + live NOC/Invariants/EASM summaries only.
3. Zero-Intent Termination: When zero real gaps exist, emits 0 intents and stops immediately
   (prevents token burn and hallucinated filler findings).
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List

import dual_graph_memory
import easm_oasm_scanner
import noc_monitor_v8


def run_planner_cycle(
    failed_invariants: List[Dict[str, Any]] | None = None,
    record_to_graph: bool = False,
    run_id: str | None = None,
) -> Dict[str, Any]:
    """Inspect real telemetry and emit bounded intents ONLY for verified coverage gaps."""
    now_ts = datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
    rid = run_id or datetime.now(timezone.utc).astimezone().strftime("plan_%Y%m%d_%H%M%S")

    store = dual_graph_memory.DualGraphStore()
    graph_sum = store.summary()
    mon = noc_monitor_v8.get_cached_monitor() or {}
    easm = easm_oasm_scanner.get_latest_easm() or {}

    intents: List[Dict[str, str]] = []

    # 1. Failed invariants -> high-priority verification intents
    for inv in (failed_invariants or []):
        intents.append({
            "priority": "P1",
            "category": "invariant_gap",
            "target": str(inv.get("id") or "INV"),
            "title": f"Verify & remediate failed invariant {inv.get('id')}: {inv.get('name')}",
            "reason": str(inv.get("evidence") or ""),
        })

    # 2. Down/degraded servers or SOC alerts
    for srv in (mon.get("servers") or []):
        if srv.get("status") != "UP":
            intents.append({
                "priority": "P0",
                "category": "availability",
                "target": str(srv.get("ip")),
                "title": f"Investigate {srv.get('name')} ({srv.get('ip')}) status={srv.get('status')}",
                "reason": "NOC probe reported non-UP status",
            })
        m = srv.get("metrics") or {}
        if float(m.get("disk_pct") or 0) >= 85.0:
            intents.append({
                "priority": "P1",
                "category": "capacity",
                "target": str(srv.get("ip")),
                "title": f"Disk usage alert on {srv.get('ip')}: {m.get('disk_pct')}%",
                "reason": f"Free={m.get('disk_free_gb')} GB (<15% threshold)",
            })

    # 3. Shadow IT subdomains detected by EASM
    for sub in (easm.get("new_subdomains_shadow_it") or [])[:5]:
        intents.append({
            "priority": "P1",
            "category": "shadow_it",
            "target": str(sub),
            "title": f"Verify newly discovered Shadow IT subdomain: {sub}",
            "reason": "Present in latest EASM diff vs baseline",
        })

    # 4. Nuclei Critical/High CVEs
    hc_cnt = int(easm.get("nuclei_high_crit_count") or 0)
    if hc_cnt > 0:
        intents.append({
            "priority": "P0",
            "category": "cve_triage",
            "target": "acefoods.vn",
            "title": f"Validate {hc_cnt} Nuclei CRITICAL/HIGH finding(s) via Fact->proves->Finding",
            "reason": "Never emit Finding without raw HTTP/log proof",
        })

    # Persist to Exploration Graph ONLY if explicitly requested AND intents exist
    if record_to_graph and intents:
        gid = store.add_goal(rid, "Verify real security & availability gaps (v14 Planner)")
        for it in intents:
            store.add_intent(rid, f"[{it['priority']}] {it['title']}", parent_id=gid)

    terminated = len(intents) == 0
    return {
        "planner_version": "v14.0-zero-intent",
        "role": "READ_ONLY_PLANNER (no execution tools)",
        "generated_at": now_ts,
        "run_id": rid,
        "assets_tracked": graph_sum.get("assets_total", 0),
        "intents_count": len(intents),
        "zero_intent_terminated": terminated,
        "verdict": (
            "ZERO_INTENT_OK — Không phát hiện khoảng trống thật nào; Planner tự dừng (0 token thừa)."
            if terminated
            else f"DISPATCHED {len(intents)} bounded intent(s) for verification."
        ),
        "intents": intents,
    }

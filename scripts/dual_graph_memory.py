#!/usr/bin/env python3
"""dual_graph_memory.py — ARTEX-inspired Dual Graph Memory (Anti-Hallucination Core).

Implements two interconnected SQLite graphs on siemace (10.7.0.3:2810):
1. Asset Graph (persistent): Root Domain -> Subdomain -> IP -> Service -> App -> Endpoint.
2. Exploration Graph (per run): Goal -> spawns -> Intent -> yields -> Fact -> proves -> Finding.

Hard Anti-Hallucination Gate:
  record_finding() REFUSES to persist any Finding unless it cites an existing `Fact` node
  with non-empty raw `evidence_receipt` (HTTP/log/header/exit-code proof), creating a
  mandatory `Fact --proves--> Finding` edge.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

DATA_DIR = Path(os.environ.get("AISEC_DATA_DIR", "/opt/acefoods-ai-secops/data"))
DEFAULT_DB = DATA_DIR / "dual_graph.db"

VALID_ASSET_KINDS = {"company", "root_domain", "subdomain", "ip", "service", "application", "endpoint"}
VALID_NODE_TYPES = {"goal", "intent", "fact", "finding", "hint"}
VALID_EDGES = {"spawns", "yields", "derived-from", "proves", "anchors"}


def _now() -> str:
    return datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")


def _make_id(prefix: str, key: str) -> str:
    return f"{prefix}_{hashlib.sha256(key.encode('utf-8')).hexdigest()[:12]}"


class DualGraphStore:
    def __init__(self, db_path: Path | str = DEFAULT_DB) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _conn(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self.db_path), timeout=10)
        con.row_factory = sqlite3.Row
        return con

    def _init_schema(self) -> None:
        with self._conn() as con:
            con.executescript(
                """
                CREATE TABLE IF NOT EXISTS assets (
                    id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    value TEXT NOT NULL,
                    parent_id TEXT,
                    props_json TEXT NOT NULL DEFAULT '{}',
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS exploration_nodes (
                    id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    node_type TEXT NOT NULL,
                    title TEXT NOT NULL,
                    evidence_receipt TEXT NOT NULL DEFAULT '',
                    cwe TEXT NOT NULL DEFAULT '',
                    cvss REAL,
                    severity TEXT NOT NULL DEFAULT '',
                    asset_id TEXT,
                    payload_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS exploration_edges (
                    src_id TEXT NOT NULL,
                    dst_id TEXT NOT NULL,
                    edge_type TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (src_id, dst_id, edge_type)
                );
                """
            )

    def upsert_asset(
        self,
        kind: str,
        value: str,
        parent_id: Optional[str] = None,
        props: Optional[Dict[str, Any]] = None,
    ) -> str:
        k = (kind or "").lower().strip()
        if k not in VALID_ASSET_KINDS:
            raise ValueError(f"Invalid asset kind '{kind}'. Allowed: {sorted(VALID_ASSET_KINDS)}")
        val = (value or "").strip()
        if not val:
            raise ValueError("Asset value cannot be empty")
        aid = _make_id("ast", f"{k}:{val.lower()}")
        now = _now()
        pjson = json.dumps(props or {}, ensure_ascii=False)
        with self._conn() as con:
            cur = con.execute("SELECT id FROM assets WHERE id = ?", (aid,)).fetchone()
            if cur:
                con.execute(
                    "UPDATE assets SET parent_id = COALESCE(?, parent_id), props_json = ?, last_seen = ? WHERE id = ?",
                    (parent_id, pjson, now, aid),
                )
            else:
                con.execute(
                    "INSERT INTO assets (id, kind, value, parent_id, props_json, first_seen, last_seen) VALUES (?,?,?,?,?,?,?)",
                    (aid, k, val, parent_id, pjson, now, now),
                )
        return aid

    def _add_edge(self, con: sqlite3.Connection, src_id: str, dst_id: str, edge_type: str) -> None:
        if edge_type not in VALID_EDGES:
            raise ValueError(f"Invalid edge_type '{edge_type}'")
        con.execute(
            "INSERT OR IGNORE INTO exploration_edges (src_id, dst_id, edge_type, created_at) VALUES (?,?,?,?)",
            (src_id, dst_id, edge_type, _now()),
        )

    def add_goal(self, run_id: str, title: str, payload: Optional[Dict[str, Any]] = None) -> str:
        nid = _make_id("goal", f"{run_id}:{title}")
        with self._conn() as con:
            con.execute(
                "INSERT OR IGNORE INTO exploration_nodes (id, run_id, node_type, title, payload_json, created_at) VALUES (?,?,?,?,?,?)",
                (nid, run_id, "goal", title, json.dumps(payload or {}, ensure_ascii=False), _now()),
            )
        return nid

    def add_intent(
        self,
        run_id: str,
        title: str,
        parent_id: Optional[str] = None,
        edge_type: str = "spawns",
        asset_id: Optional[str] = None,
    ) -> str:
        nid = _make_id("int", f"{run_id}:{title}")
        with self._conn() as con:
            con.execute(
                "INSERT OR IGNORE INTO exploration_nodes (id, run_id, node_type, title, asset_id, created_at) VALUES (?,?,?,?,?,?)",
                (nid, run_id, "intent", title, asset_id, _now()),
            )
            if parent_id:
                self._add_edge(con, parent_id, nid, edge_type)
            if asset_id:
                self._add_edge(con, nid, asset_id, "anchors")
        return nid

    def record_fact(
        self,
        run_id: str,
        title: str,
        evidence_receipt: str,
        intent_id: Optional[str] = None,
        asset_id: Optional[str] = None,
        payload: Optional[Dict[str, Any]] = None,
    ) -> str:
        ev = (evidence_receipt or "").strip()
        if not ev:
            raise ValueError("Fact requires non-empty evidence_receipt (raw HTTP/log/header/exit-code proof).")
        nid = _make_id("fact", f"{run_id}:{title}:{ev[:80]}")
        with self._conn() as con:
            con.execute(
                "INSERT OR REPLACE INTO exploration_nodes (id, run_id, node_type, title, evidence_receipt, asset_id, payload_json, created_at) VALUES (?,?,?,?,?,?,?,?)",
                (nid, run_id, "fact", title, ev[:2000], asset_id, json.dumps(payload or {}, ensure_ascii=False), _now()),
            )
            if intent_id:
                self._add_edge(con, intent_id, nid, "yields")
            if asset_id:
                self._add_edge(con, nid, asset_id, "anchors")
        return nid

    def record_finding(
        self,
        run_id: str,
        title: str,
        proving_fact_id: str,
        severity: str = "MEDIUM",
        cwe: str = "",
        cvss: Optional[float] = None,
        remediation: str = "",
        asset_id: Optional[str] = None,
    ) -> str:
        """HARD ANTI-HALLUCINATION GATE: refuses any Finding without a valid proving Fact + evidence_receipt."""
        if not proving_fact_id:
            raise ValueError("ANTI-HALLUCINATION GATE: Finding rejected — missing proving_fact_id.")
        with self._conn() as con:
            fact = con.execute(
                "SELECT id, evidence_receipt, asset_id FROM exploration_nodes WHERE id = ? AND node_type = 'fact'",
                (proving_fact_id,),
            ).fetchone()
            if not fact:
                raise ValueError(f"ANTI-HALLUCINATION GATE: Finding rejected — fact '{proving_fact_id}' not found.")
            ev = (fact["evidence_receipt"] or "").strip()
            if not ev:
                raise ValueError(f"ANTI-HALLUCINATION GATE: Finding rejected — fact '{proving_fact_id}' has empty evidence.")

            target_asset = asset_id or fact["asset_id"]
            nid = _make_id("find", f"{run_id}:{title}:{proving_fact_id}")
            payload = {"remediation": remediation, "proving_fact_id": proving_fact_id}
            con.execute(
                "INSERT OR REPLACE INTO exploration_nodes (id, run_id, node_type, title, evidence_receipt, cwe, cvss, severity, asset_id, payload_json, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (nid, run_id, "finding", title, ev, cwe, cvss, severity.upper(), target_asset, json.dumps(payload, ensure_ascii=False), _now()),
            )
            self._add_edge(con, proving_fact_id, nid, "proves")
            if target_asset:
                self._add_edge(con, nid, target_asset, "anchors")
        return nid

    def summary(self, limit_recent: int = 10) -> Dict[str, Any]:
        with self._conn() as con:
            asset_rows = con.execute("SELECT kind, COUNT(*) AS cnt FROM assets GROUP BY kind").fetchall()
            node_rows = con.execute("SELECT node_type, COUNT(*) AS cnt FROM exploration_nodes GROUP BY node_type").fetchall()
            edge_rows = con.execute("SELECT edge_type, COUNT(*) AS cnt FROM exploration_edges GROUP BY edge_type").fetchall()
            proven_cnt = con.execute(
                "SELECT COUNT(DISTINCT dst_id) AS cnt FROM exploration_edges WHERE edge_type = 'proves'"
            ).fetchone()["cnt"]
            recent_findings = [
                dict(r) for r in con.execute(
                    "SELECT id, run_id, title, severity, cwe, cvss, evidence_receipt, created_at FROM exploration_nodes WHERE node_type = 'finding' ORDER BY created_at DESC LIMIT ?",
                    (limit_recent,),
                ).fetchall()
            ]
        nodes_map = {r["node_type"]: r["cnt"] for r in node_rows}
        total_findings = nodes_map.get("finding", 0)
        return {
            "db_path": str(self.db_path),
            "anti_hallucination_gate": "ENFORCED (Fact --proves--> Finding)",
            "assets_total": sum(r["cnt"] for r in asset_rows),
            "assets_by_kind": {r["kind"]: r["cnt"] for r in asset_rows},
            "nodes_by_type": nodes_map,
            "edges_by_type": {r["edge_type"]: r["cnt"] for r in edge_rows},
            "findings_total": total_findings,
            "findings_proven_pct": round(proven_cnt / total_findings * 100.0, 1) if total_findings else 100.0,
            "recent_findings": recent_findings,
        }


def get_graph_summary(db_path: Path | str = DEFAULT_DB) -> Dict[str, Any]:
    return DualGraphStore(db_path).summary()

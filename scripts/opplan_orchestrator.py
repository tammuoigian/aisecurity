"""
opplan_orchestrator.py — AI Security Audit Platform v7.5.0 (Pha 3)
Decepticon-inspired OPPLAN Contract & Multi-Agent Defensive Orchestrator

Coordinates defensive audit agents under an explicit OPPLAN contract:
  1. Enforces RoE Policy Gate (mandatory scope check before any execution)
  2. Loads domain-specific knowledge from audit_skills/*.md
  3. Runs selected defensive agents (evidence_parser, passive_har, storyline_graph, osint_tls, mail_audit)
  4. Syncs findings into Audit Task Tree (ATT) for OWASP ASVS coverage tracking
  5. Writes 11_opplan_execution.json & 11_opplan_execution.md

100% Defensive-Only | Zero Source-Code Leakage.
"""
import json
import re
import secrets
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

import evidence_parser
import passive_har_auditor
import roe_att_store
import storyline_graph


def list_audit_skills(skills_dir: Path) -> List[Dict[str, Any]]:
    """Load metadata and body summary for all audit_skills/*.md files."""
    skills_dir = Path(skills_dir)
    if not skills_dir.exists():
        return []
    skills = []
    for p in sorted(skills_dir.glob("*.md")):
        txt = p.read_text("utf-8", errors="ignore")
        meta = {"id": p.stem, "name": p.stem, "stacks": [], "asvs_focus": [], "file": p.name}
        m = re.match(r"^---\s*\n(.*?)\n---\s*\n(.*)$", txt, re.S)
        body = txt
        if m:
            fm, body = m.group(1), m.group(2)
            for line in fm.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    k, v = k.strip().lower(), v.strip()
                    if v.startswith("[") and v.endswith("]"):
                        meta[k] = [x.strip().strip("'\"") for x in v[1:-1].split(",") if x.strip()]
                    else:
                        meta[k] = v.strip("'\"")
        meta["preview"] = body.strip()[:600]
        meta["content"] = body.strip()
        skills.append(meta)
    return skills


def save_audit_skill(skills_dir: Path, skill_id: str, content: str) -> Dict[str, Any]:
    skills_dir = Path(skills_dir)
    skills_dir.mkdir(parents=True, exist_ok=True)
    clean_id = re.sub(r"[^a-zA-Z0-9_-]+", "-", (skill_id or "").strip().lower()).strip("-")[:64]
    if not clean_id:
        raise ValueError("Invalid skill_id")
    target = skills_dir / f"{clean_id}.md"
    target.write_text(content, encoding="utf-8")
    all_s = list_audit_skills(skills_dir)
    return next((s for s in all_s if s["file"] == target.name), {"id": clean_id, "file": target.name})


def run_opplan(
    db_path: Path,
    reports_root: Path,
    skills_dir: Path,
    objective: str,
    target: str,
    report_folder: str = "",
    skill_ids: Optional[List[str]] = None,
    agents: Optional[List[str]] = None,
    passive_input: str = "",
    passive_format: str = "auto",
    openapi_spec: str = "",
    att_id: str = "",
    actor: str = "web",
    legacy_scope_file: Optional[Path] = None,
    extra_passive_plugins: Optional[List[Any]] = None,
) -> Dict[str, Any]:
    """
    Execute an OPPLAN defensive multi-agent orchestration contract.
    """
    # 1. Mandatory RoE Policy Gate check
    roe_res = roe_att_store.enforce_roe_policy(
        db_path=db_path,
        target=target,
        mode="opplan",
        actor=actor,
        action="opplan_run",
        legacy_scope_file=legacy_scope_file,
    )

    opplan_id = "opplan-" + datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(2)
    reports_root = Path(reports_root)
    if report_folder:
        out_dir = (reports_root / report_folder).resolve()
        if not str(out_dir).startswith(str(reports_root.resolve())):
            raise ValueError("Invalid report_folder path")
        out_dir.mkdir(parents=True, exist_ok=True)
    else:
        slug = re.sub(r"[^a-zA-Z0-9._-]+", "_", target or "target")[:36]
        out_dir = reports_root / f"{datetime.now().strftime('%Y-%m-%d_%H%M')}_opplan_{slug}"
        out_dir.mkdir(parents=True, exist_ok=True)

    # 2. Load selected audit_skills/*.md
    available_skills = list_audit_skills(skills_dir)
    selected_skills = (
        [s for s in available_skills if s["id"] in set(skill_ids)]
        if skill_ids
        else available_skills[:3]
    )

    requested_agents = [a.strip().lower() for a in (agents or ["passive", "evidence_parser", "storyline", "att_sync"]) if a.strip()]
    agent_results: List[Dict[str, Any]] = []

    # 3. Execute defensive agents in graph order
    # Agent A: Passive Flow / HAR / Nginx / OpenAPI Auditor (if passive_input or openapi_spec supplied)
    if "passive" in requested_agents and (passive_input.strip() or openapi_spec.strip()):
        pres = passive_har_auditor.run_passive_audit(
            raw_text=passive_input or openapi_spec,
            input_format=passive_format,
            openapi_text=openapi_spec if passive_input.strip() else "",
            target_name=target,
            out_dir=out_dir,
            extra_plugins=extra_passive_plugins,
        )
        agent_results.append({
            "agent": "PassiveFlowAuditor",
            "status": "COMPLETED",
            "summary": f"Phân tích {pres['stats']['flows_analyzed']} luồng ({pres['detected_format']}), phát hiện {pres['stats']['total_findings']} vấn đề.",
            "findings_count": pres["stats"]["total_findings"],
        })

    # Agent B: OSINT / TLS Cross-Chain (optional, only if explicitly requested and target looks like domain/URL)
    if "osint" in requested_agents and target and "." in target:
        try:
            import osint_recon
            ores = osint_recon.run_osint_domain_audit(target, out_md=out_dir / "07c_osint_domain_tls_hygiene.md")
            agent_results.append({
                "agent": "OSINT_TLS_Agent",
                "status": "COMPLETED",
                "summary": f"Đã kiểm toán TLS Cross-Chain & OSINT cho {target}.",
                "findings_count": len(ores.get("email_checks", [])),
            })
        except Exception as ex:
            agent_results.append({"agent": "OSINT_TLS_Agent", "status": "SKIPPED", "summary": str(ex)})

    # Agent C: Mail Security Audit (optional)
    if "mail" in requested_agents and target and "." in target:
        try:
            import mail_security_audit
            mres = mail_security_audit.run_mail_security_audit(target, out_dir / "07d_mail_security_audit.md")
            agent_results.append({
                "agent": "MailSecurityAgent",
                "status": "COMPLETED",
                "summary": f"Đã kiểm toán Mail Security cho {target} (Grade: {mres.get('grade', 'N/A')}).",
            })
        except Exception as ex:
            agent_results.append({"agent": "MailSecurityAgent", "status": "SKIPPED", "summary": str(ex)})

    # Agent D: Evidence Parser (compacts all raw artifacts into 10_evidence_pack.json)
    pack = evidence_parser.parse_report_folder(out_dir, write_artifact=True)
    agent_results.append({
        "agent": "EvidenceParser",
        "status": "COMPLETED",
        "summary": (
            f"Chuẩn hóa {pack['summary']['total_findings']} phát hiện từ {len(pack['sources_scanned'])} nguồn "
            f"(nén {pack['compression']['reduction_pct']}%)."
        ),
        "compression_pct": pack["compression"]["reduction_pct"],
    })

    # Agent E: Storyline Dual-Graph (links SAST + Passive HAR + Web Surface + Live OS)
    sl_res = None
    if "storyline" in requested_agents:
        sl_res = storyline_graph.build_storyline_dual_graph(out_dir)
        agent_results.append({
            "agent": "StorylineDualGraph",
            "status": "COMPLETED",
            "summary": f"Xây dựng {len(sl_res.get('storylines', []))} chuỗi rủi ro (Storylines) & {len(sl_res.get('asset_graph', {}).get('nodes', []))} nút tài sản.",
            "storylines_count": len(sl_res.get("storylines", [])),
        })

    # Agent F: Audit Task Tree (ATT) Sync
    att_obj = None
    if "att_sync" in requested_agents:
        if att_id:
            att_obj = roe_att_store.sync_att_from_evidence(db_path, att_id, pack, out_dir.name)
        if not att_obj:
            att_obj = roe_att_store.create_att(
                db_path,
                name=f"OPPLAN: {objective[:60] or target}",
                project_id=out_dir.name,
                target=target,
                report_folder=out_dir.name,
            )
            att_obj = roe_att_store.sync_att_from_evidence(db_path, att_obj["id"], pack, out_dir.name)
        agent_results.append({
            "agent": "AuditTaskTreeSync",
            "status": "COMPLETED",
            "summary": f"Cập nhật ATT '{att_obj['id']}': Độ phủ ASVS {att_obj['coverage_pct']}% (PASS={att_obj['pass_count']}, FAIL={att_obj['fail_count']}).",
            "att_id": att_obj["id"],
        })

    contract = {
        "opplan_id": opplan_id,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "objective": objective,
        "target": target,
        "report_folder": out_dir.name,
        "roe_verification": roe_res,
        "skills_loaded": [{"id": s["id"], "name": s["name"], "asvs_focus": s.get("asvs_focus", [])} for s in selected_skills],
        "agents": agent_results,
        "evidence_summary": pack["summary"],
        "compression": pack["compression"],
        "att": {
            "id": att_obj["id"],
            "coverage_pct": att_obj["coverage_pct"],
            "pass_count": att_obj["pass_count"],
            "fail_count": att_obj["fail_count"],
        } if att_obj else None,
        "storylines_count": len(sl_res.get("storylines", [])) if sl_res else 0,
    }

    md_lines = [
        f"# Hợp đồng Điều phối Kiểm toán Đa-Agent (OPPLAN `{opplan_id}` — v7.5.0)",
        f"- **Mục tiêu (Objective):** {objective}",
        f"- **Đối tượng (Target):** `{target}` | **Thư mục báo cáo:** `{out_dir.name}`",
        f"- **RoE Policy Gate:** `{roe_res['decision']}` — {roe_res['reason']}",
        f"- **Bộ kỹ năng đã nạp (`audit_skills`):** {', '.join('`'+s['id']+'`' for s in selected_skills) or 'None'}",
        "",
        "## Tiến độ các Agent Phòng thủ",
        "| Agent | Trạng thái | Kết quả |",
        "|---|---|---|",
    ]
    for ar in agent_results:
        md_lines.append(f"| `{ar['agent']}` | **{ar['status']}** | {ar['summary']} |")
    md_lines.append("")
    md_lines.append("## Tổng hợp Evidence Pack")
    md_lines.append("```text")
    md_lines.append(evidence_parser.format_evidence_for_llm(pack, max_items=25))
    md_lines.append("```")

    md_text = "\n".join(md_lines)
    (out_dir / "11_opplan_execution.json").write_text(json.dumps(contract, indent=2, ensure_ascii=False), encoding="utf-8")
    (out_dir / "11_opplan_execution.md").write_text(md_text, encoding="utf-8")
    contract["markdown"] = md_text
    return contract

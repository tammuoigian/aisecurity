"""
purple_ai_hunter.py — AI Security Audit Platform v14.0
SentinelOne Purple AI — On-Premise Natural Language Threat Hunter & Investigation Notebook

Allows security teams to ask natural-language hunting questions in Vietnamese or English
across one or multiple saved audit report folders (including Purple Team v14 runs and
CISOfy/Lynis Hardening snapshots). Builds a compact, evidence-grounded context pack
and queries local Ollama (VRAM-aware routing: fast=deepseek-v4-pro-9b-32k / qwen3-vl:8b).
"""
import argparse
import json
import os
import re
import urllib.request
from datetime import datetime
from pathlib import Path
import ollama_vram

OLLAMA_DEFAULT = os.environ.get("OLLAMA_URL", "http://10.7.0.19:11434").rstrip("/")


def _build_folder_digest(folder: Path) -> str:
    parts = [f"=== BÁO CÁO: {folder.name} ==="]

    # 0. Purple Team / AI SecOps Full Audit summary (v14.0 + backward-compat v11.md)
    for pf_name in ("00_Bao_Cao_Tong_Hop_AI_SecOps_v14.md", "00_Bao_Cao_Tong_Hop_AI_SecOps_v11.md"):
        pf = folder / pf_name
        if pf.exists():
            ptxt = pf.read_text("utf-8", "ignore").strip()
            if ptxt:
                parts.append(f"- Purple Team / AI SecOps Summary ({pf_name}):\n{ptxt[:2800]}")
            break

    raw_ev = folder / "01_Raw_Evidence_6_Agents.json"
    if raw_ev.exists():
        try:
            rv = json.loads(raw_ev.read_text("utf-8", "ignore"))
            sc = rv.get("scorecard") or {}
            inv = rv.get("invariants") or {}
            a1 = ((rv.get("agents") or {}).get("a1_edge_waap") or {})
            mut_open = [x.get("test") for x in (a1.get("mutation_details") or []) if not x.get("blocked")]
            parts.append(
                f"- Purple 6-Agent Telemetry: Scorecard={sc.get('total_score')}/100 ({sc.get('grade')}), "
                f"Invariants={inv.get('passed')}/{inv.get('total')}, "
                f"WAF Regression={a1.get('blocked')}/{a1.get('total')}, "
                f"WAF Mutations={a1.get('dynamic_mutation_blocked')}/{a1.get('dynamic_mutation_total')} "
                f"(OPEN: {', '.join(mut_open) if mut_open else 'None'})"
            )
        except Exception:
            pass

    # 1. Storyline Dual-Graph summary if present
    sl_json = folder / "09_storyline_graph.json"
    if sl_json.exists():
        try:
            sl = json.loads(sl_json.read_text("utf-8", "ignore"))
            lines = [f"- Storylines ({len(sl.get('storylines', []))}):"]
            for s in sl.get("storylines", [])[:5]:
                lines.append(f"  * [{s['storyline_id']}][{s['severity']}] {s['title']} | Bằng chứng: {s['evidence_receipt'][:140]}")
            parts.append("\n".join(lines))
        except Exception:
            pass

    # 2. Proof-based DAST
    dast_md = folder / "07b_proof_based_dast.md"
    if dast_md.exists():
        hits = re.findall(r"\[PROOF-VERIFIED\]\s*(.+)", dast_md.read_text("utf-8", "ignore"))
        if hits:
            parts.append("- Proof-Based DAST [PROOF-VERIFIED]:\n  * " + "\n  * ".join(hits[:6]))

    # 3. DFIR, Lynis Hardening Index & Live System IOCs
    for fn in ("00_live_system_audit.md", "00_windows_live_audit.md"):
        p = folder / fn
        if p.exists():
            txt = p.read_text("utf-8", "ignore")
            mh = re.search(r"\*\*Hardening Index\*\*\s*\|\s*\*\*(\d+\s*/\s*100)\*\*\s*\(([^|\n]+)\)", txt)
            if mh:
                mw = re.search(r"\*\*Warnings[^|]*\*\*\s*\|\s*\*\*(\d+)\*\*", txt)
                ms = re.search(r"\*\*Suggestions[^|]*\*\*\s*\|\s*\*\*(\d+)\*\*", txt)
                parts.append(
                    f"- CISOfy/Lynis Hardening Index ({fn}): {mh.group(1)} ({mh.group(2).strip()}) | "
                    f"Warnings={mw.group(1) if mw else 0}, Suggestions={ms.group(1) if ms else 0}"
                )
            warn_lines = [ln.strip() for ln in txt.splitlines() if ln.strip().startswith("- **[WARN") or ln.strip().startswith("- **[SUGG")]
            if warn_lines:
                parts.append("- Lynis Warnings/Suggestions:\n  " + "\n  ".join(warn_lines[:10]))
            iocs = sorted(set(re.findall(r"IOC_[A-Z0-9_]+|SSL_EXPIR[A-Z_]+|PermitRootLogin\s+yes", txt)))
            if iocs:
                parts.append(f"- Live OS / DFIR Indicators ({fn}): {', '.join(iocs[:10])}")

    # 4. Gitleaks secrets count
    gl_file = folder / "01_gitleaks_secrets.json"
    if gl_file.exists():
        try:
            gl = json.loads(gl_file.read_text("utf-8", "ignore"))
            if isinstance(gl, list) and gl:
                sample = [f"{g.get('RuleID','')}@{Path(g.get('File','')).name}:{g.get('StartLine','')}" for g in gl[:5]]
                parts.append(f"- Gitleaks Secrets: {len(gl)} (VD: {', '.join(sample)})")
        except Exception:
            pass

    # 5. Trivy Critical/High CVEs
    tr_file = folder / "02_trivy_sca.json"
    if tr_file.exists():
        try:
            tr = json.loads(tr_file.read_text("utf-8", "ignore"))
            crit, high = [], []
            for res in tr.get("Results", []) or []:
                for v in res.get("Vulnerabilities", []) or []:
                    sev = (v.get("Severity") or "").upper()
                    tag = f"{v.get('VulnerabilityID','')}({v.get('PkgName','')})"
                    if sev == "CRITICAL":
                        crit.append(tag)
                    elif sev == "HIGH":
                        high.append(tag)
            if crit or high:
                parts.append(f"- Trivy SCA/OS CVEs: {len(crit)} CRITICAL ({', '.join(crit[:5])}), {len(high)} HIGH ({', '.join(high[:4])})")
        except Exception:
            pass

    # 6. Semgrep top errors
    sg_file = folder / "03_semgrep_sast.json"
    if sg_file.exists():
        try:
            sg = json.loads(sg_file.read_text("utf-8", "ignore")).get("results", []) or []
            errs = [r for r in sg if (r.get("extra", {}).get("severity", "").upper() in ("ERROR", "CRITICAL"))]
            if sg:
                sample = [f"{r.get('check_id','').split('.')[-1]}@{Path(r.get('path','')).name}:{r.get('start',{}).get('line',0)}" for r in (errs or sg)[:5]]
                parts.append(f"- Semgrep SAST/Taint: {len(sg)} tổng ({len(errs)} ERROR/CRITICAL) — VD: {', '.join(sample)}")
        except Exception:
            pass

    # 7. AI Verified Receipts (v6.0)
    av_file = folder / "09b_ai_verified_receipts.json"
    if av_file.exists():
        try:
            av = json.loads(av_file.read_text("utf-8", "ignore"))
            parts.append(f"- AI Verifier Stats: {json.dumps(av.get('stats', {}), ensure_ascii=False)}")
        except Exception:
            pass

    # 8. Passive Flow / HAR / Nginx / OpenAPI Audit (v7.5.0)
    ph_file = folder / "07f_passive_har_audit.json"
    if ph_file.exists():
        try:
            ph = json.loads(ph_file.read_text("utf-8", "ignore"))
            pf = ph.get("findings", []) or []
            if pf:
                sample = [f"[{x.get('severity')}][{x.get('rule_id')}] {x.get('title')}@{x.get('endpoint')}" for x in pf[:5]]
                parts.append(f"- Passive HAR/API Auditor ({ph.get('detected_format','')}): {len(pf)} phát hiện — VD: {'; '.join(sample)}")
        except Exception:
            pass

    # 9. Compact Evidence Pack summary (v14.0)
    ep_file = folder / "10_evidence_pack.json"
    if ep_file.exists():
        try:
            ep = json.loads(ep_file.read_text("utf-8", "ignore"))
            comp = ep.get("compression", {})
            asvs = (ep.get("summary", {}) or {}).get("asvs_chapters_impacted", [])
            parts.append(f"- Evidence Pack (v14.0): nén {comp.get('reduction_pct',0)}% | OWASP ASVS ảnh hưởng: {', '.join(asvs) or 'None'}")
        except Exception:
            pass

    # 10. ARTEX Dynamic Verified Findings (v7.7.0)
    ax_file = folder / "07h_artex_verified_findings.json"
    if ax_file.exists():
        try:
            ax = json.loads(ax_file.read_text("utf-8", "ignore"))
            af = ax.get("findings", []) or []
            if af:
                sample = [f"[{x.get('severity')}][ARTEX-VERIFIED] {x.get('title')}@{x.get('target')}" for x in af[:5]]
                parts.append(f"- ARTEX Verified Findings: {len(af)} phát hiện — VD: {'; '.join(sample)}")
        except Exception:
            pass

    # 11. Edge CVE / Ransomware / Redis / MSSQL Auditor (v7.7.0)
    ed_file = folder / "07i_edge_infra_audit.json"
    if ed_file.exists():
        try:
            ed = json.loads(ed_file.read_text("utf-8", "ignore"))
            ef = ed.get("findings", []) or []
            if ef:
                sample = [f"[{x.get('severity')}][{x.get('rule_id')}] {x.get('title')}" for x in ef[:5]]
                parts.append(f"- Edge/Ransomware/Redis/MSSQL Auditor: {len(ef)} phát hiện — VD: {'; '.join(sample)}")
        except Exception:
            pass

    return "\n".join(parts)


def run_purple_ai_hunt(
    question: str,
    reports_root: Path,
    folder_name: str = "",
    model: str = "deepseek-v4-pro-9b-32k:latest",
    ollama_url: str = OLLAMA_DEFAULT,
    max_folders: int = 5,
) -> dict:
    reports_root = Path(reports_root)
    targets = []
    if folder_name:
        p = reports_root / folder_name
        if p.is_dir():
            targets = [p]
    else:
        if reports_root.exists():
            targets = sorted([d for d in reports_root.iterdir() if d.is_dir()], key=lambda x: x.name, reverse=True)[:max_folders]

    digests = [_build_folder_digest(d) for d in targets]
    evidence_pack = "\n\n".join(digests)[:6500] if digests else "(Chưa có thư mục báo cáo nào trong kho dữ liệu.)"

    # Progressive Disclosure: inject only top 2 relevant MITRE/D3FEND/NIST/ATLAS playbooks
    matched_skills = []
    skills_block = ""
    try:
        import mitre_skills_catalog as _msc
        routed = _msc.route_relevant_skills(question, top_k=2)
        if routed:
            matched_skills = [
                {
                    "id": s["id"],
                    "mitre_attack": s.get("mitre_attack", []),
                    "mitre_d3fend": s.get("mitre_d3fend", []),
                    "nist_csf": s.get("nist_csf", []),
                    "mitre_atlas": s.get("mitre_atlas", []),
                }
                for s in routed
            ]
            parts = []
            for s in routed:
                parts.append(
                    f"[{s['id']}] ATT&CK={s.get('mitre_attack')} | D3FEND={s.get('mitre_d3fend')} | NIST={s.get('nist_csf')}\n"
                    f"{s.get('body', '')[:700]}"
                )
            skills_block = "\n\n<relevant_mitre_playbooks>\n" + "\n---\n".join(parts) + "\n</relevant_mitre_playbooks>\n"
    except Exception:
        pass

    prompt = (
        "Bạn là **Purple AI Threat Hunter** của hệ thống AI Security Audit On-Premise (SentinelOne Purple AI + Charlotte AI style).\n"
        "QUY TẮC BẮT BUỘC:\n"
        "1. Chỉ trả lời dựa trên BẰNG CHỨNG THỰC TẾ trong `<audit_evidence_lake>` và playbook chuẩn `<relevant_mitre_playbooks>` bên dưới. Không bịa đặt.\n"
        "2. Trả lời bằng tiếng Việt súc tích, đi thẳng vào trọng tâm theo 3 mục:\n"
        "   - **Kết luận nhanh (Verdict)**\n"
        "   - **Bằng chứng trích dẫn (Cited Evidence)** (nêu rõ CVE/Rule/IOC/MITRE T-code)\n"
        "   - **Hành động vá & Containment Playbook ưu tiên** (lệnh phòng thủ an toàn để Admin duyệt).\n\n"
        f"<audit_evidence_lake>\n{evidence_pack}\n</audit_evidence_lake>{skills_block}\n\n"
        f"CÂU HỎI SĂN MỐI ĐE DỌA:\n{question}\n"
    )

    t0 = datetime.now()
    no_think_suffix = "\n/no_think" if "qwen3" in model.lower() else ""
    req_body = {
        "model": model,
        "messages": [
            {"role": "system", "content": "Bạn là Purple AI Threat Hunter (SentinelOne Purple AI style). Trả lời trực tiếp bằng tiếng Việt, ngắn gọn, chính xác, chỉ dựa trên bằng chứng có trong <audit_evidence_lake>."},
            {"role": "user", "content": prompt + no_think_suffix},
        ],
        "stream": False,
        "keep_alive": 0,
        "options": {"temperature": 0.15, "num_ctx": 6144, "num_predict": 1400},
    }
    if "qwen3" in model.lower() or "deepseek-r1" in model.lower():
        req_body["think"] = False
    payload = json.dumps(req_body).encode("utf-8")
    req = urllib.request.Request(
        f"{ollama_url.rstrip('/')}/api/chat",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=180) as resp:
            raw = json.loads(resp.read().decode("utf-8", errors="ignore"))
    finally:
        # Guarantee 100% VRAM release even on timeout/error (v7.6.1)
        ollama_vram.unload_model(model, ollama_url=ollama_url)
    msg = raw.get("message") or {}
    content = msg.get("content") or raw.get("response") or ""
    answer = re.sub(r"<think>[\s\S]*?</think>", "", content, flags=re.I).strip()
    if not answer and msg.get("thinking"):
        answer = msg.get("thinking", "").strip()[:3000]
    elapsed = round((datetime.now() - t0).total_seconds(), 2)

    return {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "question": question,
        "model": model,
        "elapsed_sec": elapsed,
        "scanned_folders": [d.name for d in targets],
        "matched_skills": matched_skills,
        "answer_md": answer,
    }


def main():
    ap = argparse.ArgumentParser(description="Purple AI Natural Language Threat Hunter (v14.0)")
    ap.add_argument("--question", required=True)
    ap.add_argument("--reports-root", required=True)
    ap.add_argument("--folder", default="")
    ap.add_argument("--model", default="deepseek-v4-pro-9b-32k:latest")
    ap.add_argument("--ollama-url", default=OLLAMA_DEFAULT)
    args = ap.parse_args()
    res = run_purple_ai_hunt(args.question, Path(args.reports_root), args.folder, args.model, args.ollama_url)
    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()

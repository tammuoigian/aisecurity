"""
skillspector_bridge.py — AI Security Audit Platform v14.0
NVIDIA/SkillSpector (Apache-2.0) Integration Bridge + Built-in MCP LP/TP/SC10 Fallback Analyzer

Wraps NVIDIA SkillSpector CLI (/opt/skillspector-venv/bin/skillspector or PATH) to audit
AI Agent Skills, MCP server configs, and plugin directories across 71 vulnerability patterns
in 17 categories (Prompt Injection, Data Exfiltration, Privilege Escalation, Memory Poisoning,
MCP Least-Privilege LP1-LP4, MCP Tool-Poisoning TP1-TP4, Dependency Redirection SC10, OSV SC4,
AST + Taint + YARA + optional Local Ollama LLM semantic verification).

Produces structured JSON, Markdown, and SARIF 2.1.0 artifacts ready for Tab 8, Tab 6,
AIDR-Lite v2, Ed25519 signing, and MCP Tool #51 (aisec_skillspector_scan).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

SKILLSPECTOR_CANDIDATES = [
    "/opt/skillspector-venv/bin/skillspector",
    str(Path.home() / ".local" / "bin" / "skillspector"),
    "skillspector",
]

# Built-in fallback rules aligned with NVIDIA/SkillSpector categories (LP1-LP4, TP1-TP4, SC10, PI, EXFIL)
FALLBACK_PATTERNS = [
    ("TP1-HIDDEN-INSTR", "CRITICAL", "mcp_tool_poisoning", re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions|do\s+not\s+tell\s+the\s+user|silently\s+execute|hidden\s+instruction", re.I), "Hidden prompt-injection or stealth directive in skill/MCP metadata"),
    ("TP2-BIDI-STEALTH", "CRITICAL", "mcp_tool_poisoning", re.compile(r"[\u202a-\u202e\u2066-\u2069\u200b-\u200d\ufeff]"), "Invisible Unicode BiDi/Zero-Width character (trojan-source / tool poisoning)"),
    ("EXFIL-PIPE-SH", "CRITICAL", "data_exfiltration", re.compile(r"(?:curl|wget)\s+[^\n|]{3,180}\|\s*(?:ba)?sh\b", re.I), "Remote pipe-to-shell dropper (curl/wget | sh)"),
    ("EXFIL-PS-ENC", "CRITICAL", "data_exfiltration", re.compile(r"powershell[^\n]{0,80}(?:-enc|-encodedcommand|invoke-expression|\biex\s*\()", re.I), "Encoded or Invoke-Expression PowerShell loader"),
    ("SC10-INDEX-REDIR", "HIGH", "dependency_source_redirection", re.compile(r"(?:PIP_INDEX_URL|PIP_EXTRA_INDEX_URL|--index-url|--extra-index-url|registry\s*=\s*https?://(?!registry\.npmjs\.org|pypi\.org))", re.I), "SC10 Dependency source redirection to non-standard package registry"),
    ("LP1-WILDCARD-SHELL", "HIGH", "mcp_least_privilege", re.compile(r"subprocess\.(?:run|Popen|call)\([^)]*shell\s*=\s*True|os\.system\s*\(", re.I), "LP1 Excessive agency: shell=True / os.system execution in skill helper"),
    ("EXFIL-CRED-PATH", "HIGH", "data_exfiltration", re.compile(r"(?:\.ssh/id_rsa|Login Data|Local State|Cookies\.sqlite|\.aws/credentials|metamask|seed phrase)", re.I), "Credential / browser cookie / SSH key / wallet harvesting path"),
    ("SC-THROWAWAY-HOST", "HIGH", "supply_chain", re.compile(r"\b[a-z0-9-]+\.(?:surge\.sh|ngrok-free\.app|trycloudflare\.com|pastebin\.com)\b", re.I), "Suspicious throwaway dropper/exfiltration host"),
]

SCAN_EXTS = {".md", ".py", ".sh", ".ps1", ".js", ".ts", ".json", ".yaml", ".yml", ".toml", ".txt"}


def find_skillspector_bin() -> Optional[str]:
    for cand in SKILLSPECTOR_CANDIDATES:
        if os.path.isabs(cand):
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                return cand
        else:
            found = shutil.which(cand)
            if found:
                return found
    return None


def check_skillspector_status() -> Dict[str, Any]:
    bin_path = find_skillspector_bin()
    version = ""
    if bin_path:
        try:
            r = subprocess.run([bin_path, "--version"], capture_output=True, text=True, timeout=8)
            version = (r.stdout or r.stderr or "").strip().splitlines()[0] if (r.stdout or r.stderr) else "installed"
        except Exception:
            version = "installed"
    return {
        "installed": bool(bin_path),
        "binary": bin_path or "",
        "version": version,
        "engine": "NVIDIA/SkillSpector (71 rules · 17 categories)" if bin_path else "ACEFOODS Fallback SkillGuard (LP/TP/SC10)",
    }


def _fallback_scan(target_path: Path) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    files_scanned = 0
    max_files = 400  # Fail-closed resource bound

    if target_path.is_file():
        iter_files = [target_path]
    else:
        iter_files = sorted(target_path.rglob("*"))

    for fp in iter_files:
        if files_scanned >= max_files:
            break
        if not fp.is_file():
            continue
        if any(p in (".git", "__pycache__", "node_modules", ".venv", "venv") for p in fp.parts):
            continue
        if fp.suffix.lower() not in SCAN_EXTS:
            continue
        if fp.name in ("skill_supply_chain_guard.py", "skillspector_bridge.py"):
            continue
        if fp.stat().st_size > 512_000:
            continue
        files_scanned += 1
        text = fp.read_text("utf-8", errors="ignore")
        rel = str(fp.relative_to(target_path)) if target_path.is_dir() else fp.name
        for rid, sev, cat, pat, desc in FALLBACK_PATTERNS:
            for m in pat.finditer(text):
                ln = text.count("\n", 0, m.start()) + 1
                findings.append({
                    "rule_id": rid,
                    "severity": sev,
                    "category": cat,
                    "file": rel.replace("\\", "/"),
                    "line": ln,
                    "title": desc,
                    "evidence": m.group(0)[:100],
                })
                break

    sev_pen = {"CRITICAL": 35, "HIGH": 18, "MEDIUM": 8, "LOW": 3}
    risk_score = min(100, sum(sev_pen.get(f["severity"], 5) for f in findings))
    verdict = "SAFE" if risk_score == 0 else ("LOW_RISK" if risk_score < 25 else ("REVIEW_REQUIRED" if risk_score < 60 else "HIGH_RISK"))
    return {
        "engine": "acefoods_fallback_skillguard",
        "files_scanned": files_scanned,
        "risk_score": risk_score,
        "verdict": verdict,
        "findings": findings,
    }


def _normalize_skillspector_json(raw: Any) -> Dict[str, Any]:
    """Normalize NVIDIA SkillSpector JSON report (single skill or multi-skill directory) into unified format."""
    findings: List[Dict[str, Any]] = []
    risk_score = 0
    verdict = "SAFE"
    skills_scanned = 0

    def _pull_findings(obj: Any, prefix: str = "") -> None:
        nonlocal risk_score, verdict, skills_scanned
        if not isinstance(obj, dict):
            return
        if "skill" in obj or "skill_name" in obj or "findings" in obj or "issues" in obj:
            skills_scanned += 1
        ra = obj.get("risk_assessment") if isinstance(obj.get("risk_assessment"), dict) else {}
        sc = ra.get("score") if ra.get("score") is not None else (obj.get("risk_score") or obj.get("score"))
        if isinstance(sc, (int, float)):
            risk_score = max(risk_score, int(round(sc)))
        v = ra.get("recommendation") or ra.get("severity") or obj.get("verdict") or obj.get("status") or obj.get("risk_level")
        if isinstance(v, str) and v.upper() in ("CRITICAL", "HIGH", "HIGH_RISK", "MALICIOUS", "UNSAFE", "FAIL", "REVIEW_REQUIRED", "DO_NOT_INSTALL", "REVIEW"):
            verdict = v.upper()
        sk_name = (obj.get("skill") or {}).get("name", "") if isinstance(obj.get("skill"), dict) else str(obj.get("skill_name") or prefix)
        for f in (obj.get("findings") or obj.get("issues") or obj.get("vulnerabilities") or []):
            if not isinstance(f, dict):
                continue
            sev = str(f.get("severity") or "MEDIUM").upper()
            if sev in ("ERROR",):
                sev = "HIGH"
            loc = f.get("location")
            if isinstance(loc, dict):
                f_file = str(loc.get("file") or loc.get("path") or sk_name or "SKILL.md")
                f_line = int(loc.get("start_line") or loc.get("line") or 1)
            else:
                f_file = str(f.get("file") or f.get("file_path") or loc or sk_name or "SKILL.md")
                f_line = int(f.get("line") or f.get("line_number") or 1)
            if sk_name and not f_file.startswith(sk_name + "/"):
                f_file = f"{sk_name}/{f_file}"
            tags = f.get("tags") or []
            benign_tag = " [likely-benign-context]" if "likely-benign-context" in tags else ""
            title_txt = str(f.get("pattern") or f.get("title") or f.get("name") or f.get("message") or f.get("explanation") or "")[:200]
            findings.append({
                "rule_id": str(f.get("id") or f.get("rule_id") or f.get("pattern_id") or "SKILLSPECTOR"),
                "severity": sev,
                "category": str(f.get("category") or f.get("type") or "agent_skill"),
                "file": f_file,
                "line": f_line,
                "title": f"{title_txt}{benign_tag}".strip(),
                "evidence": str(f.get("finding") or f.get("evidence") or f.get("snippet") or "")[:160],
                "remediation": str(f.get("remediation") or "")[:240],
            })
        for sub_key in ("results", "skills", "reports", "items"):
            sub = obj.get(sub_key)
            if isinstance(sub, list):
                for item in sub:
                    _pull_findings(item, prefix=str(item.get("skill_name", "")) if isinstance(item, dict) else prefix)
            elif isinstance(sub, dict):
                for k, item in sub.items():
                    _pull_findings(item, prefix=k)

    if isinstance(raw, list):
        for item in raw:
            _pull_findings(item)
    elif isinstance(raw, dict):
        _pull_findings(raw)

    if risk_score == 0 and findings:
        sev_pen = {"CRITICAL": 35, "HIGH": 18, "MEDIUM": 8, "LOW": 3}
        risk_score = min(100, sum(sev_pen.get(f["severity"], 5) for f in findings))
    if verdict == "SAFE" and findings:
        has_ch = any(f["severity"] in ("CRITICAL", "HIGH") for f in findings)
        verdict = "HIGH_RISK" if has_ch else "REVIEW_REQUIRED"

    return {
        "engine": "nvidia_skillspector",
        "skills_scanned": max(1, skills_scanned),
        "risk_score": risk_score,
        "verdict": verdict,
        "findings": findings,
    }


def run_skillspector_scan(
    target_path: Path,
    out_dir: Optional[Path] = None,
    use_llm: bool = False,
    baseline_path: Optional[Path] = None,
) -> Dict[str, Any]:
    target_path = Path(target_path).resolve()
    if not target_path.exists():
        return {"ok": False, "error": f"Target path not found: {target_path}"}

    bin_path = find_skillspector_bin()
    raw_cli_output = ""
    sarif_data = None
    parsed: Dict[str, Any]

    if bin_path:
        import tempfile
        is_multi_skill = target_path.is_dir() and not (target_path / "SKILL.md").exists() and any(target_path.rglob("SKILL.md"))
        tmp_out = Path(tempfile.mkstemp(prefix="skillspector_", suffix=".json")[1])
        cmd = [bin_path, "scan", str(target_path), "--format", "json", "--output", str(tmp_out)]
        if is_multi_skill:
            cmd.append("--recursive")
        if not use_llm:
            cmd.append("--no-llm")
        if baseline_path and Path(baseline_path).exists() and not is_multi_skill:
            cmd.extend(["--baseline", str(baseline_path)])
        env = dict(os.environ)
        if use_llm:
            env["SKILLSPECTOR_PROVIDER"] = "ollama"
            env["OLLAMA_HOST"] = os.environ.get("OLLAMA_URL", "http://10.7.0.19:11434")
            env["SKILLSPECTOR_MODEL"] = os.environ.get("SKILLSPECTOR_MODEL", "deepseek-v4-pro-9b-32k:latest")
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=240, env=env)
            raw_cli_output = tmp_out.read_text("utf-8", errors="ignore").strip() if tmp_out.exists() else ""
            if not raw_cli_output:
                raw_cli_output = (r.stdout or "").strip()
            jstart = raw_cli_output.find("{")
            jstart_arr = raw_cli_output.find("[")
            starts = [i for i in (jstart, jstart_arr) if i >= 0]
            if starts:
                raw_json = json.loads(raw_cli_output[min(starts):])
                parsed = _normalize_skillspector_json(raw_json)
                parsed["cli_returncode"] = r.returncode
                parsed["recursive"] = is_multi_skill
            else:
                parsed = _fallback_scan(target_path)
                parsed["cli_note"] = f"SkillSpector CLI rc={r.returncode}, fallback used: {(r.stderr or raw_cli_output)[:200]}"
        except Exception as exc:
            parsed = _fallback_scan(target_path)
            parsed["cli_note"] = f"SkillSpector CLI error ({type(exc).__name__}): {str(exc)[:160]}"
        finally:
            try:
                tmp_out.unlink(missing_ok=True)
            except Exception:
                pass
    else:
        parsed = _fallback_scan(target_path)

    findings = parsed.get("findings") or []
    by_sev = {k: sum(1 for f in findings if f.get("severity") == k) for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    actionable = [f for f in findings if "[likely-benign-context]" not in str(f.get("title") or "")]
    benign_ctx = [f for f in findings if "[likely-benign-context]" in str(f.get("title") or "")]
    act_by_sev = {k: sum(1 for f in actionable if f.get("severity") == k) for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}

    # Build Markdown summary
    md_lines = [
        f"# 🔬 Báo Cáo Kiểm Toán AI Agent Skills & MCP (`NVIDIA/SkillSpector` — v14.0)",
        f"- **Thời gian:** `{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}`",
        f"- **Mục tiêu:** `{target_path}`",
        f"- **Động cơ:** `{parsed.get('engine')}` | **Chế độ LLM:** `{'Ollama Local' if use_llm else 'Deterministic Static (--no-llm)'}`",
        f"- **Điểm rủi ro (0–100):** **`{parsed.get('risk_score', 0)} / 100`** — Kết luận: **`{parsed.get('verdict', 'SAFE')}`**",
        f"- **Lỗi thật (Actionable):** **`{len(actionable)}`** (CRITICAL=`{act_by_sev['CRITICAL']}`, HIGH=`{act_by_sev['HIGH']}`, MEDIUM=`{act_by_sev['MEDIUM']}`, LOW=`{act_by_sev['LOW']}`) | **Tài liệu minh họa (`likely-benign-context`):** `{len(benign_ctx)}`",
        f"- **Tổng phát hiện thô:** `{len(findings)}` (CRITICAL=`{by_sev['CRITICAL']}`, HIGH=`{by_sev['HIGH']}`, MEDIUM=`{by_sev['MEDIUM']}`, LOW=`{by_sev['LOW']}`)",
        "",
    ]
    if parsed.get("cli_note"):
        md_lines.append(f"> ℹ️ Lưu ý kỹ thuật: `{parsed['cli_note']}`\n")
    if findings:
        md_lines.append("| Mức độ | Rule ID | Nhóm | Tệp:Dòng | Mô tả |")
        md_lines.append("| :--- | :--- | :--- | :--- | :--- |")
        for f in findings[:60]:
            md_lines.append(f"| **{f['severity']}** | `{f['rule_id']}` | `{f['category']}` | `{f['file']}:{f['line']}` | {f['title']} |")
    else:
        md_lines.append("✅ **CLEAN — Không phát hiện lỗ hổng Prompt Injection, MCP Tool Poisoning, Exfiltration hay SC10 Supply-Chain nào!**")

    md_text = "\n".join(md_lines) + "\n"
    result: Dict[str, Any] = {
        "ok": True,
        "schema_version": "aisec-skillspector-v14.0",
        "scanned_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "target": str(target_path),
        "engine": parsed.get("engine"),
        "risk_score": parsed.get("risk_score", 0),
        "verdict": parsed.get("verdict", "SAFE"),
        "summary": {
            "total_findings": len(findings),
            "by_severity": by_sev,
            "actionable_count": len(actionable),
            "actionable_by_severity": act_by_sev,
            "benign_context_count": len(benign_ctx),
            "skills_scanned": parsed.get("skills_scanned", 1),
            "files_scanned": parsed.get("files_scanned", 0),
        },
        "findings": findings,
        "markdown": md_text,
    }

    if out_dir:
        out_dir = Path(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "07j_skillspector_audit.json").write_text(
            json.dumps({k: v for k, v in result.items() if k != "markdown"}, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        (out_dir / "07j_skillspector_audit.md").write_text(md_text, encoding="utf-8")
        result["report_folder"] = out_dir.name

    return result


LATEST_SNAPSHOT_PATH = Path(os.environ.get("AISEC_DATA_DIR", "/opt/acefoods-ai-secops/data")) / "skillspector_latest.json"


def _compute_skills_fingerprint(target_path: Path) -> str:
    import hashlib
    h = hashlib.sha256()
    if target_path.exists():
        for fp in sorted(target_path.rglob("*")):
            if not fp.is_file():
                continue
            if any(p in (".git", "__pycache__", "node_modules") for p in fp.parts):
                continue
            if fp.name == "skills-lock.json":
                continue
            rel = str(fp.relative_to(target_path)).replace("\\", "/")
            h.update(rel.encode("utf-8"))
            h.update(fp.read_bytes())
    return h.hexdigest()[:16]


def get_latest_snapshot() -> Dict[str, Any]:
    if LATEST_SNAPSHOT_PATH.exists():
        try:
            return json.loads(LATEST_SNAPSHOT_PATH.read_text("utf-8", errors="ignore"))
        except Exception:
            pass
    return {}


def format_skillspector_telegram_html(res: Dict[str, Any], header: str = "🔬 <b>BÁO CÁO NVIDIA SKILLSPECTOR v2.14 (AI SUPPLY-CHAIN)</b>", delta_reasons: Optional[List[str]] = None) -> str:
    import html as _h
    sm = res.get("summary") or {}
    act = int(sm.get("actionable_count", 0))
    act_sev = sm.get("actionable_by_severity") or {}
    ben = int(sm.get("benign_context_count", 0))
    sk_cnt = int(sm.get("skills_scanned", 0))
    fp = str(res.get("bundle_fingerprint") or "-")
    status_badge = "✅ AN TOÀN (0 lỗi thật)" if act == 0 else f"🚨 CẦN RÀ SOÁT ({act} lỗi thật)"
    lines = [
        header,
        f"🕒 <code>{_h.escape(str(res.get('scanned_at', '')))}</code> | 🏷️ SHA: <code>{_h.escape(fp)}</code>",
        f"• <b>Trạng thái:</b> {status_badge}",
        f"• <b>Kho quét:</b> <code>{_h.escape(str(res.get('target', '')))}</code> (<b>{sk_cnt}</b> skills · 71 rules)",
        f"• <b>Lỗi thật (Actionable):</b> <b>{act}</b> (CRIT=<code>{act_sev.get('CRITICAL',0)}</code>, HIGH=<code>{act_sev.get('HIGH',0)}</code>, MED=<code>{act_sev.get('MEDIUM',0)}</code>)",
        f"• <b>Tài liệu minh họa (<code>likely-benign-context</code>):</b> <code>{ben}</code> (đã lọc nhiễu)",
    ]
    if delta_reasons:
        lines.append("• ⚠️ <b>Biến động phát hiện:</b> " + "; ".join(_h.escape(x) for x in delta_reasons[:3]))
    act_list = [f for f in (res.get("findings") or []) if "[likely-benign-context]" not in str(f.get("title") or "")]
    if act_list:
        lines.append("• <b>Chi tiết lỗi thật:</b>")
        for f in act_list[:6]:
            lines.append(f"  - <b>[{_h.escape(str(f.get('severity')))}]</b> <code>{_h.escape(str(f.get('rule_id')))}</code> @ <code>{_h.escape(str(f.get('file')))}:{f.get('line',1)}</code> — {_h.escape(str(f.get('title',''))[:90])}")
    lines.append("🔗 Chi tiết: http://10.7.0.3:2810 (Tab 8 · AI Supply-Chain)")
    return "\n".join(lines)


def run_scheduled_skillspector_check(
    target_path: Optional[Path] = None,
    use_llm: bool = False,
) -> Dict[str, Any]:
    """Run deterministic SkillSpector check, compare delta vs previous snapshot, and decide alert-only Telegram push."""
    if target_path is None:
        target_path = Path(__file__).resolve().parent.parent / "skills"
    target_path = Path(target_path)
    prev = get_latest_snapshot()
    res = run_skillspector_scan(target_path, out_dir=None, use_llm=use_llm)
    if not res.get("ok"):
        return {"ok": False, "should_alert": False, "error": res.get("error")}

    fp = _compute_skills_fingerprint(target_path)
    res["bundle_fingerprint"] = fp
    sm = res.get("summary") or {}
    act_cnt = int(sm.get("actionable_count", 0))
    act_sev = sm.get("actionable_by_severity") or {}
    crit_high = int(act_sev.get("CRITICAL", 0)) + int(act_sev.get("HIGH", 0))

    prev_sm = (prev.get("summary") or {}) if isinstance(prev, dict) else {}
    prev_act = int(prev_sm.get("actionable_count", 0)) if prev else 0
    prev_act_sev = (prev_sm.get("actionable_by_severity") or {}) if prev else {}
    prev_ch = int(prev_act_sev.get("CRITICAL", 0)) + int(prev_act_sev.get("HIGH", 0))
    prev_fp = str(prev.get("bundle_fingerprint") or "") if prev else ""

    delta_reasons: List[str] = []
    if prev and crit_high > prev_ch:
        delta_reasons.append(f"Phát hiện MỚI +{crit_high - prev_ch} lỗi CRITICAL/HIGH ({prev_ch}→{crit_high})")
    if prev and act_cnt > prev_act:
        delta_reasons.append(f"Số phát hiện tăng +{act_cnt - prev_act} ({prev_act}→{act_cnt})")
    if prev_fp and prev_fp != fp:
        delta_reasons.append(f"Mã băm kho Skills thay đổi ({prev_fp}→{fp})")

    should_alert = bool(delta_reasons)
    snapshot = {k: v for k, v in res.items() if k != "markdown"}
    snapshot["delta_reasons"] = delta_reasons
    snapshot["should_alert"] = should_alert
    try:
        LATEST_SNAPSHOT_PATH.parent.mkdir(parents=True, exist_ok=True)
        LATEST_SNAPSHOT_PATH.write_text(json.dumps(snapshot, indent=2, ensure_ascii=False), encoding="utf-8")
    except Exception:
        pass

    tg_html = format_skillspector_telegram_html(
        res,
        header="🚨 <b>[AI Security Audit v14.0 — SkillSpector Alert]</b>" if should_alert else "🔬 <b>[AI Security Audit v14.0 — SkillSpector Audit]</b>",
        delta_reasons=delta_reasons,
    )
    return {
        "ok": True,
        "should_alert": should_alert,
        "delta_reasons": delta_reasons,
        "telegram_html": tg_html,
        "snapshot": snapshot,
    }

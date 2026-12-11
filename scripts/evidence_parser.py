"""
evidence_parser.py — AI Security Audit Platform v7.5.0 (Pha 1)
PentestGPT-inspired Evidence Parser (3-Brain Pipeline: Parsing Module)

Compresses raw multi-MB scanner outputs (Semgrep, Gitleaks, Trivy, Web Surface/Katana/Nuclei,
Mail Security Audit, OSINT/TLS, YARA, DFIR, and Passive HAR/Nginx/OpenAPI) into a clean,
deduplicated, OWASP-ASVS-mapped JSON Evidence Pack (10_evidence_pack.json), reducing LLM
context token usage by 60-90% while preserving exact file/line/proof receipts.

100% Defensive-Only | Zero Source-Code Leakage (secrets are always redacted).
"""
import hashlib
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List


def _redact_secret(text: str) -> str:
    if not text:
        return ""
    s = str(text)
    if len(s) <= 8:
        return "***"
    return s[:3] + "***" + s[-2:]


def _fingerprint(source: str, title: str, location: str) -> str:
    raw = f"{source}|{title}|{location}".encode("utf-8", errors="ignore")
    return hashlib.sha256(raw).hexdigest()[:12]


def _classify_semgrep_asvs(rule_id: str, msg: str) -> tuple:
    blob = f"{rule_id} {msg}".lower()
    if any(k in blob for k in ("sqli", "sql-injection", "nosql", "xss", "command-injection", "cmdi", "ssrf", "path-traversal", "deserial", "xxe")):
        ctrl = "V5.1" if any(k in blob for k in ("sqli", "sql", "nosql")) else ("V5.2" if "xss" in blob else "V5.3")
        return "V5", ctrl
    if any(k in blob for k in ("jwt", "session", "cookie")):
        return "V3", "V3.2"
    if any(k in blob for k in ("idor", "bola", "authz", "mass-assignment", "rbac", "access-control")):
        return "V4", "V4.1"
    if any(k in blob for k in ("llm", "mcp", "prompt-injection", "tool-poison", "agent")):
        return "V13", "V13.2"
    if any(k in blob for k in ("cors", "header", "csp", "hsts", "nginx", "docker")):
        return "V14", "V14.2" if "cors" in blob else "V14.3"
    if any(k in blob for k in ("md5", "sha1", "weak-hash", "crypto", "ecb", "des")):
        return "V6", "V6.1"
    if any(k in blob for k in ("secret", "password", "hardcoded", "token", "credential")):
        return "V2", "V2.1"
    if any(k in blob for k in ("upload", "file")):
        return "V12", "V12.2"
    return "V5", "V5.3"


def _norm_sev(sev: str) -> str:
    s = (sev or "INFO").strip().upper()
    if s in ("CRITICAL", "CRIT"):
        return "CRITICAL"
    if s in ("HIGH", "ERROR"):
        return "HIGH"
    if s in ("MEDIUM", "MED", "WARNING", "WARN"):
        return "MEDIUM"
    if s in ("LOW",):
        return "LOW"
    return "INFO"


def parse_report_folder(folder: Path, write_artifact: bool = True) -> Dict[str, Any]:
    """
    Parse all supported scan artifacts inside `folder` into a compact Evidence Pack JSON.
    """
    folder = Path(folder)
    findings: List[Dict[str, Any]] = []
    seen_fp = set()
    sources_scanned: List[str] = []
    raw_bytes = 0

    def add_finding(
        source: str,
        severity: str,
        asvs_chapter: str,
        control_id: str,
        title: str,
        location: str,
        evidence_snippet: str = "",
        cwe: str = "",
    ):
        fp = _fingerprint(source, title, location)
        if fp in seen_fp:
            return
        seen_fp.add(fp)
        findings.append({
            "id": fp,
            "source": source,
            "severity": _norm_sev(severity),
            "asvs_chapter": asvs_chapter,
            "control_id": control_id,
            "title": str(title)[:140],
            "location": str(location)[:160],
            "evidence": str(evidence_snippet)[:220],
            "cwe": cwe,
        })

    # 1. Semgrep SAST (03_semgrep_sast.json)
    sg_file = folder / "03_semgrep_sast.json"
    if sg_file.exists():
        sources_scanned.append("sast")
        txt = sg_file.read_text("utf-8", errors="ignore")
        raw_bytes += len(txt.encode("utf-8", errors="ignore"))
        try:
            data = json.loads(txt)
            for r in data.get("results", []) or []:
                cid = r.get("check_id", "")
                rule_short = cid.split(".")[-1]
                extra = r.get("extra") or {}
                msg = extra.get("message") or rule_short
                sev = extra.get("severity") or "WARNING"
                meta = extra.get("metadata") or {}
                cwe_val = meta.get("cwe", "")
                if isinstance(cwe_val, list):
                    cwe_val = cwe_val[0] if cwe_val else ""
                path = r.get("path", "")
                line = (r.get("start") or {}).get("line", 0)
                ch, ctrl = _classify_semgrep_asvs(cid, msg)
                add_finding("sast", sev, ch, ctrl, rule_short, f"{path}:{line}", msg, str(cwe_val))
        except Exception:
            pass

    # 2. Gitleaks Secrets (01_gitleaks_secrets.json) — always redact secrets
    gl_file = folder / "01_gitleaks_secrets.json"
    if gl_file.exists():
        sources_scanned.append("gitleaks")
        txt = gl_file.read_text("utf-8", errors="ignore")
        raw_bytes += len(txt.encode("utf-8", errors="ignore"))
        try:
            data = json.loads(txt)
            if isinstance(data, list):
                for g in data:
                    rule = g.get("RuleID") or "secret-leak"
                    loc = f"{g.get('File', '')}:{g.get('StartLine', 0)}"
                    snippet = f"Redacted secret: {_redact_secret(g.get('Secret', ''))}"
                    add_finding("gitleaks", "HIGH", "V2", "V2.1", f"Secret Exposure: {rule}", loc, snippet, "CWE-798")
        except Exception:
            pass

    # 3. Trivy SCA & Misconfiguration (02_trivy_sca.json)
    tr_file = folder / "02_trivy_sca.json"
    if tr_file.exists():
        sources_scanned.append("trivy")
        txt = tr_file.read_text("utf-8", errors="ignore")
        raw_bytes += len(txt.encode("utf-8", errors="ignore"))
        try:
            data = json.loads(txt)
            for res in data.get("Results", []) or []:
                target = res.get("Target", "")
                for v in res.get("Vulnerabilities", []) or []:
                    sev = (v.get("Severity") or "LOW").upper()
                    if sev not in ("CRITICAL", "HIGH"):
                        continue
                    cve = v.get("VulnerabilityID", "")
                    pkg = v.get("PkgName", "")
                    fix = v.get("FixedVersion") or "NO-FIX-YET"
                    add_finding("trivy", sev, "V12", "V12.1", f"{cve} ({pkg})", target, f"Installed={v.get('InstalledVersion','')} -> Fix={fix}", "")
                for m in res.get("Misconfigurations", []) or []:
                    if (m.get("Status") or "").upper() == "PASS":
                        continue
                    sev = (m.get("Severity") or "MEDIUM").upper()
                    add_finding("trivy", sev, "V14", "V14.3", f"{m.get('ID','')}: {m.get('Title','')}", target, m.get("Message", ""))
        except Exception:
            pass

    # 4. Web Surface (Katana / Nuclei / httpx / Proof-Based DAST)
    for fn, src_tag in (
        ("07_web_surface_katana_nuclei.md", "web_surface"),
        ("nuclei.txt", "web_surface"),
        ("07b_proof_based_dast.md", "dast"),
    ):
        p = folder / fn
        if p.exists():
            if src_tag not in sources_scanned:
                sources_scanned.append(src_tag)
            txt = p.read_text("utf-8", errors="ignore")
            raw_bytes += len(txt.encode("utf-8", errors="ignore"))
            for m in re.finditer(r"\[PROOF-VERIFIED\]\s*(.+)", txt):
                desc = m.group(1).strip()
                dl = desc.lower()
                if "cookie" in dl:
                    ch, ctrl = "V3", "V3.1"
                elif "cors" in dl:
                    ch, ctrl = "V14", "V14.2"
                elif ".env" in dl or ".git" in dl:
                    ch, ctrl = "V12", "V12.2"
                elif "hsts" in dl:
                    ch, ctrl = "V9", "V9.2"
                else:
                    ch, ctrl = "V14", "V14.1"
                add_finding(src_tag, "HIGH", ch, ctrl, desc[:120], fn, desc)
            # Nuclei bracketed findings: [template-id] [protocol] [severity] url
            for line in txt.splitlines():
                nm = re.match(r"^\[([a-zA-Z0-9._:-]+)\]\s+\[[^\]]+\]\s+\[(critical|high|medium)\]\s+(\S+)", line.strip(), re.I)
                if nm:
                    tid, sev, url = nm.group(1), nm.group(2), nm.group(3)
                    add_finding("web_surface", sev, "V14", "V14.3", f"Nuclei: {tid}", url, line.strip())

    # 5. Mail Security Audit (07d_mail_security_audit.md)
    mail_file = folder / "07d_mail_security_audit.md"
    if mail_file.exists():
        sources_scanned.append("mail")
        txt = mail_file.read_text("utf-8", errors="ignore")
        raw_bytes += len(txt.encode("utf-8", errors="ignore"))
        for line in txt.splitlines():
            if any(tok in line for tok in ("FAIL", "CRITICAL", "HIGH", "Thiếu SPF", "Thiếu DMARC", "VRFY")):
                clean = re.sub(r"[|*`#]+", " ", line).strip()
                if len(clean) > 12:
                    sev = "HIGH" if ("CRITICAL" in line or "FAIL" in line) else "MEDIUM"
                    add_finding("mail", sev, "V8", "V8.1", clean[:110], "07d_mail_security_audit.md", clean)

    # 6. OSINT / TLS Cross-Chain (07c_osint_domain_tls_hygiene.md)
    osint_file = folder / "07c_osint_domain_tls_hygiene.md"
    if osint_file.exists():
        sources_scanned.append("osint")
        txt = osint_file.read_text("utf-8", errors="ignore")
        raw_bytes += len(txt.encode("utf-8", errors="ignore"))
        for line in txt.splitlines():
            if "FAIL" in line and any(k in line.lower() for k in ("tls", "chain", "android", "spf", "dmarc", "cert")):
                clean = re.sub(r"[|*`#]+", " ", line).strip()
                ch, ctrl = ("V9", "V9.1") if any(k in line.lower() for k in ("tls", "chain", "cert")) else ("V8", "V8.1")
                add_finding("osint", "HIGH", ch, ctrl, clean[:110], "07c_osint_domain_tls_hygiene.md", clean)

    # 7. YARA Webshell Hunt (07e_yara_webshell.json / yara_findings.json)
    for yfn in ("07e_yara_webshell.json", "yara_findings.json"):
        yf = folder / yfn
        if yf.exists():
            sources_scanned.append("yara")
            txt = yf.read_text("utf-8", errors="ignore")
            raw_bytes += len(txt.encode("utf-8", errors="ignore"))
            try:
                yd = json.loads(txt)
                for hit in yd.get("findings", []) or []:
                    add_finding(
                        "yara",
                        hit.get("severity", "CRITICAL"),
                        "V10",
                        "V10.1",
                        f"YARA: {hit.get('rule', 'webshell')}",
                        hit.get("file", ""),
                        hit.get("detail", ""),
                        "CWE-506",
                    )
            except Exception:
                pass

    # 8. Passive Flow / HAR / Nginx / OpenAPI Audit (07f_passive_har_audit.json — Pha 2)
    ph_file = folder / "07f_passive_har_audit.json"
    if ph_file.exists():
        sources_scanned.append("passive")
        txt = ph_file.read_text("utf-8", errors="ignore")
        raw_bytes += len(txt.encode("utf-8", errors="ignore"))
        try:
            pd = json.loads(txt)
            for hit in pd.get("findings", []) or []:
                add_finding(
                    "passive",
                    hit.get("severity", "MEDIUM"),
                    hit.get("asvs_chapter", "V14"),
                    hit.get("control_id", "V14.1"),
                    f"[{hit.get('rule_id', 'PASSIVE')}] {hit.get('title', '')}",
                    hit.get("endpoint", ""),
                    hit.get("evidence", ""),
                    hit.get("cwe", ""),
                )
        except Exception:
            pass

    # 8b. ARTEX Dynamic Verified Findings (07h_artex_verified_findings.json — v7.7.0)
    ax_file = folder / "07h_artex_verified_findings.json"
    if ax_file.exists():
        sources_scanned.append("artex")
        txt = ax_file.read_text("utf-8", errors="ignore")
        raw_bytes += len(txt.encode("utf-8", errors="ignore"))
        try:
            ax = json.loads(txt)
            for hit in ax.get("findings", []) or []:
                add_finding(
                    "artex",
                    hit.get("severity", "HIGH"),
                    hit.get("asvs_chapter", "V14"),
                    hit.get("control_id", "V14.3"),
                    f"[ARTEX-VERIFIED] {hit.get('title', '')}",
                    hit.get("target", ""),
                    hit.get("evidence", ""),
                    hit.get("cwe", ""),
                )
        except Exception:
            pass

    # 8c. Edge CVE, Ransomware, Redis & MSSQL Auditor (07i_edge_infra_audit.json — v7.7.0)
    ed_file = folder / "07i_edge_infra_audit.json"
    if ed_file.exists():
        sources_scanned.append("edge_infra")
        txt = ed_file.read_text("utf-8", errors="ignore")
        raw_bytes += len(txt.encode("utf-8", errors="ignore"))
        try:
            ed = json.loads(txt)
            for hit in ed.get("findings", []) or []:
                add_finding(
                    "edge_infra",
                    hit.get("severity", "HIGH"),
                    hit.get("asvs_chapter", "V14"),
                    hit.get("control_id", "V14.3"),
                    f"[{hit.get('rule_id', 'EDGE')}] {hit.get('title', '')}",
                    hit.get("location", ""),
                    hit.get("evidence", ""),
                    hit.get("cwe", ""),
                )
        except Exception:
            pass

    # 9. Live OS / DFIR Indicators
    for lfn in ("00_live_system_audit.md", "00_windows_live_audit.md"):
        lf = folder / lfn
        if lf.exists():
            if "live" not in sources_scanned:
                sources_scanned.append("live")
            txt = lf.read_text("utf-8", errors="ignore")
            raw_bytes += len(txt.encode("utf-8", errors="ignore"))
            for ioc in sorted(set(re.findall(r"IOC_[A-Z0-9_]+|PermitRootLogin\s+yes|SSL_EXPIR[A-Z_]+", txt))):
                ch, ctrl = ("V9", "V9.1") if "SSL" in ioc else ("V10", "V10.2")
                add_finding("live", "HIGH", ch, ctrl, f"Live Indicator: {ioc}", lfn, ioc)

    # Sort findings by severity priority
    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    findings.sort(key=lambda x: (sev_rank.get(x["severity"], 9), x["asvs_chapter"], x["source"]))

    # Aggregate summary & ASVS signals
    by_sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    by_source: Dict[str, int] = {}
    asvs_signals: Dict[str, Dict[str, Any]] = {}

    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_source[f["source"]] = by_source.get(f["source"], 0) + 1
        ch = f["asvs_chapter"]
        sig = asvs_signals.setdefault(ch, {"count": 0, "max_severity": "INFO", "findings": []})
        sig["count"] += 1
        if sev_rank.get(f["severity"], 9) < sev_rank.get(sig["max_severity"], 9):
            sig["max_severity"] = f["severity"]
        sig["findings"].append(f)

    pack = {
        "schema_version": "aisec-evidence-v7.5",
        "folder": folder.name,
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "sources_scanned": sorted(set(sources_scanned)),
        "summary": {
            "total_findings": len(findings),
            "by_severity": by_sev,
            "by_source": by_source,
            "asvs_chapters_impacted": sorted(asvs_signals.keys()),
        },
        "asvs_signals": asvs_signals,
        "findings": findings[:250],  # Cap compact pack for fast LLM consumption
    }

    compact_bytes = len(json.dumps(pack, ensure_ascii=False).encode("utf-8"))
    ratio = round((1.0 - (compact_bytes / raw_bytes)) * 100.0, 1) if raw_bytes > 0 else 0.0
    pack["compression"] = {
        "raw_bytes": raw_bytes,
        "compact_bytes": compact_bytes,
        "reduction_pct": max(0.0, ratio),
    }

    if write_artifact and folder.exists():
        try:
            (folder / "10_evidence_pack.json").write_text(
                json.dumps(pack, indent=2, ensure_ascii=False), encoding="utf-8"
            )
        except Exception:
            pass

    return pack


def format_evidence_for_llm(pack: Dict[str, Any], max_items: int = 40) -> str:
    """Render a token-efficient text prompt block from an Evidence Pack for Ollama."""
    s = pack.get("summary") or {}
    sev = s.get("by_severity") or {}
    comp = pack.get("compression") or {}
    lines = [
        f"=== EVIDENCE PACK: {pack.get('folder', '')} (Nén {comp.get('reduction_pct', 0)}% — {comp.get('raw_bytes', 0)}B -> {comp.get('compact_bytes', 0)}B) ===",
        f"Nguồn đã quét: {', '.join(pack.get('sources_scanned') or ['none'])}",
        f"Tổng phát hiện: {s.get('total_findings', 0)} (CRIT={sev.get('CRITICAL',0)}, HIGH={sev.get('HIGH',0)}, MED={sev.get('MEDIUM',0)}, LOW={sev.get('LOW',0)})",
        f"OWASP ASVS ảnh hưởng: {', '.join(s.get('asvs_chapters_impacted') or ['None'])}",
    ]
    for f in (pack.get("findings") or [])[:max_items]:
        lines.append(
            f"- [{f['severity']}][{f['asvs_chapter']}/{f['control_id']}][{f['source']}] {f['title']} @ {f['location']} :: {f['evidence'][:120]}"
        )
    return "\n".join(lines)

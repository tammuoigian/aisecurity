"""
storyline_graph.py — AI Security Audit Platform v14.0
SentinelOne Storyline™ + ARTEX Dual-Graph Engine (100% Defensive, Read-Only)

Builds two linked graphs from existing scan artifacts in a report folder:
  1) Asset Graph: Host/Target -> Exposed Services/Ports -> Web Endpoints -> Packages/CVEs -> Code/Secrets
  2) Storyline / Exploration Graph: Causal chains (SL-001, SL-002...) linking Entry Surface ->
     Verified Finding -> DFIR/IOC Artifact -> Blast Radius -> Human-in-the-Loop Containment Playbook.

Outputs:
  - 09_storyline_graph.json
  - 09_storyline_dual_graph.md (with Mermaid Dual-Graph + Storyline Investigation Cards)
"""
import argparse
import json
import re
from datetime import datetime
from pathlib import Path

try:
    import enterprise_intel as ei
except Exception:
    ei = None


def _safe_id(prefix: str, text: str, idx: int) -> str:
    clean = re.sub(r"[^a-zA-Z0-9_]", "_", str(text))[:18]
    return f"{prefix}_{idx}_{clean}"


def _esc_mermaid(text: str, maxlen: int = 58) -> str:
    s = re.sub(r'["`\[\]{}()<>|]', " ", str(text or ""))
    s = re.sub(r"\s+", " ", s).strip()
    if len(s) > maxlen:
        s = s[: maxlen - 3] + "..."
    return s


def build_storyline_dual_graph(folder: Path) -> dict:
    folder = Path(folder)
    target_name = folder.name
    m_proj = re.match(r"^\d{4}-\d{2}-\d{2}_\d{4}_(.+)$", folder.name)
    if m_proj:
        target_name = m_proj.group(1)

    # 1. Load available artifacts safely
    live_md = ""
    for fn in ("00_live_system_audit.md", "00_windows_live_audit.md"):
        p = folder / fn
        if p.exists():
            live_md += p.read_text("utf-8", "ignore") + "\n"

    dast_md = ""
    if (folder / "07b_proof_based_dast.md").exists():
        dast_md = (folder / "07b_proof_based_dast.md").read_text("utf-8", "ignore")

    katana_md = ""
    if (folder / "07_web_surface_katana_nuclei.md").exists():
        katana_md = (folder / "07_web_surface_katana_nuclei.md").read_text("utf-8", "ignore")

    gitleaks = []
    if (folder / "01_gitleaks_secrets.json").exists():
        try:
            d = json.loads((folder / "01_gitleaks_secrets.json").read_text("utf-8", "ignore"))
            if isinstance(d, list):
                gitleaks = d
        except Exception:
            pass

    trivy_vulns = []
    if (folder / "02_trivy_sca.json").exists():
        try:
            d = json.loads((folder / "02_trivy_sca.json").read_text("utf-8", "ignore"))
            for res in d.get("Results", []) or []:
                for v in res.get("Vulnerabilities", []) or []:
                    trivy_vulns.append({
                        "cve": v.get("VulnerabilityID", ""),
                        "pkg": v.get("PkgName", ""),
                        "sev": (v.get("Severity") or "LOW").upper(),
                        "target": res.get("Target", ""),
                        "fixed": v.get("FixedVersion", ""),
                    })
        except Exception:
            pass

    semgrep_hits = []
    if (folder / "03_semgrep_sast.json").exists():
        try:
            d = json.loads((folder / "03_semgrep_sast.json").read_text("utf-8", "ignore"))
            for r in d.get("results", []) or []:
                semgrep_hits.append({
                    "rule": r.get("check_id", "").split(".")[-1],
                    "path": r.get("path", ""),
                    "line": r.get("start", {}).get("line", 0),
                    "sev": (r.get("extra", {}).get("severity") or "WARNING").upper(),
                    "msg": r.get("extra", {}).get("message", "")[:140],
                })
        except Exception:
            pass

    # Passive HAR / Nginx Log / OpenAPI findings (v7.5.0)
    passive_hits = []
    if (folder / "07f_passive_har_audit.json").exists():
        try:
            d = json.loads((folder / "07f_passive_har_audit.json").read_text("utf-8", "ignore"))
            passive_hits = d.get("findings", []) or []
        except Exception:
            pass

    # ARTEX Dynamic Verified Findings (v7.7.0)
    artex_hits = []
    if (folder / "07h_artex_verified_findings.json").exists():
        try:
            d = json.loads((folder / "07h_artex_verified_findings.json").read_text("utf-8", "ignore"))
            artex_hits = d.get("findings", []) or []
        except Exception:
            pass

    # Edge CVE / Ransomware / Redis / MSSQL Findings (v7.7.0)
    edge_hits = []
    if (folder / "07i_edge_infra_audit.json").exists():
        try:
            d = json.loads((folder / "07i_edge_infra_audit.json").read_text("utf-8", "ignore"))
            edge_hits = d.get("findings", []) or []
        except Exception:
            pass

    # 2. Construct Asset Graph (Graph 1: What Exists)
    asset_nodes = [{"id": "HOST_ROOT", "type": "host", "label": f"Target: {target_name}"}]
    asset_edges = []

    # Listening ports from live_md
    ports = sorted(set(re.findall(r"(?:0\.0\.0\.0|:::|\*):(\d{2,5})\b", live_md)))[:12]
    for i, pt in enumerate(ports, 1):
        nid = f"PORT_{pt}"
        asset_nodes.append({"id": nid, "type": "port", "label": f"Port {pt}/tcp (Exposed)"})
        asset_edges.append({"from": "HOST_ROOT", "to": nid, "rel": "EXPOSES"})

    # Proof-verified DAST hits
    dast_verified = re.findall(r"\[PROOF-VERIFIED\]\s*(.+)", dast_md)
    for i, dv in enumerate(dast_verified[:8], 1):
        nid = _safe_id("DAST", dv, i)
        asset_nodes.append({"id": nid, "type": "dast_proof", "label": f"[PROOF] {_esc_mermaid(dv, 46)}"})
        asset_edges.append({"from": "HOST_ROOT", "to": nid, "rel": "HTTP_PROOF"})

    # Top CVEs (prioritize CISA KEV + CRITICAL/HIGH)
    kev_set = ei.load_cisa_kev_set() if ei else set()
    trivy_sorted = sorted(
        trivy_vulns,
        key=lambda x: (0 if x["cve"].upper() in kev_set else 1, {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}.get(x["sev"], 4)),
    )
    for i, tv in enumerate(trivy_sorted[:8], 1):
        is_kev = tv["cve"].upper() in kev_set
        nid = _safe_id("CVE", tv["cve"], i)
        lbl = f"{tv['cve']} ({tv['pkg']}) {'[KEV]' if is_kev else ''}".strip()
        asset_nodes.append({"id": nid, "type": "cve", "severity": tv["sev"], "kev": is_kev, "label": lbl})
        asset_edges.append({"from": "HOST_ROOT", "to": nid, "rel": "HAS_CVE"})

    # Top Semgrep SAST/Taint findings
    sg_sorted = sorted(semgrep_hits, key=lambda x: 0 if x["sev"] in ("ERROR", "CRITICAL") else 1)
    for i, sg in enumerate(sg_sorted[:6], 1):
        nid = _safe_id("SAST", sg["rule"], i)
        asset_nodes.append({"id": nid, "type": "sast", "severity": sg["sev"], "label": f"{sg['rule']} @ {Path(sg['path']).name}:{sg['line']}"})
        asset_edges.append({"from": "HOST_ROOT", "to": nid, "rel": "CODE_SINK"})

    # Leaked secrets
    for i, gl in enumerate(gitleaks[:5], 1):
        nid = _safe_id("SEC", gl.get("RuleID", "secret"), i)
        asset_nodes.append({"id": nid, "type": "secret", "severity": "CRITICAL", "label": f"Secret: {gl.get('RuleID','')} @ {Path(gl.get('File','')).name}:{gl.get('StartLine','')}"})
        asset_edges.append({"from": "HOST_ROOT", "to": nid, "rel": "LEAKS_SECRET"})

    # Passive Flow / HAR / Shadow API nodes (v7.5.0)
    for i, ph in enumerate(passive_hits[:6], 1):
        nid = _safe_id("PASSIVE", ph.get("rule_id", "flow"), i)
        asset_nodes.append({
            "id": nid, "type": "passive_api", "severity": ph.get("severity", "MEDIUM"),
            "label": f"[{ph.get('rule_id','')}] {_esc_mermaid(ph.get('endpoint',''), 34)}"
        })
        asset_edges.append({"from": "HOST_ROOT", "to": nid, "rel": "PASSIVE_FLOW"})

    # ARTEX Dynamic Verified Nodes (v7.7.0)
    for i, ax in enumerate(artex_hits[:6], 1):
        nid = _safe_id("ARTEX", ax.get("id", "poc"), i)
        asset_nodes.append({
            "id": nid, "type": "artex_verified", "severity": ax.get("severity", "HIGH"),
            "label": f"[ARTEX] {_esc_mermaid(ax.get('title',''), 36)}"
        })
        asset_edges.append({"from": "HOST_ROOT", "to": nid, "rel": "ARTEX_VERIFIED"})

    # Edge / Ransomware / Redis / MSSQL Nodes (v7.7.0)
    for i, eh in enumerate(edge_hits[:6], 1):
        nid = _safe_id("EDGE", eh.get("rule_id", "edge"), i)
        asset_nodes.append({
            "id": nid, "type": "edge_infra", "severity": eh.get("severity", "HIGH"),
            "label": f"[{eh.get('rule_id','')}] {_esc_mermaid(eh.get('title',''), 34)}"
        })
        asset_edges.append({"from": "HOST_ROOT", "to": nid, "rel": "EDGE_INFRA"})

    # 3. Construct Storyline / Exploration Graph (Graph 2: Causal Chains, SentinelOne Storyline style)
    storylines = []
    sl_idx = 1

    def add_storyline(severity: str, title: str, entry: str, evidence: str, impact: str, containment: str, anchors: list):
        nonlocal sl_idx
        storylines.append({
            "storyline_id": f"SL-{sl_idx:03d}",
            "severity": severity,
            "title": title,
            "entry_vector": entry,
            "evidence_receipt": evidence,
            "blast_radius": impact,
            "containment_playbook": containment,
            "asset_anchors": anchors,
        })
        sl_idx += 1

    # Storyline A: Proof-Verified Web Exposure
    if dast_verified:
        add_storyline(
            "CRITICAL" if any(k in dast_md.lower() for k in (".env", ".git", "actuator", "cors")) else "HIGH",
            "Bề mặt Web lộ thông tin nhạy cảm / Thiếu phòng thủ HTTP đã xác thực [PROOF-VERIFIED]",
            f"HTTP/HTTPS Endpoint trên {target_name}",
            f"{len(dast_verified)} phát hiện [PROOF-VERIFIED] trong 07b_proof_based_dast.md (VD: {dast_verified[0][:90]})",
            "Kẻ tấn công hoặc AI Agent tự động có thể thu thập cấu hình/API schema hoặc đánh cắp phiên người dùng.",
            "Chặn truy cập tệp nhạy cảm trên Nginx (`location ~ /\\.(env|git) { deny all; }`), bổ sung HSTS/CSP/X-Frame-Options và xoay vòng bí mật bị lộ.",
            [n["id"] for n in asset_nodes if n["type"] == "dast_proof"][:4],
        )

    # Storyline B: CISA KEV / Critical CVE Exposure
    kev_hits = [v for v in trivy_sorted if v["cve"].upper() in kev_set]
    crit_cves = [v for v in trivy_sorted if v["sev"] == "CRITICAL"]
    if kev_hits or crit_cves:
        top_v = kev_hits[0] if kev_hits else crit_cves[0]
        add_storyline(
            "CRITICAL",
            f"Chuỗi khai thác lỗ hổng phần mềm nghiêm trọng ({'CISA KEV' if kev_hits else 'CRITICAL CVE'})",
            f"Cổng dịch vụ mở ({', '.join(ports[:5]) or 'Ứng dụng/OS'})",
            f"{len(kev_hits)} CISA KEV & {len(crit_cves)} CRITICAL CVE — tiêu biểu: {top_v['cve']} trên gói `{top_v['pkg']}` (bản vá: `{top_v['fixed'] or 'kiểm tra vendor'}`)",
            "Nguy cơ thực thi mã từ xa (RCE), leo thang đặc quyền hoặc vượt xác thực trực tiếp trên máy chủ.",
            f"Ưu tiên nâng cấp gói `{top_v['pkg']}` lên `{top_v['fixed'] or 'phiên bản mới nhất'}`, đồng thời siết Firewall/WAF chặn truy cập ngoài vùng cho phép.",
            [n["id"] for n in asset_nodes if n["type"] == "cve"][:4],
        )

    # Storyline C: DFIR / Live Threat Hunting IOCs
    ioc_markers = re.findall(r"(IOC_[A-Z0-9_]+)", live_md)
    if ioc_markers:
        uniq_iocs = sorted(set(ioc_markers))
        add_storyline(
            "CRITICAL",
            "Chuỗi dấu hiệu xâm nhập / Persistence / DFIR IOC trực tiếp trên máy chủ",
            "Host OS / Shell / Webroot / Crontab",
            f"Phát hiện {len(uniq_iocs)} nhóm IOC: {', '.join(uniq_iocs[:6])} trong 00_live_system_audit.md",
            "Có khả năng tồn tại webshell, tiến trình đào coin, tệp thực thi đã xóa đang chạy hoặc lệnh bất thường trong lịch sử shell.",
            "SentinelOne Containment Playbook (Human-in-the-Loop): 1) Chụp ảnh bằng chứng DFIR; 2) Cô lập IP nghi vấn trên UFW/Firewall; 3) Dừng PID độc hại & khóa tài khoản liên quan.",
            ["HOST_ROOT"],
        )

    # Storyline D: Secret Leak + Code Sinks
    if gitleaks or [s for s in semgrep_hits if s["sev"] in ("ERROR", "CRITICAL")]:
        err_sg = [s for s in semgrep_hits if s["sev"] in ("ERROR", "CRITICAL")]
        add_storyline(
            "HIGH" if not gitleaks else "CRITICAL",
            "Chuỗi rủi ro mã nguồn: Lộ bí mật (Secrets) & Điểm chìm Taint SAST",
            "Kho mã nguồn ứng dụng / API",
            f"{len(gitleaks)} Secret bị lộ (Gitleaks) & {len(err_sg)} cảnh báo SAST/Taint mức cao (Semgrep)",
            "Kẻ tấn công có thể dùng trực tiếp credential bị lộ hoặc khai thác điểm chìm đầu vào chưa kiểm soát.",
            "Xoay vòng ngay toàn bộ secret bị lộ, đưa vào biến môi trường/Vault, và chạy AI Agentic Verifier (v14.0) để xác minh & vá điểm chìm mã nguồn.",
            [n["id"] for n in asset_nodes if n["type"] in ("secret", "sast")][:4],
        )

    # Storyline E: Exposed DB / Admin ports
    risky_ports = [p for p in ports if p in ("1433", "3306", "5432", "6379", "27017", "2375", "9200", "5601", "8888", "3389")]
    if risky_ports:
        add_storyline(
            "HIGH",
            "Lộ cổng Cơ sở dữ liệu / Quản trị trực tiếp ra mạng (0.0.0.0)",
            f"Cổng mở công khai: {', '.join(risky_ports)}",
            f"Phát hiện lắng nghe 0.0.0.0 trên cổng {', '.join(risky_ports)} trong 00_live_system_audit.md",
            "Dễ trở thành mục tiêu quét tự động của AI Agent / botnet brute-force hoặc khai thác dịch vụ quản trị.",
            "Bind dịch vụ về 127.0.0.1 hoặc chỉ cho phép IP nội bộ / VPN WireGuard qua UFW/Windows Firewall.",
            [f"PORT_{p}" for p in risky_ports[:4]],
        )

    # Storyline F (v7.5.0): Cross-Layer Passive HAR / Shadow API + SAST / Infra Correlation
    if passive_hits:
        hi_p = [h for h in passive_hits if h.get("severity") in ("CRITICAL", "HIGH")]
        cross_sast = bool(semgrep_hits or gitleaks)
        sev_sl = "CRITICAL" if any(h.get("severity") == "CRITICAL" for h in passive_hits) else ("HIGH" if hi_p else "MEDIUM")
        title_sl = (
            "Chuỗi rủi ro liên tầng (Mã nguồn SAST → API Thực tế HAR → Hạ tầng)"
            if cross_sast
            else "Rò rỉ dữ liệu / Shadow API / Phiên yếu phát hiện qua Passive HAR/Log Auditor"
        )
        top_p = hi_p[0] if hi_p else passive_hits[0]
        anchors = [n["id"] for n in asset_nodes if n["type"] == "passive_api"][:3]
        if cross_sast:
            anchors += [n["id"] for n in asset_nodes if n["type"] in ("sast", "secret")][:2]
        add_storyline(
            sev_sl,
            title_sl,
            f"HTTP Traffic / API thực tế ({top_p.get('endpoint', target_name)})",
            f"{len(passive_hits)} phát hiện thụ động ({len(hi_p)} CRIT/HIGH) trong 07f_passive_har_audit.json — tiêu biểu: [{top_p.get('rule_id')}] {top_p.get('title')}",
            "Lộ PII/Token/Stack Trace hoặc Shadow API trên lưu lượng thật có thể bị lợi dụng để chiếm phiên hoặc khai thác lỗ hổng logic mà WAF bỏ qua.",
            "Áp dụng Virtual Patch tại Nginx/WAF (bổ sung HttpOnly/Secure/SameSite, khóa CORS, ẩn Stack Trace), cập nhật OpenAPI spec và vá đồng bộ ở mã nguồn.",
            anchors or ["HOST_ROOT"],
        )

    # Storyline G (v7.7.0): ARTEX Dynamic Verified + 4-Layer Chain
    if artex_hits:
        hi_ax = [h for h in artex_hits if h.get("severity") in ("CRITICAL", "HIGH")]
        top_a = hi_ax[0] if hi_ax else artex_hits[0]
        anchors = [n["id"] for n in asset_nodes if n["type"] == "artex_verified"][:3]
        anchors += [n["id"] for n in asset_nodes if n["type"] in ("sast", "passive_api", "edge_infra")][:2]
        add_storyline(
            "CRITICAL" if any(h.get("severity") == "CRITICAL" for h in artex_hits) else "HIGH",
            "Chuỗi 4 tầng đã Xác minh Động bởi ARTEX ([ARTEX-VERIFIED])",
            f"Xác minh thực tế trên {top_a.get('target', target_name)}",
            f"{len(artex_hits)} phát hiện [ARTEX-VERIFIED] trong 07h_artex_verified_findings.json — tiêu biểu: {top_a.get('title')}",
            "Lỗ hổng đã được xác minh trực tiếp trong sandbox ARTEX, có khả năng khai thác thực tế cao và cần ưu tiên vá P0.",
            top_a.get("remediation") or "Áp dụng bản vá ngay lập tức, bật Virtual Patch trên WAF và chạy kiểm thử xác nhận lại qua ARTEX.",
            anchors or ["HOST_ROOT"],
        )

    # Storyline H (v7.7.0): Edge CVE / Ransomware Readiness / Redis / MSSQL
    if edge_hits:
        hi_ed = [h for h in edge_hits if h.get("severity") in ("CRITICAL", "HIGH")]
        top_e = hi_ed[0] if hi_ed else edge_hits[0]
        add_storyline(
            "CRITICAL" if any(h.get("severity") == "CRITICAL" for h in edge_hits) else "HIGH",
            "Rủi ro Hạ tầng Biên, Cơ sở dữ liệu & Sẵn sàng Chống Ransomware (Nginx/IIS/Redis/MSSQL/VSS)",
            f"Hạ tầng máy chủ {target_name}",
            f"{len(edge_hits)} phát hiện trong 07i_edge_infra_audit.json — tiêu biểu: [{top_e.get('rule_id')}] {top_e.get('title')}",
            "Nguy cơ lây lan Ransomware qua SMB/VSS, RCE qua Redis/MSSQL xp_cmdshell hoặc lỗi dịch vụ biên Nginx/IIS.",
            top_e.get("remediation") or "Siết Firewall, bật requirepass/ACL Redis, tắt xp_cmdshell MSSQL, khóa quyền SMB Everyone và cập nhật bản vá OS/Nginx.",
            [n["id"] for n in asset_nodes if n["type"] == "edge_infra"][:4] or ["HOST_ROOT"],
        )

    # 4. Build Mermaid Dual-Graph Markdown
    mermaid_lines = ["flowchart LR"]
    mermaid_lines.append(f'    HOST_ROOT["Target: {_esc_mermaid(target_name, 36)}"]')
    for n in asset_nodes[1:18]:
        mermaid_lines.append(f'    {n["id"]}["{_esc_mermaid(n["label"], 42)}"]')
    for e in asset_edges[:18]:
        mermaid_lines.append(f'    {e["from"]} -->|{e["rel"]}| {e["to"]}')
    for sl in storylines:
        sid = sl["storyline_id"].replace("-", "_")
        mermaid_lines.append(f'    {sid}["{sl["storyline_id"]} [{sl["severity"]}]: {_esc_mermaid(sl["title"], 38)}"]')
        anchors = sl["asset_anchors"] or ["HOST_ROOT"]
        for anc in anchors[:3]:
            mermaid_lines.append(f'    {anc} -.->|STORYLINE| {sid}')

    md_parts = [
        f"# 🕸️ SentinelOne Storyline™ + ARTEX Dual-Graph — `{target_name}`",
        f"- **Thời điểm dựng đồ thị:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"- **Thống kê Đồ thị Tài sản (Asset Graph):** `{len(asset_nodes)}` nút | `{len(asset_edges)}` liên kết",
        f"- **Chuỗi Nhân quả (Storylines):** `{len(storylines)}` chuỗi rủi ro được liên kết từ bằng chứng thực tế",
        "",
        "## 1. Sơ đồ Liên kết Dual-Graph (Asset Graph ↔ Storyline Graph)",
        "```mermaid",
        *mermaid_lines,
        "```",
        "",
        "## 2. Chi tiết từng Storyline & Playbook Cô lập (Human-in-the-Loop)",
    ]
    if not storylines:
        md_parts.append("- ✅ Không phát hiện chuỗi tấn công nghiêm trọng nào kết nối từ bộ dữ liệu quét hiện tại.")
    else:
        for sl in storylines:
            md_parts.extend([
                f"### `{sl['storyline_id']}` — [{sl['severity']}] {sl['title']}",
                f"- **Điểm xâm nhập / Bề mặt:** {sl['entry_vector']}",
                f"- **Bằng chứng xác thực (Evidence Receipt):** {sl['evidence_receipt']}",
                f"- **Phạm vi ảnh hưởng (Blast Radius):** {sl['blast_radius']}",
                f"- **Playbook Cô lập & Khắc phục (Cần Admin duyệt):** {sl['containment_playbook']}",
                "",
            ])

    result = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "target": target_name,
        "folder": folder.name,
        "asset_graph": {"nodes": asset_nodes, "edges": asset_edges},
        "storylines": storylines,
        "mermaid": "\n".join(mermaid_lines),
    }

    (folder / "09_storyline_graph.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    (folder / "09_storyline_dual_graph.md").write_text("\n".join(md_parts), encoding="utf-8")
    return result


def main():
    ap = argparse.ArgumentParser(description="Build SentinelOne Storyline + ARTEX Dual-Graph for a report folder")
    ap.add_argument("--folder", required=True, help="Path to audit report folder")
    args = ap.parse_args()
    res = build_storyline_dual_graph(Path(args.folder))
    print(f"[Storyline-Graph] Built for {res['target']}: {len(res['asset_graph']['nodes'])} asset nodes, {len(res['storylines'])} storylines.")


if __name__ == "__main__":
    main()

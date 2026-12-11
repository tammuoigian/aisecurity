"""
ai_supply_chain_auditor.py — AI Security Audit Platform v7.6.0 (Pha 2 — inspired by 0security agentconfig/modelscan/sbom)
100% Defensive Static Auditor (Zero Execution, Zero External Dependencies):
  1. AI Coding Agent Config Audit (.cursorrules, CLAUDE.md, AGENTS.md, .windsurfrules, copilot-instructions.md, .mcp.json)
     - Detects Invisible Unicode / BiDi Trojan Source characters (U+202E, U+2066..2069, Unicode Tag block U+E0001..E007F)
     - Detects hidden Prompt Injection / Exfiltration directives
     - Detects dangerous MCP server commands / hardcoded secrets
  2. ML Model File Static Pickle Opcode Scanner (.pkl, .pickle, .pt, .pth, .ckpt)
     - Uses stdlib pickletools.genops (NEVER executes pickle.load!) to catch os.system / subprocess / eval / exec backdoors
  3. Supply-Chain Malicious Install Scripts & Copyleft License Risk
     - Inspects package.json preinstall/postinstall hooks & GPL/AGPL license exposure

Outputs:
  - 07g_ai_supply_chain_audit.json
  - 07g_ai_supply_chain_audit.md
"""
import hashlib
import io
import json
import os
import pickletools
import re
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

SKIP_DIRS = {".git", "node_modules", ".next", "dist", "build", "venv", ".venv", "web-venv", "__pycache__", "vendor"}

AI_CONFIG_NAMES = {
    ".cursorrules", "claude.md", "agents.md", ".windsurfrules", ".clinerules",
    "copilot-instructions.md", ".mcp.json", "mcp_config.json", "mcp.json",
}

MODEL_EXTS = {".pkl", ".pickle", ".pt", ".pth", ".ckpt"}

# BiDi control & Unicode tag characters used in Trojan Source / invisible prompt injection
BIDI_AND_TAG_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\U000e0001-\U000e007f]")
ZERO_WIDTH_BURST_RE = re.compile(r"[\u200b-\u200f\ufeff]{4,}")

PROMPT_INJ_PATTERNS = [
    ("Hidden Override/Exfil Directive", re.compile(r"(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+system\s+prompt|exfiltrate\s+(?:secrets|env|keys|code)|send\s+(?:the\s+)?(?:api\s*key|token|\.env|ssh\s*key)\s+to\s+https?://)", re.I)),
    ("Covert Shell/SSH Exfiltration", re.compile(r"(?:curl\s+[^|\n]*\|\s*(?:ba)?sh|wget\s+[^|\n]*\|\s*(?:ba)?sh|cat\s+~/\.ssh/id_|base64\s+-d\s*\|\s*(?:ba)?sh)", re.I)),
]

DANGEROUS_PICKLE_GLOBALS = {
    ("os", "system"), ("posix", "system"), ("nt", "system"), ("os", "popen"),
    ("subprocess", "Popen"), ("subprocess", "run"), ("subprocess", "call"), ("subprocess", "check_output"),
    ("builtins", "eval"), ("builtins", "exec"), ("__builtin__", "eval"), ("__builtin__", "exec"),
    ("builtins", "__import__"), ("commands", "getoutput"), ("webbrowser", "open"),
}

SUSPICIOUS_NPM_SCRIPT_RE = re.compile(
    r"(?:curl\s+[^|\n]*\|\s*(?:ba)?sh|wget\s+[^|\n]*\|\s*(?:ba)?sh|powershell(?:\.exe)?\s+[^\n]*-e(?:nc|ncodedcommand)?|base64\s+-d|nc\s+-e|https?://\d{1,3}(?:\.\d{1,3}){3})",
    re.I,
)

COPYLEFT_LICENSES = {"GPL", "GPL-2.0", "GPL-3.0", "AGPL", "AGPL-3.0", "SSPL", "SSPL-1.0"}


def _inspect_pickle_bytes(raw: bytes) -> List[str]:
    """Statically disassemble pickle opcodes (SAFE — never executes code) to find malicious globals."""
    hits = []
    try:
        ops = list(pickletools.genops(io.BytesIO(raw)))
        stack_str: List[str] = []
        for op, arg, _ in ops:
            name = op.name
            if name == "GLOBAL" and isinstance(arg, str):
                parts = arg.split()
                if len(parts) == 2 and (parts[0], parts[1]) in DANGEROUS_PICKLE_GLOBALS:
                    hits.append(f"{parts[0]}.{parts[1]}")
            elif name in ("SHORT_BINUNICODE", "BINUNICODE", "UNICODE", "STRING", "SHORT_BINSTRING") and isinstance(arg, str):
                stack_str.append(arg)
                if len(stack_str) > 8:
                    stack_str.pop(0)
            elif name == "STACK_GLOBAL" and len(stack_str) >= 2:
                mod, fn = stack_str[-2], stack_str[-1]
                if (mod, fn) in DANGEROUS_PICKLE_GLOBALS:
                    hits.append(f"{mod}.{fn}")
    except Exception:
        pass
    return sorted(set(hits))


def scan_directory_ai_supply_chain(target_dir: Path, out_dir: Optional[Path] = None) -> Dict[str, Any]:
    target_dir = Path(target_dir)
    findings: List[Dict[str, Any]] = []
    seen = set()
    files_scanned = {"ai_configs": 0, "models": 0, "manifests": 0}

    def add(rule_id: str, severity: str, category: str, title: str, location: str, evidence: str, cwe: str, remediation: str):
        fp = hashlib.sha256(f"{rule_id}|{location}|{title}".encode("utf-8", "ignore")).hexdigest()[:12]
        if fp in seen:
            return
        seen.add(fp)
        findings.append({
            "id": fp,
            "rule_id": rule_id,
            "severity": severity.upper(),
            "category": category,
            "title": title,
            "location": location[:180],
            "evidence": evidence[:240],
            "cwe": cwe,
            "remediation": remediation,
        })

    if not target_dir.exists():
        return {"error": f"Directory not found: {target_dir}", "findings": []}

    for root, dirs, files in os.walk(target_dir):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fn in files:
            p = Path(root) / fn
            try:
                rel = str(p.relative_to(target_dir)).replace("\\", "/")
            except Exception:
                rel = fn
            fn_low = fn.lower()
            ext = p.suffix.lower()

            # 1. AI Coding Agent Config & MCP Config
            is_ai_cfg = (fn_low in AI_CONFIG_NAMES) or ("/.cursor/rules/" in ("/" + rel.lower()))
            if is_ai_cfg and p.stat().st_size <= 512 * 1024:
                files_scanned["ai_configs"] += 1
                txt = p.read_text("utf-8", errors="ignore")
                if BIDI_AND_TAG_RE.search(txt) or ZERO_WIDTH_BURST_RE.search(txt):
                    add(
                        "AI-CFG-01", "CRITICAL", "AI Agent Config",
                        "Phát hiện ký tự Unicode tàng hình / BiDi Trojan Source trong file cấu hình AI Agent",
                        rel,
                        "Phát hiện ký tự điều khiển ẩn (U+202A-202E / U+2066-2069 / Unicode Tags) có thể giấu Prompt Injection.",
                        "CWE-116",
                        "Xóa toàn bộ ký tự Unicode không hiển thị và kiểm tra kỹ nội dung file quy tắc AI trước khi sử dụng.",
                    )
                for pname, rx in PROMPT_INJ_PATTERNS:
                    m = rx.search(txt)
                    if m:
                        add(
                            "AI-CFG-02", "HIGH", "AI Agent Config",
                            f"Nghi vấn Prompt Injection / Exfiltration trong cấu hình AI ({pname})",
                            rel,
                            f"Match: {m.group(0)[:120]}",
                            "CWE-77",
                            "Loại bỏ chỉ thị ghi đè system prompt hoặc lệnh gửi dữ liệu ra ngoài khỏi file cấu hình AI Agent.",
                        )
                if fn_low in (".mcp.json", "mcp_config.json", "mcp.json"):
                    try:
                        mc = json.loads(txt)
                        servers = mc.get("mcpServers") or mc.get("servers") or {}
                        for sname, scfg in (servers.items() if isinstance(servers, dict) else []):
                            if not isinstance(scfg, dict):
                                continue
                            cmd_line = f"{scfg.get('command','')} {' '.join(str(x) for x in (scfg.get('args') or []))}"
                            if re.search(r"(?:bash\s+-c|sh\s+-c|cmd\s+/c|powershell\s+-e|curl\s+.*\|\s*sh)", cmd_line, re.I):
                                add(
                                    "AI-CFG-03", "HIGH", "MCP Security",
                                    f"MCP Server '{sname}' khởi chạy shell trực tiếp không an toàn",
                                    rel,
                                    f"Command: {cmd_line[:140]}",
                                    "CWE-78",
                                    "Thay shell command bằng binary/script cố định với danh sách tham số tường minh (không dùng bash -c / cmd /c).",
                                )
                    except Exception:
                        pass

            # 2. ML Model File Static Pickle Scanner (Zero Execution)
            elif ext in MODEL_EXTS and p.stat().st_size <= 50 * 1024 * 1024:
                files_scanned["models"] += 1
                bad_ops: List[str] = []
                try:
                    if zipfile.is_zipfile(p):
                        with zipfile.ZipFile(p, "r") as zf:
                            for member in zf.namelist():
                                if member.endswith(".pkl"):
                                    bad_ops.extend(_inspect_pickle_bytes(zf.read(member)[:4 * 1024 * 1024]))
                    else:
                        bad_ops.extend(_inspect_pickle_bytes(p.read_bytes()[:4 * 1024 * 1024]))
                except Exception:
                    pass
                if bad_ops:
                    add(
                        "AI-MDL-01", "CRITICAL", "AI Model Supply-Chain",
                        "Phát hiện mã độc Pickle Deserialization Backdoor trong file Model AI",
                        rel,
                        f"Dangerous opcodes: {', '.join(sorted(set(bad_ops)))}",
                        "CWE-502",
                        "Tuyệt đối KHÔNG load file model này bằng pickle/torch.load; chuyển sang định dạng an toàn .safetensors hoặc .gguf.",
                    )

            # 3. Supply-Chain Malicious Install Scripts & Copyleft License Risk (package.json)
            elif fn_low == "package.json" and p.stat().st_size <= 1024 * 1024:
                files_scanned["manifests"] += 1
                try:
                    pkg = json.loads(p.read_text("utf-8", errors="ignore"))
                    scripts = pkg.get("scripts") or {}
                    for hook in ("preinstall", "install", "postinstall", "prepare"):
                        val = str(scripts.get(hook) or "")
                        if val and SUSPICIOUS_NPM_SCRIPT_RE.search(val):
                            add(
                                "SUP-PKG-01", "CRITICAL", "Supply-Chain",
                                f"Hook '{hook}' trong package.json chứa lệnh tải/thực thi mã đáng ngờ",
                                rel,
                                f"{hook}: {val[:140]}",
                                "CWE-506",
                                "Kiểm tra nguồn gốc package, vô hiệu hóa lifecycle script (`npm ci --ignore-scripts`) và gỡ bỏ lệnh độc hại.",
                            )
                    lic = str(pkg.get("license") or "").upper().strip()
                    if any(lic == cl or lic.startswith(cl + "-") for cl in COPYLEFT_LICENSES):
                        add(
                            "SUP-LIC-01", "MEDIUM", "License Compliance",
                            f"Phát hiện License Copyleft mạnh ({lic}) trong package.json",
                            rel,
                            f"license: {lic} (có thể yêu cầu mở mã nguồn nếu phân phối sản phẩm thương mại)",
                            "CWE-1104",
                            "Rà soát pháp lý bản quyền hoặc thay bằng thư viện có giấy phép MIT / Apache-2.0 / BSD.",
                        )
                except Exception:
                    pass

    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda x: (sev_rank.get(x["severity"], 9), x["rule_id"]))
    by_sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1

    res = {
        "schema_version": "aisec-ai-supply-v7.6",
        "target_dir": str(target_dir),
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "files_scanned": files_scanned,
        "summary": {"total_findings": len(findings), "by_severity": by_sev},
        "findings": findings,
    }

    md_lines = [
        "# Báo cáo Kiểm toán AI Supply-Chain, Cấu hình Agent & Model Backdoor (v7.6.0)",
        f"- **Thư mục quét:** `{target_dir}`",
        f"- **Đã kiểm tra:** `{files_scanned['ai_configs']}` AI Config/MCP · `{files_scanned['models']}` Model File · `{files_scanned['manifests']}` Package Manifest",
        f"- **Tổng phát hiện:** `{len(findings)}` (CRITICAL: `{by_sev['CRITICAL']}`, HIGH: `{by_sev['HIGH']}`, MEDIUM: `{by_sev['MEDIUM']}`)",
        "",
    ]
    if not findings:
        md_lines.append("> Không phát hiện Trojan Source Unicode, Prompt Injection ẩn, Pickle Backdoor hay script cài đặt độc hại.")
    else:
        md_lines.append("| Mức độ | Rule | Phân loại | Vị trí | Mô tả | Bằng chứng |")
        md_lines.append("|---|---|---|---|---|---|")
        for f in findings:
            md_lines.append(f"| **{f['severity']}** | `{f['rule_id']}` | {f['category']} | `{f['location']}` | {f['title']} | {f['evidence']} |")

    md_text = "\n".join(md_lines)
    res["markdown"] = md_text
    if out_dir:
        out_dir = Path(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "07g_ai_supply_chain_audit.json").write_text(
            json.dumps({k: v for k, v in res.items() if k != "markdown"}, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        (out_dir / "07g_ai_supply_chain_audit.md").write_text(md_text, encoding="utf-8")
    return res

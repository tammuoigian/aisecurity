"""
cbom_pqc_auditor.py — AI Security Audit Platform v7.6.0 (Pha 2 — inspired by 0security foxguard CBOM/PQC)
Cryptographic Bill of Materials (CycloneDX CBOM) & Post-Quantum Cryptography (PQC) Readiness Auditor.

Statically inventories cryptographic algorithms across source code and infrastructure configs
(Nginx, IIS, Docker, Python, JS/TS, .NET, Go, Java, PHP), classifies each primitive as:
  - BROKEN (MD5, SHA-1, DES/3DES, RC4, AES-ECB, SSLv3, TLS 1.0/1.1, RSA-1024)
  - QUANTUM_VULNERABLE (RSA-2048, ECDSA, ECDH, DSA — vulnerable to Harvest-Now-Decrypt-Later)
  - QUANTUM_SAFE (AES-256-GCM, ChaCha20-Poly1305, SHA-256/384/512, TLS 1.3, ML-KEM, ML-DSA)

Outputs:
  - 08c_cbom_pqc.json (CycloneDX-style CBOM + PQC Score 0-100 + findings)
  - 08c_cbom_pqc.md
"""
import hashlib
import json
import os
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

SKIP_DIRS = {".git", "node_modules", ".next", "dist", "build", "venv", ".venv", "web-venv", "__pycache__", "vendor", "testdata"}
SCAN_EXTS = {".py", ".js", ".ts", ".tsx", ".cs", ".go", ".java", ".php", ".rb", ".conf", ".yml", ".yaml", ".xml", ".config", ".json", ".env"}

CRYPTO_RULES = [
    # (rule_id, algo_name, status, severity, cwe, regex, remediation)
    ("CBOM-01", "MD5", "BROKEN", "HIGH", "CWE-328", re.compile(r"\b(?:hashlib\.md5|MD5\.Create|createHash\(['\"]md5['\"]\)|md5\.New\(|MessageDigest\.getInstance\(['\"]MD5['\"]\))", re.I), "Thay MD5 bằng SHA-256/SHA-384 (hoặc Argon2id/PBKDF2/bcrypt cho mật khẩu)."),
    ("CBOM-02", "SHA-1", "BROKEN", "HIGH", "CWE-328", re.compile(r"\b(?:hashlib\.sha1|SHA1\.Create|createHash\(['\"]sha1['\"]\)|sha1\.New\(|MessageDigest\.getInstance\(['\"]SHA-?1['\"]\))", re.I), "Thay SHA-1 bằng SHA-256 hoặc SHA-384."),
    ("CBOM-03", "DES/3DES", "BROKEN", "CRITICAL", "CWE-327", re.compile(r"\b(?:DESCryptoServiceProvider|TripleDES|DESede|createCipheriv\(['\"]des|Cipher\.getInstance\(['\"]DES)", re.I), "Loại bỏ hoàn toàn DES/3DES; chuyển sang AES-256-GCM."),
    ("CBOM-04", "RC4", "BROKEN", "CRITICAL", "CWE-327", re.compile(r"\b(?:ARC4|RC4|createCipheriv\(['\"]rc4)", re.I), "Loại bỏ RC4; sử dụng AES-256-GCM hoặc ChaCha20-Poly1305."),
    ("CBOM-05", "AES-ECB", "BROKEN", "HIGH", "CWE-327", re.compile(r"\b(?:AES/ECB|CipherMode\.ECB|MODE_ECB|aes-\d+-ecb)\b", re.I), "Không dùng chế độ ECB (lộ mẫu dữ liệu); chuyển sang AES-256-GCM (AEAD)."),
    ("CBOM-06", "TLSv1.0/1.1/SSLv3", "BROKEN", "HIGH", "CWE-326", re.compile(r"\b(?:TLSv1(?:\.0|\.1)?(?!\.\d)|SSLv3|SecurityProtocolType\.Tls(?:11)?\b)", re.I), "Tắt SSLv3/TLS 1.0/1.1; chỉ cho phép TLSv1.2 và TLSv1.3."),
    ("CBOM-07", "RSA-1024", "BROKEN", "CRITICAL", "CWE-326", re.compile(r"\b(?:rsa\.GenerateKey\([^,]+,\s*1024\)|key_size\s*=\s*1024|RSACryptoServiceProvider\(\s*1024\s*\))", re.I), "Khóa RSA 1024-bit đã mất an toàn; nâng lên tối thiểu RSA-3072 / Ed25519 hoặc chuẩn PQC ML-KEM."),
    ("CBOM-08", "RSA-2048 (Quantum-Vulnerable)", "QUANTUM_VULNERABLE", "LOW", "CWE-326", re.compile(r"\b(?:rsa\.GenerateKey\([^,]+,\s*2048\)|key_size\s*=\s*2048|RSACryptoServiceProvider\(\s*2048\s*\)|modulusLength:\s*2048)", re.I), "Lên lộ trình chuyển đổi sang mật mã lai PQC (X25519MLKEM768 / ML-DSA) cho dữ liệu lưu trữ dài hạn."),
    ("CBOM-09", "AES-256-GCM", "QUANTUM_SAFE", "INFO", "", re.compile(r"\b(?:aes-256-gcm|AESGCM|AES/GCM/NoPadding)\b", re.I), ""),
    ("CBOM-10", "SHA-256/384/512", "QUANTUM_SAFE", "INFO", "", re.compile(r"\b(?:sha256|sha384|sha512|SHA256\.Create|hashlib\.sha(?:256|384|512))\b", re.I), ""),
    ("CBOM-11", "TLSv1.3", "QUANTUM_SAFE", "INFO", "", re.compile(r"\bTLSv1\.3\b", re.I), ""),
    ("CBOM-12", "NIST-PQC (ML-KEM/ML-DSA)", "QUANTUM_SAFE", "INFO", "", re.compile(r"\b(?:ML-KEM|ML-DSA|X25519MLKEM768|Kyber|Dilithium)\b", re.I), ""),
]


def scan_directory_cbom_pqc(target_dir: Path, out_dir: Optional[Path] = None) -> Dict[str, Any]:
    target_dir = Path(target_dir)
    if not target_dir.exists():
        return {"error": f"Directory not found: {target_dir}", "findings": []}

    assets: Dict[str, Dict[str, Any]] = {}
    findings: List[Dict[str, Any]] = []
    seen = set()
    files_checked = 0

    for root, dirs, files in os.walk(target_dir):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fn in files:
            p = Path(root) / fn
            if p.suffix.lower() not in SCAN_EXTS or p.stat().st_size > 1024 * 1024:
                continue
            files_checked += 1
            try:
                rel = str(p.relative_to(target_dir)).replace("\\", "/")
            except Exception:
                rel = fn
            txt = p.read_text("utf-8", errors="ignore")
            for rid, algo, status, sev, cwe, rx, rem in CRYPTO_RULES:
                m = rx.search(txt)
                if not m:
                    continue
                line_no = txt[:m.start()].count("\n") + 1
                entry = assets.setdefault(algo, {"algorithm": algo, "pqc_status": status, "occurrences": 0, "locations": []})
                entry["occurrences"] += 1
                if len(entry["locations"]) < 10:
                    entry["locations"].append(f"{rel}:{line_no}")
                if status in ("BROKEN", "QUANTUM_VULNERABLE"):
                    fp = hashlib.sha256(f"{rid}|{rel}|{line_no}".encode("utf-8")).hexdigest()[:12]
                    if fp not in seen:
                        seen.add(fp)
                        findings.append({
                            "id": fp,
                            "rule_id": rid,
                            "severity": sev,
                            "pqc_status": status,
                            "title": f"Thuật toán mật mã {algo} ({status})",
                            "location": f"{rel}:{line_no}",
                            "line": line_no,
                            "evidence": m.group(0)[:100],
                            "cwe": cwe,
                            "remediation": rem,
                        })

    broken_cnt = sum(1 for a in assets.values() if a["pqc_status"] == "BROKEN")
    qv_cnt = sum(1 for a in assets.values() if a["pqc_status"] == "QUANTUM_VULNERABLE")
    qs_cnt = sum(1 for a in assets.values() if a["pqc_status"] == "QUANTUM_SAFE")

    score = max(0, min(100, 100 - broken_cnt * 20 - qv_cnt * 8 + min(10, qs_cnt * 3)))
    grade = "A" if score >= 90 else ("B" if score >= 75 else ("C" if score >= 60 else ("D" if score >= 40 else "F")))

    cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "schema_version": "aisec-cbom-pqc-v7.6",
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "target_dir": str(target_dir),
        "files_checked": files_checked,
        "pqc_readiness": {
            "score": score,
            "grade": grade,
            "broken_algorithms": broken_cnt,
            "quantum_vulnerable": qv_cnt,
            "quantum_safe": qs_cnt,
        },
        "crypto_inventory": sorted(assets.values(), key=lambda x: (0 if x["pqc_status"] == "BROKEN" else (1 if x["pqc_status"] == "QUANTUM_VULNERABLE" else 2), x["algorithm"])),
        "findings": findings[:150],
    }

    md_lines = [
        f"# Kiểm kê Mật mã (CycloneDX CBOM) & Sẵn sàng Hậu lượng tử PQC — Điểm `{score}/100` (Hạng `{grade}`)",
        f"- **Thư mục quét:** `{target_dir}` | **Tệp đã kiểm tra:** `{files_checked}`",
        f"- **Thuật toán yếu/gãy (`BROKEN`):** `{broken_cnt}` | **Nhạy cảm lượng tử (`QUANTUM_VULNERABLE`):** `{qv_cnt}` | **An toàn lượng tử (`QUANTUM_SAFE`):** `{qs_cnt}`",
        "",
        "## Danh mục Thuật toán Mật mã Phát hiện",
    ]
    if not cbom["crypto_inventory"]:
        md_lines.append("> Không phát hiện khai báo thuật toán mật mã tường minh trong các tệp đã quét.")
    else:
        md_lines.append("| Thuật toán | Trạng thái PQC | Số lần xuất hiện | Vị trí tiêu biểu |")
        md_lines.append("|---|---|---:|---|")
        for a in cbom["crypto_inventory"]:
            md_lines.append(f"| `{a['algorithm']}` | **{a['pqc_status']}** | {a['occurrences']} | `{', '.join(a['locations'][:3])}` |")

    md_text = "\n".join(md_lines)
    cbom["markdown"] = md_text
    if out_dir:
        out_dir = Path(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "08c_cbom_pqc.json").write_text(
            json.dumps({k: v for k, v in cbom.items() if k != "markdown"}, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        (out_dir / "08c_cbom_pqc.md").write_text(md_text, encoding="utf-8")
    return cbom

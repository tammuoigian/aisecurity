"""
calibration_suite.py — AI Security Audit Platform v6.5
Safe Built-in Self-Test Calibration Suite (Zero-FP & True-Positive QA Labs)

Runs in an isolated temporary directory with synthetic fixtures (zero real exploitation)
to verify that YARA, TLS Cross-Chain, Email SPF/DMARC, and ARTEX Guardrails maintain
100% True Positive detection and 0% False Positives after every upgrade.
"""
import json
import tempfile
from datetime import datetime
from pathlib import Path

import agentic_verifier as av
import osint_recon as osint
import yara_hunter as yh


def run_calibration_suite() -> dict:
    checks = []

    def rec(cid, name, passed, detail):
        checks.append({"id": cid, "name": name, "status": "PASS" if passed else "FAIL", "detail": detail})

    # 1. YARA True Positive + Zero-FP calibration
    with tempfile.TemporaryDirectory(prefix="aisec_cal_") as td:
        p = Path(td)
        (p / "bad_shell.php").write_text("<?php eval(base64_decode($_POST['x'])); ?>", encoding="utf-8")
        (p / "bad_iis.aspx").write_text("<%@ Page Language='C#' %><% var p=new ProcessStartInfo('cmd.exe','/c '+Request['q']); %>", encoding="utf-8")
        (p / "clean_app.php").write_text("<?php echo htmlspecialchars($user['name'], ENT_QUOTES, 'UTF-8'); ?>", encoding="utf-8")
        yres = yh.scan_directory_yara(p)
        hit_files = {f["file"] for f in yres["findings"]}
        tp_ok = ("bad_shell.php" in hit_files) and ("bad_iis.aspx" in hit_files)
        fp_ok = ("clean_app.php" not in hit_files)
        rec("CAL-YARA-01", "YARA Webshell True-Positive & Zero-FP", tp_ok and fp_ok,
            f"Detected={sorted(hit_files)} (Expect: bad_shell.php + bad_iis.aspx, 0 FP on clean_app.php)")

    # 2. TLS Cross-Chain Android Compatibility calibration
    chain_2cert = [
        {"subject": "CN=*.example.com", "issuer": "CN=GlobalSign GCC R46 AlphaSSL CA 2025"},
        {"subject": "CN=GlobalSign GCC R46 AlphaSSL CA 2025", "issuer": "CN=GlobalSign Root R46"},
    ]
    chain_3cert = chain_2cert + [
        {"subject": "CN=GlobalSign Root R46", "issuer": "OU=GlobalSign Root CA - R3, O=GlobalSign, CN=GlobalSign"},
    ]
    r2 = osint.evaluate_tls_cross_chain(chain_2cert)
    r3 = osint.evaluate_tls_cross_chain(chain_3cert)
    rec("CAL-TLS-02", "TLS Cross-Chain Android Check (2-cert FAIL vs 3-cert PASS)",
        r2["status"] == "FAIL" and r3["status"] == "PASS",
        f"2-cert={r2['status']} | 3-cert={r3['status']}")

    # 3. Email SPF/DMARC Hygiene calibration
    m_bad = osint.evaluate_email_security([], [], [])
    m_good = osint.evaluate_email_security(["v=spf1 mx -all"], ["v=DMARC1; p=reject;"], ["mail exchanger = mx1"])
    rec("CAL-MAIL-03", "Email Security SPF/DMARC Evaluator",
        m_bad[0]["status"] == "FAIL" and m_bad[1]["status"] == "FAIL" and m_good[0]["status"] == "PASS" and m_good[1]["status"] == "PASS",
        f"Missing={[c['status'] for c in m_bad[:2]]} | Hardened={[c['status'] for c in m_good[:2]]}")

    # 4. ARTEX Guardrail Allowlist / Deny-Wins calibration
    blocked = 0
    for t, a in [("shell_exec", "id"), ("read_code_context", "../etc/shadow"), ("read_code_context", "server.key"), ("read_code_context", "sqlmap -u x")]:
        try:
            av.check_guardrail(t, a)
        except av.GuardrailViolation:
            blocked += 1
    allow_ok = av.check_guardrail("read_code_context", "src/controller/auth.js:42")
    rec("CAL-GUARD-04", "ARTEX Autonomy-with-Brakes Guardrails",
        blocked == 4 and allow_ok,
        f"Blocked={blocked}/4 disallowed calls | ReadOnlyAllowed={allow_ok}")

    passed = sum(1 for c in checks if c["status"] == "PASS")
    return {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "passed": passed,
        "total": len(checks),
        "all_pass": passed == len(checks),
        "checks": checks,
    }


if __name__ == "__main__":
    print(json.dumps(run_calibration_suite(), indent=2, ensure_ascii=False))

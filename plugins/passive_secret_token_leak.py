"""ACEFOODS Plugin: Secret Scanning — Cloud Keys, Private Keys & Bot Tokens (AST-Sandboxed)."""
import re

SECRET_PATTERNS = [
    ("AWS_ACCESS_KEY", "CRITICAL", r"AKIA[0-9A-Z]{16}"),
    ("PRIVATE_KEY_BLOCK", "CRITICAL", r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    ("TELEGRAM_BOT_TOKEN", "CRITICAL", r"\b[0-9]{8,10}:AA[A-Za-z0-9_-]{32,}\b"),
    ("AZURE_CONN_STRING", "CRITICAL", r"DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey="),
    ("GITHUB_PAT", "CRITICAL", r"ghp_[A-Za-z0-9]{36}"),
]


def check_flow(flow: dict) -> list:
    findings = []
    body = str(flow.get("resp_body") or "")
    for name, sev, pat in SECRET_PATTERNS:
        m = re.search(pat, body)
        if m:
            snippet = m.group(0)[:10] + "...[REDACTED]"
            findings.append({
                "rule_id": "ACE-SECRET-" + name,
                "severity": sev,
                "asvs_chapter": "V6",
                "control_id": "V6.4",
                "title": "Phát hiện khóa bí mật lộ trong phản hồi HTTP: " + name,
                "evidence": "Match: " + snippet,
                "remediation": "Thu hồi và tạo lại khóa bí mật ngay; đưa secret vào biến môi trường hoặc Vault thay vì hardcode.",
            })
    return findings

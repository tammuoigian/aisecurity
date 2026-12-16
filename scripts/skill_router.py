"""
skill_router.py — AI Security Audit Platform v7.12.0
On-Demand Progressive Defensive Skill Router (inspired by modular SKILL.md progressive loading).
Zero execution: inspects directory fingerprints or target hints and selects ONLY the top 1-3
relevant defensive audit skills (`audit_skills/*.md`), saving 60-80% LLM context tokens on 8GB VRAM.
"""
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

SKILL_FINGERPRINTS: Dict[str, Dict[str, Any]] = {
    "nginx-modsec-waf": {
        "title": "Nginx, ModSecurity OWASP CRS & CrowdSec Edge Hardening",
        "files": ["nginx.conf", "modsecurity.conf", "00-global-security.conf", "crowdsec"],
        "keywords": ["nginx", "proxyha", "haproxy2", "modsecurity", "crowdsec", "waf", "reverse proxy", "labyrinth"],
    },
    "erp-iis-dotnet": {
        "title": "ERP .NET / ASP.NET / IIS & MSSQL Defensive Audit",
        "files": [".csproj", ".sln", "web.config", "appsettings.json", "program.cs"],
        "keywords": ["iis", "dotnet", "aspnet", "erp", "c#", "nemesiis", "iisbleed", "mssql"],
    },
    "docker-container-hardening": {
        "title": "Docker, Compose & Container Runtime CIS Hardening",
        "files": ["dockerfile", "docker-compose.yml", "docker-compose.yaml", ".dockerignore"],
        "keywords": ["docker", "container", "compose", "docker.sock", "privileged"],
    },
    "linux-cis-ssh-kernel": {
        "title": "Linux Server CIS Benchmark, SSH, UFW & Kernel Patch Hygiene",
        "files": ["sshd_config", "00_live_system_audit.md", "sysctl.conf", "ufw"],
        "keywords": ["ubuntu", "linux", "ssh", "sshd", "kernel", "cis", "ufw", "systemd", "vpn-monitor"],
    },
    "redis-mssql-postgres-hardening": {
        "title": "Database Security (Redis, MS SQL Server, PostgreSQL, MongoDB)",
        "files": ["redis.conf", "postgresql.conf", "pg_hba.conf", "mongod.conf"],
        "keywords": ["redis", "mssql", "sql server", "postgres", "mongodb", "database", "6379", "1433"],
    },
    "owasp-api-top10": {
        "title": "OWASP API Security Top 10 & OpenAPI/REST Review",
        "files": ["openapi.json", "openapi.yaml", "swagger.json", "app.py", "main.py"],
        "keywords": ["api", "rest", "graphql", "openapi", "swagger", "fastapi", "jwt", "idor", "bola"],
    },
    "owasp-llm-mcp": {
        "title": "OWASP LLM Top 10, Promptfoo/garak & MCP Agent Supply-Chain",
        "files": [".cursorrules", "claude.md", ".mcp.json", "mcp.json"],
        "keywords": ["llm", "ollama", "garak", "promptfoo", "mcp", "rag", "agent", "prompt injection", "pickle"],
    },
    "windows-smb-ad-posture": {
        "title": "Read-Only Windows SMB Signing, LDAP/LDAPS & PingCastle AD Hygiene",
        "files": ["ad_hc_", "16_smb_ad_posture_audit.md", "pingcastle"],
        "keywords": ["smb", "smbv1", "ldap", "ldaps", "active directory", "pingcastle", "ntlm", "rdp", "3389", "445"],
    },
    "tls-pqc-cryptography": {
        "title": "TLS Cross-Chain, Cipher Hygiene & Post-Quantum Cryptography (CBOM/PQC)",
        "files": ["07c_osint_domain_tls_hygiene.md", "cbom", "fullchain.pem"],
        "keywords": ["tls", "ssl", "cipher", "certificate", "hsts", "pqc", "cbom", "quantum"],
    },
    "ransomware-dfir-triage": {
        "title": "Ransomware Readiness & Velociraptor Go VQL DFIR Triage",
        "files": ["14_velociraptor_dfir_hunt.md", "dfir", "yara"],
        "keywords": ["ransomware", "velociraptor", "vql", "dfir", "vss", "yara", "rootkit", "persistence"],
    },
    "truenas-smb-zfs": {
        "title": "TrueNAS / NAS SMB Share & ZFS Snapshot Immutable Backup Audit",
        "files": ["smb4.conf", "zfs"],
        "keywords": ["truenas", "zfs", "nas", "snapshot", "immutable"],
    },
    "nodejs-nextjs-react-sec": {
        "title": "Node.js, Next.js & React Frontend/SSR Security & Supply-Chain",
        "files": ["package.json", "next.config.js", "next.config.mjs", "next.config.ts", "tsconfig.json"],
        "keywords": ["node", "nextjs", "react", "npm", "typescript", "xss", "csrf", "postinstall"],
    },
}


def auto_route_skills(
    skills_dir: Path,
    target_path: Optional[Path] = None,
    hint_text: str = "",
    max_skills: int = 3,
) -> Dict[str, Any]:
    """Score all defensive skills against directory file names and/or hint text, returning only top-N."""
    scores: Dict[str, int] = {k: 0 for k in SKILL_FINGERPRINTS}
    reasons: Dict[str, List[str]] = {k: [] for k in SKILL_FINGERPRINTS}

    hint_low = (hint_text or "").lower()
    for sid, spec in SKILL_FINGERPRINTS.items():
        for kw in spec["keywords"]:
            if kw in hint_low:
                scores[sid] += 3
                reasons[sid].append(f"keyword:{kw}")

    scanned_files = 0
    if target_path and target_path.exists():
        for p in target_path.rglob("*"):
            if scanned_files >= 800:
                break
            if not p.is_file():
                continue
            rel_low = str(p.relative_to(target_path)).lower().replace("\\", "/")
            if "/.git/" in rel_low or "node_modules/" in rel_low:
                continue
            scanned_files += 1
            name_low = p.name.lower()
            for sid, spec in SKILL_FINGERPRINTS.items():
                for fp in spec["files"]:
                    if fp in name_low or fp in rel_low:
                        scores[sid] += 5
                        if f"file:{fp}" not in reasons[sid]:
                            reasons[sid].append(f"file:{fp}")

    ranked = sorted(
        [(sid, sc) for sid, sc in scores.items() if sc > 0],
        key=lambda x: x[1],
        reverse=True,
    )
    selected_ids = [sid for sid, _ in ranked[:max_skills]]
    if not selected_ids:
        selected_ids = ["owasp-api-top10", "linux-cis-ssh-kernel"][:max_skills]

    available_files = {p.stem: p for p in skills_dir.glob("*.md")} if skills_dir.exists() else {}
    selected = []
    for sid in selected_ids:
        selected.append({
            "id": sid,
            "title": SKILL_FINGERPRINTS.get(sid, {}).get("title", sid),
            "score": scores.get(sid, 0),
            "reasons": reasons.get(sid, [])[:5],
            "file_exists": sid in available_files,
        })

    return {
        "ok": True,
        "scanned_files": scanned_files,
        "total_catalog_skills": len(SKILL_FINGERPRINTS),
        "selected_skills": selected,
        "selected_ids": selected_ids,
        "token_savings_note": f"Progressive Loading: chỉ nạp {len(selected_ids)}/{len(SKILL_FINGERPRINTS)} skill liên quan (~tiết kiệm {round((1 - len(selected_ids)/len(SKILL_FINGERPRINTS))*100)}% context token).",
    }

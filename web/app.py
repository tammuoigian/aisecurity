import hashlib
import hmac
import io
import json
import os
import re
import secrets
import shutil
import subprocess
import tarfile
import threading
import time
import urllib.request
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Optional

import markdown
import paramiko
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse, RedirectResponse
import sys as _sys
LAB_ROOT = Path(os.environ.get("AISEC_LAB_ROOT", r"F:\ERP-Audit-Lab"))
if not LAB_ROOT.exists():
    LAB_ROOT = Path(__file__).resolve().parent.parent
_sys.path.insert(0, str(LAB_ROOT / "scripts"))
import report_exporter
import enterprise_intel
import storyline_graph
import agentic_verifier
import purple_ai_hunter
import osint_recon
import yara_hunter
import dfir_timeline
import calibration_suite
import asyncio
import mail_security_audit
import roe_att_store
import evidence_parser
import passive_har_auditor
import opplan_orchestrator
import plugin_store
import evidence_signer
import ai_supply_chain_auditor
import cbom_pqc_auditor
import ollama_vram
import artex_bridge
import edge_cve_auditor
import subnet_lan_auditor
import llm_security_auditor
import velociraptor_bridge
import threat_intel_misp
import ir_case_manager
import smb_ad_posture_auditor
import ai_labyrinth
import stele_memory
import skill_router
import web_xray_auditor
import defensive_patch_generator
import skillspector_bridge
import tameng_soc_engine
import tinyasr_bridge
import netalert_lan_inventory
import remote_gpu_switcher
import noc_monitor_v8
import gpu_router_v8
import secops_agents_v8
import purple_orchestrator
from itsdangerous import BadSignature, URLSafeTimedSerializer

WEB_DIR = LAB_ROOT / "web"
KEYS_DIR = WEB_DIR / "keys"
TARGETS_DIR = LAB_ROOT / "targets"
REPORTS_ROOT = LAB_ROOT / "reports"
AUDIT_SKILLS_DIR = LAB_ROOT / "audit_skills"
PLUGINS_DIR = LAB_ROOT / "plugins"
DB_PATH = WEB_DIR / "aisec_v75.db"
PROJECTS_FILE = WEB_DIR / "projects.json"
SECRETS_FILE = WEB_DIR / "project_secrets.json"
AUTH_FILE = WEB_DIR / "auth.json"
SCOPE_FILE = WEB_DIR / "scope.json"
NOTIF_FILE = WEB_DIR / "notifications.json"
SCHEDULES_FILE = WEB_DIR / "schedules.json"
JOBS_DIR = WEB_DIR / "jobs"
for _d in (KEYS_DIR, TARGETS_DIR, JOBS_DIR, REPORTS_ROOT, AUDIT_SKILLS_DIR, PLUGINS_DIR):
    _d.mkdir(parents=True, exist_ok=True)
roe_att_store.init_db(DB_PATH)
threat_intel_misp.init_ioc_db(DB_PATH)
ir_case_manager.init_ir_db(DB_PATH)
stele_memory.init_stele_db(DB_PATH)
netalert_lan_inventory.init_lan_inventory_db(DB_PATH)
MISP_CFG_FILE = WEB_DIR / "misp_config.json"
GPU_CFG_FILE = WEB_DIR / "gpu_provider.json"

KEY_PRIV = KEYS_DIR / "ace_audit_ed25519"
KEY_PUB = KEYS_DIR / "ace_audit_ed25519.pub"
def _resolve_ollama_url() -> str:
    env_u = (os.environ.get("OLLAMA_URL") or "").strip()
    if env_u:
        return env_u.rstrip("/")
    try:
        loc = (gpu_router_v8.load_gpu_config().get("local_url") or "").strip()
        if loc:
            return loc.rstrip("/")
    except Exception:
        pass
    return "http://10.7.0.19:11434" if os.name != "nt" else "http://127.0.0.1:11434"

OLLAMA_URL = _resolve_ollama_url()
WIN_PY = _sys.executable

ALL_STACKS = [
    "owasp", "api", "golang", "python", "react", "typescript", "sqlite", "windows-app", "powershell",
    "nodejs", "nextjs", "dotnet", "mssql", "postgresql", "mysql", "mongodb", "nginx", "haproxy", "ubuntu", "docker", "mcp", "wordpress"
]

def ensure_ssh_key():
    if not KEY_PRIV.exists():
        subprocess.run(
            ["ssh-keygen", "-t", "ed25519", "-N", "", "-C", "ai-security-audit@local", "-f", str(KEY_PRIV)],
            check=True, capture_output=True
        )
    return KEY_PUB.read_text(encoding="utf-8").strip()

PUB_KEY_STR = ensure_ssh_key()

def load_auth():
    if not AUTH_FILE.exists():
        salt = secrets.token_hex(16)
        default_pw = os.environ.get("AISEC_ADMIN_PASS", "ChangeMe!2026")
        dk = hashlib.pbkdf2_hmac("sha256", default_pw.encode("utf-8"), bytes.fromhex(salt), 120000).hex()
        AUTH_FILE.write_text(json.dumps({
            "username": "admin",
            "salt": salt,
            "password_hash": dk,
            "session_secret": secrets.token_hex(32),
            "collector_token": secrets.token_hex(20),
            "mcp_api_key": "aisec_" + secrets.token_hex(24),
        }, indent=2), encoding="utf-8")
    cfg = json.loads(AUTH_FILE.read_text(encoding="utf-8"))
    changed = False
    if "collector_token" not in cfg:
        cfg["collector_token"] = secrets.token_hex(20)
        changed = True
    if "mcp_api_key" not in cfg:
        cfg["mcp_api_key"] = "aisec_" + secrets.token_hex(24)
        changed = True
    if changed:
        AUTH_FILE.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    return cfg

AUTH_CFG = load_auth()
SERIALIZER = URLSafeTimedSerializer(AUTH_CFG["session_secret"])

def verify_password(username: str, password: str) -> bool:
    if username != AUTH_CFG["username"]:
        return False
    salt = bytes.fromhex(AUTH_CFG["salt"])
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120000).hex()
    return hmac.compare_digest(dk, AUTH_CFG["password_hash"])

def get_current_user(request: Request) -> Optional[str]:
    tok = request.cookies.get("ace_audit_session")
    if not tok:
        return None
    try:
        return SERIALIZER.loads(tok, max_age=86400 * 7).get("u")
    except BadSignature:
        return None

def require_auth(request: Request):
    api_key = (request.headers.get("X-API-Key") or "").strip()
    if api_key and AUTH_CFG.get("mcp_api_key") and hmac.compare_digest(api_key, AUTH_CFG["mcp_api_key"]):
        return "mcp-client"
    u = get_current_user(request)
    if not u:
        raise HTTPException(status_code=401, detail="Unauthorized")
    return u

def enforce_roe_guard(target: str, mode: str, actor: str, action: str):
    """Mandatory RoE Policy Gate check for both Web UI and MCP clients (v7.5.0)."""
    try:
        return roe_att_store.enforce_roe_policy(
            db_path=DB_PATH,
            target=target,
            mode=mode,
            actor=actor,
            action=action,
            legacy_scope_file=SCOPE_FILE,
        )
    except roe_att_store.RoEViolation as ex:
        raise HTTPException(status_code=403, detail=ex.reason)

def verify_collector_token(token: str):
    if not token or not hmac.compare_digest(token, AUTH_CFG["collector_token"]):
        raise HTTPException(status_code=403, detail="Invalid collector token")

def load_secrets():
    return json.loads(SECRETS_FILE.read_text(encoding="utf-8")) if SECRETS_FILE.exists() else {}

def save_secrets(data):
    SECRETS_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")

def load_projects():
    if not PROJECTS_FILE.exists():
        default = [{
            "id": "default-local-repo",
            "name": "Default Local Repository",
            "mode": "local",
            "path": str(LAB_ROOT / "repo"),
            "stacks": ["owasp", "api", "dotnet", "mssql", "nginx", "ubuntu"],
            "created": datetime.now().strftime("%Y-%m-%d %H:%M"),
        }]
        PROJECTS_FILE.write_text(json.dumps(default, indent=2, ensure_ascii=False), encoding="utf-8")
        return default
    projs = json.loads(PROJECTS_FILE.read_text(encoding="utf-8"))
    for p in projs:
        p.setdefault("mode", "local")
    return projs

def save_projects(projs):
    PROJECTS_FILE.write_text(json.dumps(projs, indent=2, ensure_ascii=False), encoding="utf-8")


def win_to_wsl(win_path: str) -> str:
    p = win_path.replace("\\", "/")
    m = re.match(r"^([A-Za-z]):/(.*)$", p)
    return f"/mnt/{m.group(1).lower()}/{m.group(2)}" if m else p

def _shell_path(p) -> str:
    s = str(p)
    return win_to_wsl(s) if os.name == "nt" else s.replace("\\", "/")

def _shell_cmd(bash_cmd: str) -> list:
    return ["wsl", "-u", "root", "bash", "-c", bash_cmd] if os.name == "nt" else ["bash", "-lc", bash_cmd]

def _build_sast_bash(src_dir, rep_dir, include_live_md: bool = True) -> str:
    s_src = _shell_path(src_dir)
    s_rep = _shell_path(rep_dir)
    s_lab = _shell_path(LAB_ROOT)
    live_part = (
        f"([ -f '{s_src}/live_system_audit.md' ] && cp '{s_src}/live_system_audit.md' '{s_rep}/00_live_system_audit.md' || true) && "
        if include_live_md else ""
    )
    return (
        f"mkdir -p '{s_rep}' && "
        f"{live_part}"
        f"echo '[1/3] Gitleaks Secret Scan...' && "
        f"(if command -v gitleaks >/dev/null 2>&1; then "
        f"gitleaks detect --config '{s_lab}/rules/gitleaks_allowlist.toml' --source '{s_src}' --no-git --report-format json --report-path '{s_rep}/01_gitleaks_secrets.json' --exit-code 0 || true; "
        f"else printf '[]\\n' > '{s_rep}/01_gitleaks_secrets.json'; fi); "
        f"echo '[2/3] Trivy SCA & OS CVE + SBOM...' && "
        f"(if command -v trivy >/dev/null 2>&1 && [ -f '{s_lab}/scripts/trivy_fast_stage.sh' ]; then "
        f"bash '{s_lab}/scripts/trivy_fast_stage.sh' '{s_src}' '{s_rep}'; "
        f"else printf '{{\"Results\":[]}}\\n' > '{s_rep}/02_trivy_sca.json'; fi); "
        f"echo '[3/3] Semgrep SAST + Taint + OWASP LLM/MCP...' && "
        f"(if command -v semgrep >/dev/null 2>&1; then "
        f"semgrep scan --jobs 4 --timeout 300 --exclude '*/out/*' --exclude '*/_next/*' --exclude '*/chunks/*' --exclude '*.min.js' --exclude '*/testdata/*' --config '{s_lab}/rules' --json --output '{s_rep}/03_semgrep_sast.json' '{s_src}' || true; "
        f"else echo '  -> Semgrep binary not installed on host (skipped cleanly; passive/AI rules still active)' && printf '{{\"results\":[]}}\\n' > '{s_rep}/03_semgrep_sast.json'; fi); "
        f"echo 'SCAN COMPLETE -> {s_rep}'"
    )

def load_pkey_any(key_file: str):
    for cls in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey):
        try:
            return cls.from_private_key_file(key_file)
        except Exception:
            continue
    raise ValueError("Unsupported private key format")

JOBS_HISTORY_FILE = JOBS_DIR / "jobs_history.json"
JOB_PROCS = {}

def load_jobs_store():
    data = {}
    try:
        import jobs_state_store
        data = jobs_state_store.load_all_jobs_and_reap()
    except Exception:
        data = {}
    if JOBS_HISTORY_FILE.exists():
        try:
            jdata = json.loads(JOBS_HISTORY_FILE.read_text(encoding="utf-8"))
            changed = False
            for jid, j in jdata.items():
                if j.get("status") == "RUNNING":
                    j["status"] = "INTERRUPTED"
                    j["finished"] = j.get("finished") or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    changed = True
                if jid not in data:
                    data[jid] = j
                    try:
                        import jobs_state_store
                        jobs_state_store.upsert_job(j)
                    except Exception:
                        pass
            if changed:
                JOBS_HISTORY_FILE.write_text(json.dumps(jdata, indent=2, ensure_ascii=False), encoding="utf-8")
        except Exception:
            pass
    return data

def save_jobs_store(jid: str = ""):
    try:
        import jobs_state_store
        if jid and jid in JOBS:
            jobs_state_store.upsert_job(JOBS[jid])
        else:
            for item in JOBS.values():
                jobs_state_store.upsert_job(item)
    except Exception:
        pass
    try:
        JOBS_HISTORY_FILE.write_text(json.dumps(JOBS, indent=2, ensure_ascii=False), encoding="utf-8")
    except Exception:
        pass

JOBS = load_jobs_store()

def start_job(title: str, steps: list, start_from: int = 0, report_tag: str = ""):
    jid = datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
    log_path = JOBS_DIR / f"{jid}.log"
    now_ts = time.time()
    total_steps = max(1, len(steps))
    start_from = max(0, min(start_from, len(steps) - 1)) if steps else 0
    JOBS[jid] = {
        "id": jid, "title": title, "status": "RUNNING",
        "started": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "started_ts": now_ts, "finished": "", "finished_ts": None,
        "progress": max(5, int((start_from / total_steps) * 95)),
        "step_label": steps[start_from][0] if steps else "",
        "total_steps": total_steps, "completed_steps": start_from,
        "log_file": str(log_path), "rc": None, "steps": steps,
    }
    save_jobs_store()
    def runner():
        rc = 0
        with open(log_path, "w", encoding="utf-8", errors="replace") as lf:
            lf.write(f"[{datetime.now().strftime('%H:%M:%S')}] START: {title}\n")
            lf.flush()
            try:
                for idx, (step_name, cmd_list) in enumerate(steps):
                    if idx < start_from:
                        lf.write(f"\n>>> [RESUME-SKIP] Bước {idx+1}/{total_steps} đã hoàn thành trước đó: {step_name}\n")
                        lf.flush()
                        continue
                    base = int((idx / total_steps) * 95)
                    span = max(5, int((1 / total_steps) * 95))
                    JOBS[jid]["step_label"] = f"Bước {idx+1}/{total_steps}: {step_name}"
                    JOBS[jid]["progress"] = min(97, max(JOBS[jid].get("progress", 5), base + 3))
                    lf.write(f"\n>>> {step_name}\n")
                    lf.flush()
                    if JOBS[jid].get("stop_requested"):
                        rc = -1
                        break
                    proc = subprocess.Popen(
                        cmd_list, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                        text=True, encoding="utf-8", errors="replace"
                    )
                    JOB_PROCS[jid] = proc
                    for line in proc.stdout:
                        lf.write(line)
                        lf.flush()
                        m = re.search(r"\[(\d+)/(\d+)\]", line)
                        if m:
                            si, sn = int(m.group(1)), max(1, int(m.group(2)))
                            sub_p = base + int(((si - 0.35) / sn) * span)
                            JOBS[jid]["progress"] = min(98, max(JOBS[jid]["progress"], sub_p))
                        elif "AI-Auditor" in line or "Playbook" in line or "Critic" in line:
                            JOBS[jid]["progress"] = min(base + span - 2, JOBS[jid]["progress"] + 3)
                    rc = proc.wait()
                    if rc != 0:
                        lf.write(f"\n[STOPPED] Step '{step_name}' exited with code {rc}\n")
                        break
                    JOBS[jid]["completed_steps"] = idx + 1
                    JOBS[jid]["progress"] = min(98, base + span)
                    save_jobs_store()
                JOBS[jid]["rc"] = rc
                JOBS[jid]["status"] = "COMPLETED" if rc == 0 else "FAILED"
                if rc == 0:
                    JOBS[jid]["progress"] = 100
                    JOBS[jid]["step_label"] = "Hoàn tất"
                lf.write(f"\n[{datetime.now().strftime('%H:%M:%S')}] FINAL EXIT CODE: {rc}\n")
            except Exception as ex:
                JOBS[jid]["status"] = "FAILED"
                lf.write(f"\nERROR: {ex}\n")
            JOBS[jid]["finished"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            JOBS[jid]["finished_ts"] = time.time()
            save_jobs_store()
            # Auto-release 100% Ollama VRAM immediately after any AI job ends (v7.6.1)
            if any("AI" in sn or "Ollama" in sn or "Patch-Diff" in sn for sn, _ in steps):
                try:
                    ollama_vram.unload_all_loaded_models(OLLAMA_URL)
                except Exception:
                    pass
            if rc == 0 and report_tag:
                notify_scan_complete(title, report_tag)
    threading.Thread(target=runner, daemon=True).start()
    return jid



def load_notif():
    if NOTIF_FILE.exists():
        try: return json.loads(NOTIF_FILE.read_text(encoding="utf-8"))
        except Exception: pass
    return {"enabled": False, "bot_token": "", "chat_id": ""}

def send_telegram_msg(text: str, cfg: dict = None) -> tuple:
    cfg = cfg or load_notif()
    tok, cid = (cfg.get("bot_token") or "").strip(), (cfg.get("chat_id") or "").strip()
    if not tok or not cid:
        return False, "Chưa cấu hình Telegram Bot Token hoặc Chat ID"
    try:
        payload = json.dumps({"chat_id": cid, "text": text[:3900], "parse_mode": "HTML", "disable_web_page_preview": True}).encode("utf-8")
        req = urllib.request.Request(f"https://api.telegram.org/bot{tok}/sendMessage", data=payload, headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=12) as resp:
            return resp.status == 200, "OK"
    except Exception as ex:
        return False, str(ex)

def notify_scan_complete(title: str, report_tag: str):
    cfg = load_notif()
    if not cfg.get("enabled"):
        return
    rep_dir = REPORTS_ROOT / report_tag
    if not rep_dir.exists():
        return
    try:
        d = report_exporter._gather_report_data(rep_dir)
        cis = d["cis"]
        dt = d["delta"]
        aps = d["attack_paths"]
        kev = d["kpi"].get("kev_count", 0)
        crit = d["kpi"].get("sast_critical", 0)
        sec = d["kpi"].get("secrets_total", 0)
        should_alert = (
            (dt.get("has_prev") and dt.get("new_count", 0) > 0)
            or kev > 0 or crit > 0 or sec > 0 or len(aps) > 0
            or (cis.get("available") and (cis.get("score") or 100) < 80)
        )
        if not should_alert:
            return
        cis_s = f"{cis['score']}/100 ({cis['grade']})" if cis.get("available") else "N/A"
        dt_s = f"+{dt['new_count']} mới / -{dt['fixed_count']} đã vá" if dt.get("has_prev") else "Đợt đầu"
        msg = (
            f"<b>[AI Security Audit v14.0] Cảnh báo Kiểm toán</b>\n"
            f"• Tác vụ: <code>{title}</code>\n"
            f"• Báo cáo: <code>{report_tag}</code>\n"
            f"• Điểm CIS: <b>{cis_s}</b> | Wiz Attack Paths: <b>{len(aps)}</b>\n"
            f"• SAST Critical: <b>{crit}</b> | Secrets: <b>{sec}</b> | CISA KEV: <b>{kev}</b>\n"
            f"• Biến động (Delta): <b>{dt_s}</b>"
        )
        send_telegram_msg(msg, cfg)
    except Exception:
        pass

def load_schedules():
    if SCHEDULES_FILE.exists():
        try: return json.loads(SCHEDULES_FILE.read_text(encoding="utf-8"))
        except Exception: pass
    return []

def save_schedules(items):
    SCHEDULES_FILE.write_text(json.dumps(items, indent=2, ensure_ascii=False), encoding="utf-8")

def _build_scan_steps_for_project(proj: dict, mode: str, audit_model: str = "qwen3-vl:8b", critic_model: str = "deepseek-r1:14b"):
    pid = proj["id"]
    tag = f"{datetime.now().strftime('%Y-%m-%d_%H%M')}_{pid}"
    rep_dir = REPORTS_ROOT / tag
    steps = []
    if proj.get("mode") == "ssh":
        secs = load_secrets().get(pid, {})
        cfg_file = JOBS_DIR / f"sync_{pid}_{secrets.token_hex(3)}.json"
        key_path = secs.get("custom_key_path", str(KEY_PRIV)) if proj.get("ssh_auth") == "custom_key" else str(KEY_PRIV)
        cfg_data = {
            "os_type": proj.get("os_type", "linux"), "ssh_host": proj["ssh_host"],
            "ssh_port": proj.get("ssh_port", 22), "ssh_user": proj["ssh_user"],
            "ssh_auth": proj.get("ssh_auth", "key"), "key_path": key_path,
            "ssh_password": secs.get("ssh_password", ""), "remote_paths": proj.get("remote_paths", ""),
            "local_path": proj["path"],
        }
        cfg_file.write_text(json.dumps(cfg_data), encoding="utf-8")
        steps.append((f"Agentless SSH Sync ({proj['ssh_user']}@{proj['ssh_host']})", [WIN_PY, str(LAB_ROOT / "scripts" / "agentless_collector.py"), "--config-json", str(cfg_file)]))
    bash_sast = _build_sast_bash(proj["path"], rep_dir, include_live_md=True)
    steps.append(("SAST + Secret + SCA + OS CVE", _shell_cmd(bash_sast)))
    if mode == "full":
        steps.append(("AI Deep Audit (17 Playbooks + 7-Q Gate)", [WIN_PY, str(LAB_ROOT / "scripts" / "ai_auditor.py"), "--mode", "full", "--repo", proj["path"], "--reports", str(rep_dir), "--audit-model", audit_model, "--critic-model", critic_model]))
    return tag, steps

def _scheduler_loop():
    while True:
        time.sleep(60)
        try:
            now = datetime.now()
            hhmm = now.strftime("%H:%M")
            today = now.strftime("%Y-%m-%d")
            wday = now.weekday()  # 0=Mon .. 6=Sun
            scheds = load_schedules()
            changed = False
            projs = {p["id"]: p for p in load_projects()}
            for sc in scheds:
                if not sc.get("enabled"):
                    continue
                if sc.get("time") != hhmm or sc.get("last_run") == today:
                    continue
                freq = (sc.get("freq") or "weekly").lower()
                if freq == "tue_sat" and wday not in (1, 5):
                    continue
                elif freq == "custom" and wday not in (sc.get("weekdays") or [1, 5]):
                    continue
                elif freq == "weekly" and int(sc.get("weekday", 6)) != wday:
                    continue
                if sc.get("mode") == "subnet" or sc.get("project_id") == "lan-subnet-10-7-0-0-24":
                    cidr = sc.get("cidr") or "10.7.0.0/24"
                    tag = f"{now.strftime('%Y-%m-%d_%H%M')}_lan_{re.sub(r'[^0-9a-zA-Z]+', '_', cidr)}"
                    out_d = REPORTS_ROOT / tag
                    base_f = WEB_DIR / f"lan_baseline_{re.sub(r'[^0-9a-zA-Z]+', '_', cidr)}.json"
                    def _run_lan(_cidr=cidr, _out=out_d, _bf=base_f, _tag=tag):
                        res = subnet_lan_auditor.run_subnet_audit(_cidr, _out, _bf)
                        evidence_signer.sign_report_folder(_out, KEYS_DIR, signer="aisec-v14.0:scheduler")
                        sm = res["summary"]
                        msg = (
                            f"<b>[AI Security Audit v14.0 — Lịch 23h T3/T7]</b>\n"
                            f"🌐 Dải mạng: <code>{_cidr}</code>\n"
                            f"• Máy hoạt động: <b>{sm['hosts_alive']}</b> | Tổng cổng mở: <b>{sm['total_open_ports']}</b>\n"
                            f"• Biến động (Drift): <b>+{sm['new_hosts_count']} máy mới</b>, <b>+{sm['new_ports_count']} cổng mới mở</b>\n"
                            f"• Cổng nhạy cảm (DB/Redis/SMB/RDP): <b>{sm['risky_exposures_count']}</b> | TLS sắp hết hạn: <b>{sm['tls_expiring_count']}</b>\n"
                            f"• Chữ ký số: <b>Ed25519 VERIFIED</b> | Thư mục: <code>{_tag}</code>"
                        )
                        send_telegram_msg(msg)
                    threading.Thread(target=_run_lan, daemon=True).start()
                    sc["last_run"] = today
                    changed = True
                    continue
                proj = projs.get(sc.get("project_id"))
                if proj:
                    tag, steps = _build_scan_steps_for_project(proj, sc.get("mode", "quick"), sc.get("audit_model", "qwen3-vl:8b"))
                    steps.append(("Edge CVE, Ransomware, Redis & MSSQL Audit", [WIN_PY, str(LAB_ROOT / "scripts" / "edge_cve_auditor.py"), "--dir", str(REPORTS_ROOT / tag)]))
                    start_job(f"[Lịch 23h T3/T7] {proj['name']}", steps, report_tag=tag)
                    sc["last_run"] = today
                    changed = True
            if changed:
                save_schedules(scheds)
        except Exception:
            pass

threading.Thread(target=_scheduler_loop, daemon=True).start()

app = FastAPI(title="AI Security Audit Platform v14.0")

LOGIN_HTML = """<!doctype html>
<html lang="vi"><head><meta charset="utf-8"><title>AI Security Audit</title><link rel="icon" type="image/svg+xml" href="/favicon.svg">
<style>
body{margin:0;background:#0b1120;color:#e2e8f0;font-family:system-ui,-apple-system,sans-serif;display:flex;align-items:center;justify-content:center;height:100vh}
.card{background:#111827;border:1px solid #1f2937;border-radius:12px;padding:32px;width:380px;box-shadow:0 20px 50px rgba(0,0,0,.5)}
h1{font-size:20px;margin:0 0 8px;color:#38bdf8} p{color:#94a3b8;font-size:13px;margin:0 0 20px}
label{display:block;font-size:12px;color:#94a3b8;margin:12px 0 4px}
input{width:100%;box-sizing:border-box;padding:10px 12px;background:#0f172a;border:1px solid #334155;border-radius:8px;color:#f8fafc;font-size:14px}
button{margin-top:20px;width:100%;padding:11px;background:#0284c7;border:none;border-radius:8px;color:#fff;font-weight:600;cursor:pointer;font-size:14px}
.err{color:#f87171;font-size:13px;margin-top:10px}
</style></head><body><div class="card">
<h1>🛡️ ACEFOODS AI Security Audit v14.0</h1>
<p>Zero-Trust · AIDR-Lite v2 · OWASP AIVSS v1.0 · Dual Graph (Port 2810)</p>
<form method="post" action="/login">
<label>Username</label><input name="username" value="admin" required>
<label>Password</label><input name="password" type="password" required autofocus>
<button type="submit">Đăng nhập</button>{ERR}
</form></div></body></html>"""

MAIN_HTML = r"""<!doctype html>
<html lang="vi"><head><meta charset="utf-8"><title>AI Security Audit</title><link rel="icon" type="image/svg+xml" href="/favicon.svg">
<style>
*{box-sizing:border-box}
body{margin:0;background:#0b1120;color:#e2e8f0;font-family:system-ui,-apple-system,sans-serif;font-size:14px}
header{background:#0f172a;border-bottom:1px solid #1e293b;padding:14px 24px;display:flex;align-items:center;justify-content:space-between}
header h1{margin:0;font-size:18px;color:#38bdf8}
.badge{display:inline-block;padding:3px 9px;border-radius:999px;font-size:11px;font-weight:600;background:#1e293b;color:#38bdf8;margin-left:6px}
.badge-ssh{background:#064e3b;color:#34d399} .badge-local{background:#1e3a8a;color:#93c5fd} .badge-push{background:#581c87;color:#d8b4fe}
.nav{display:flex;gap:6px;padding:10px 24px;background:#0f172a;border-bottom:1px solid #1e293b;flex-wrap:wrap}
.nav button{background:#1e293b;color:#cbd5e1;border:1px solid #334155;padding:6px 12px;border-radius:7px;cursor:pointer;font-weight:600;font-size:12.5px;transition:all .15s}
.nav button.active{background:#0284c7;color:#fff;border-color:#0284c7}
.wrap{max-width:1380px;margin:20px auto;padding:0 24px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:16px;margin-bottom:20px}
.card{background:#111827;border:1px solid #1f2937;border-radius:10px;padding:18px;margin-bottom:18px}
.card h2{margin:0 0 12px;font-size:16px;color:#f8fafc}
.kpi{font-size:28px;font-weight:700;color:#38bdf8}
.kpi-lbl{font-size:12px;color:#94a3b8;margin-top:4px}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{padding:10px;border-bottom:1px solid #1f2937;text-align:left;vertical-align:top}
th{color:#94a3b8;font-weight:600}
.btn{padding:6px 11px;border-radius:6px;border:none;cursor:pointer;font-weight:600;font-size:12px;margin:2px 4px 2px 0}
.btn-primary{background:#0284c7;color:#fff} .btn-ai{background:#7c3aed;color:#fff}
.btn-green{background:#059669;color:#fff} .btn-danger{background:#dc2626;color:#fff} .btn-gray{background:#334155;color:#e2e8f0}
input,select,textarea{background:#0f172a;color:#f8fafc;border:1px solid #334155;border-radius:6px;padding:8px 10px;font-size:13px;width:100%}
label{display:block;font-size:12px;color:#94a3b8;margin-bottom:4px}
textarea{font-family:ui-monospace,Consolas,monospace;min-height:110px}
.row{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-bottom:12px}
.row3{display:grid;grid-template-columns:1fr 1fr 1fr;gap:14px;margin-bottom:12px}
.stacks{display:flex;flex-wrap:wrap;gap:8px;margin:8px 0 14px}
.stacks label{background:#1e293b;padding:5px 10px;border-radius:6px;font-size:12px;cursor:pointer;display:flex;align-items:center;gap:5px;color:#e2e8f0;margin:0}
.stacks input{width:auto}
pre{background:#020617;border:1px solid #1e293b;border-radius:8px;padding:14px;overflow:auto;max-height:520px;font-size:12px;line-height:1.5;white-space:pre-wrap}
.md{background:#0f172a;border:1px solid #1e293b;border-radius:8px;padding:20px;line-height:1.65;overflow:auto}
.md h1,.md h2,.md h3{color:#38bdf8} .md code{background:#1e293b;padding:2px 5px;border-radius:4px;font-size:12px}
.st-RUNNING{color:#facc15;font-weight:700} .st-COMPLETED{color:#4ade80;font-weight:700} .st-FAILED{color:#f87171;font-weight:700} .st-INTERRUPTED{color:#fb923c;font-weight:700}
.hidden{display:none}
.keybox{background:#020617;border:1px solid #1e293b;border-radius:8px;padding:10px 12px;font-family:ui-monospace,Consolas,monospace;font-size:12px;word-break:break-all;color:#34d399;margin:6px 0}
.modal-bg{position:fixed;inset:0;background:rgba(2,6,23,.78);display:flex;align-items:center;justify-content:center;z-index:1000;padding:16px}
.modal-bg.hidden{display:none}
.modal-box{background:#111827;border:1px solid #334155;border-radius:12px;padding:22px;width:100%;max-width:780px;max-height:90vh;overflow-y:auto;box-shadow:0 24px 60px rgba(0,0,0,.65)}
.modal-box.sm{max-width:540px}
.modal-hd{display:flex;justify-content:space-between;align-items:center;margin-bottom:14px;border-bottom:1px solid #1e293b;padding-bottom:10px}
.modal-hd h2{margin:0;font-size:16px;color:#38bdf8}
.modal-close{background:none;border:none;color:#94a3b8;font-size:20px;cursor:pointer;padding:2px 8px;border-radius:6px}
.modal-close:hover{background:#1e293b;color:#fff}
.tip-box{background:#0f172a;border:1px solid #1e3a8a;border-radius:8px;padding:10px 14px;font-size:12.5px;color:#cbd5e1;line-height:1.6;margin:10px 0 14px}
.gpu-pill{display:inline-flex;align-items:center;gap:7px;background:#0f172a;border:1px solid #334155;border-radius:999px;padding:5px 12px;font-size:12px;font-weight:600;color:#86efac;margin-right:6px;white-space:nowrap}
.gpu-dot{width:8px;height:8px;border-radius:50%;background:#4ade80;display:inline-block;flex-shrink:0}
.gpu-pill.busy{border-color:#0284c7;color:#fde047}
.gpu-pill.busy .gpu-dot{background:#facc15;box-shadow:0 0 8px #facc15}
.pbar{background:#1e293b;border-radius:999px;height:7px;width:100%;overflow:hidden;margin-top:4px;min-width:90px}
.pbar-fill{height:100%;background:linear-gradient(90deg,#0284c7,#38bdf8);transition:width .35s}
.pbar-fill.done{background:#22c55e}
.pbar-fill.fail{background:#ef4444}
.sev-CRITICAL{background:#7f1d1d;color:#fecaca;padding:2px 7px;border-radius:4px;font-weight:700;font-size:11px;display:inline-block}
.sev-HIGH{background:#7c2d12;color:#fed7aa;padding:2px 7px;border-radius:4px;font-weight:700;font-size:11px;display:inline-block}
.sev-MEDIUM{background:#713f12;color:#fef08a;padding:2px 7px;border-radius:4px;font-weight:700;font-size:11px;display:inline-block}
.sev-LOW{background:#0c4a6e;color:#bae6fd;padding:2px 7px;border-radius:4px;font-weight:700;font-size:11px;display:inline-block;white-space:nowrap}
.sev-CRITICAL,.sev-HIGH,.sev-MEDIUM{white-space:nowrap}
tbody tr:hover{background:rgba(30,41,59,.55)}
.card{box-shadow:0 4px 20px rgba(0,0,0,.22)}
.md a,td a{color:#38bdf8;text-decoration:none} .md a:hover,td a:hover{text-decoration:underline}
/* Notion-Style Contextual Hints & Onboarding (v7.5.1) */
.notion-hint{position:relative;display:flex;gap:12px;align-items:flex-start;background:rgba(15,23,42,.88);border:1px solid #334155;border-left:4px solid #38bdf8;border-radius:10px;padding:12px 14px;margin-bottom:14px;font-size:13px;line-height:1.55;color:#cbd5e1;transition:all .15s ease}
.notion-hint.hint-purple{border-left-color:#a855f7;background:rgba(30,20,54,.65)}
.notion-hint.hint-green{border-left-color:#22c55e;background:rgba(12,38,28,.65)}
.notion-hint.hint-amber{border-left-color:#f59e0b;background:rgba(46,32,12,.62)}
.notion-hint-ico{font-size:20px;line-height:1.2;flex-shrink:0;margin-top:1px}
.notion-hint-body{flex:1;min-width:0}
.notion-hint-head{display:flex;justify-content:space-between;align-items:center;gap:8px;cursor:pointer;user-select:none}
.notion-hint-title{font-weight:700;color:#f8fafc;font-size:13.5px}
.notion-hint-toggle{background:rgba(51,65,85,.6);color:#94a3b8;border:none;border-radius:6px;padding:2px 8px;font-size:11px;cursor:pointer}
.notion-hint-toggle:hover{color:#fff;background:#475569}
.notion-hint-content{margin-top:6px;display:grid;gap:4px}
.notion-hint.collapsed .notion-hint-content{display:none}
.notion-hint-steps{color:#e2e8f0}
.notion-hint-tip{color:#94a3b8;font-size:12.5px}
body.hints-hidden .notion-hint,body.hints-hidden .onboard-card{display:none!important}
.hint-toggle-pill{display:inline-flex;align-items:center;gap:5px;padding:4px 10px;border-radius:999px;font-size:12px;font-weight:600;background:#1e293b;border:1px solid #38bdf8;color:#7dd3fc;cursor:pointer;transition:all .15s}
.hint-toggle-pill.off{border-color:#475569;color:#94a3b8;background:#0f172a}
.hint-tip{position:relative;display:inline-flex;align-items:center;justify-content:center;width:16px;height:16px;margin-left:5px;border-radius:50%;background:#1e293b;border:1px solid #475569;color:#7dd3fc;font-size:10.5px;font-weight:700;cursor:help;vertical-align:middle}
.hint-tip:hover{background:#0284c7;border-color:#38bdf8;color:#fff}
.onboard-card{background:linear-gradient(135deg,rgba(14,116,144,.22),rgba(30,41,59,.92));border:1px solid #0284c7;border-radius:10px;padding:12px 16px;margin-bottom:14px}
.onboard-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:8px;margin-top:8px}
.onboard-step{display:flex;align-items:flex-start;gap:8px;background:rgba(15,23,42,.78);border:1px solid #334155;border-radius:8px;padding:8px 10px;font-size:12.5px;color:#e2e8f0}
.onboard-step.done{border-color:#16a34a;opacity:.75;text-decoration:line-through;color:#86efac}
.onboard-step input{width:auto;margin-top:2px;cursor:pointer}
.role-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:10px;margin:10px 0 14px}
.role-card{background:#0f172a;border:1px solid #334155;border-radius:9px;padding:12px;display:flex;flex-direction:column;justify-content:space-between;gap:8px}
.role-card:hover{border-color:#38bdf8}
/* Notion-Style Floating Hover Hint Popover */
#notionHoverCard{position:fixed;z-index:9999;width:320px;max-width:calc(100vw - 24px);background:rgba(15,23,42,.97);backdrop-filter:blur(10px);border:1px solid #475569;border-top:3px solid #38bdf8;border-radius:10px;padding:11px 13px;box-shadow:0 16px 40px rgba(0,0,0,.62),0 0 0 1px rgba(56,189,248,.12);pointer-events:none;opacity:0;transform:translateY(5px);transition:opacity .13s ease,transform .13s ease;color:#e2e8f0;font-size:12.5px;line-height:1.5}
#notionHoverCard.show{opacity:1;transform:translateY(0)}
#notionHoverCard.tone-purple{border-top-color:#a855f7}
#notionHoverCard.tone-green{border-top-color:#22c55e}
#notionHoverCard.tone-amber{border-top-color:#f59e0b}
#notionHoverCard.tone-red{border-top-color:#ef4444}
.nh-head{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:5px}
.nh-title{display:flex;align-items:center;gap:6px;font-weight:700;color:#f8fafc;font-size:13px}
.nh-tag{font-size:10.5px;font-weight:700;padding:2px 7px;border-radius:999px;background:#1e293b;color:#7dd3fc;border:1px solid #334155;white-space:nowrap}
.nh-desc{color:#cbd5e1;margin-bottom:6px}
.nh-tip{border-top:1px solid #1e293b;padding-top:6px;font-size:11.5px;color:#94a3b8}
.nh-tip b{color:#7dd3fc}
</style></head><body>
<header>
  <div><h1>AI Security Audit v14.0 — Zero-Trust · AIDR-Lite v2 · OWASP AIVSS v1.0 <span class="badge badge-ssh">LAN 10.7.0.0/24 · 8 Prod UP</span><span class="badge" style="background:#0f766e;color:#ccfbf1;margin-left:4px">Dual Graph · Wazuh v5 · CVE EPSS/KEV · 17 Playbooks · 15 Plugins · 50 MCP</span><span class="badge badge-push">AIVSS 13/13</span><span class="badge">Ollama Local 0đ · Auto-VRAM</span></h1></div>
  <div style="display:flex;align-items:center;flex-wrap:wrap;gap:6px"><button id="hintGlobalBtn" type="button" class="hint-toggle-pill" onclick="toggleGlobalHints()" title="Bật hoặc ẩn các khung gợi ý kiểu Notion trên toàn bộ 10 Tab">💡 Gợi ý: BẬT</button><span id="gpuPill" class="gpu-pill" title="Đang đọc thông số GPU..."><span class="gpu-dot"></span><span id="gpuText">GPU...</span></span><button id="unloadVramBtn" type="button" class="hint-toggle-pill" style="border-color:#22c55e;color:#86efac" onclick="unloadVramNow()">🧹 Xả VRAM</button><span id="ollamaBadge" class="badge">Đang kiểm tra Ollama...</span><a href="/logout" style="color:#94a3b8;margin-left:10px;text-decoration:none;font-size:13px">Đăng xuất</a></div>
</header>
<div class="nav">
  <button class="active" onclick="showTab('projects',this)">1. Dự án &amp; Quét</button>
  <button onclick="showTab('sshkey',this)">2. Kết nối &amp; Collector</button>
  <button onclick="showTab('diff',this)">3. So sánh Bản vá</button>
  <button onclick="showTab('jobs',this)">4. Tiến trình &amp; Log</button>
  <button onclick="showTab('katana',this)">5. Bề mặt Web</button>
  <button onclick="showTab('reports',this)">6. Báo cáo &amp; Xuất file</button>
  <button onclick="showTab('att',this)">7. ATT &amp; RoE Gate</button>
  <button onclick="showTab('passive',this)">8. Passive HAR &amp; OPPLAN</button>
  <button onclick="showTab('plugins',this)">9. Plugin Store</button>
  <button onclick="showTab('guide',this)">10. Hướng dẫn</button>
    <button onclick="showTab('noc',this)">11. NOC Monitor</button>
    <button onclick="showTab('purple',this)">12. Purple Team</button>
</div>
<div class="wrap">
  <div id="tab-projects">
    <!-- Quick-Start Onboarding Checklist (5 bước quét lần đầu cho người mới) -->
    <div id="onboardCard" class="onboard-card">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px">
        <div style="font-weight:700;color:#e0f2fe;font-size:14px">🧭 Lộ trình 5 Bước Quét Đầu Tiên Cho Người Mới <span id="onboardProg" class="badge" style="margin-left:6px">0/5 hoàn thành</span></div>
        <button type="button" class="notion-hint-toggle" onclick="hideOnboardCard()">Ẩn khung này</button>
      </div>
      <div class="onboard-grid">
        <label class="onboard-step" id="ob-0"><input type="checkbox" onchange="toggleOnboard(0,this.checked)"><span><b>1. Khóa phạm vi RoE</b> (tùy chọn): vào <a href="#" onclick="jumpToTab('att');return false">Tab 7</a> thêm domain/CIDR công ty.</span></label>
        <label class="onboard-step" id="ob-1"><input type="checkbox" onchange="toggleOnboard(1,this.checked)"><span><b>2. Tạo dự án đầu tiên</b>: bấm <b>+ Tạo dự án mới</b> bên dưới (hoặc dùng <a href="#" onclick="jumpToTab('sshkey');return false">Tab 2 Collector</a>).</span></label>
        <label class="onboard-step" id="ob-2"><input type="checkbox" onchange="toggleOnboard(2,this.checked)"><span><b>3. Chạy Quét nhanh</b> (~30–60s): bấm nút <b>Quét nhanh</b> trên dòng dự án &amp; xem log tại <a href="#" onclick="jumpToTab('jobs');return false">Tab 4</a>.</span></label>
        <label class="onboard-step" id="ob-3"><input type="checkbox" onchange="toggleOnboard(3,this.checked)"><span><b>4. Đọc &amp; Xuất Báo cáo</b>: mở <a href="#" onclick="jumpToTab('reports');return false">Tab 6</a> hỏi <b>Purple AI</b> và xuất <b>PDF / Excel 7 Sheet</b>.</span></label>
        <label class="onboard-step" id="ob-4"><input type="checkbox" onchange="toggleOnboard(4,this.checked)"><span><b>5. Đồng bộ ASVS / Passive</b>: đồng bộ ATT (<a href="#" onclick="jumpToTab('att');return false">Tab 7</a>) hoặc quét HAR 0% tải (<a href="#" onclick="jumpToTab('passive');return false">Tab 8</a>).</span></label>
      </div>
    </div>
    <!-- Notion Callout Hint — Tab 1 -->
    <div class="notion-hint" data-hint-id="tab1">
      <div class="notion-hint-ico">🚀</div>
      <div class="notion-hint-body">
        <div class="notion-hint-head" onclick="toggleHint('tab1')"><span class="notion-hint-title">Bắt đầu quét mã nguồn &amp; máy chủ lần đầu</span><button type="button" class="notion-hint-toggle">Thu gọn ▾</button></div>
        <div class="notion-hint-content">
          <div><b>🎯 Dùng khi nào?</b> Quét lộ mật khẩu (Gitleaks), CVE thư viện/OS (Trivy), lỗi mã nguồn 22 hệ sinh thái (Semgrep) và Kiểm toán AI sâu on-premise.</div>
          <div class="notion-hint-steps"><b>⚡ 3 bước nhanh:</b> 1) Bấm <b>+ Tạo dự án mới</b> (hỗ trợ 1-Line Local Push, Upload ZIP, Git Clone, Agentless SSH) → 2) Bấm <b>Quét nhanh</b> (~30–60s) để kiểm tra sơ bộ → 3) Bấm <b>Kiểm toán AI sâu</b> (chọn <code>qwen3-vl:8b</code> chạy 100% GPU).</div>
          <div class="notion-hint-tip"><b>💡 Mẹo an toàn:</b> Với <b>Agentless SSH</b> <span class="hint-tip" tabindex="0" data-tip="Kết nối SSH chỉ-đọc không cần cài agent lên máy đích; tự gom thông tin OS, Firewall, Docker, Nginx, DB và mã nguồn sạch.">?</span>, hãy <b>để trống ô đường dẫn</b> để tự dò toàn bộ hệ thống.</div>
        </div>
      </div>
    </div>
    <div class="grid">
      <div class="card"><div class="kpi" id="kpiProj">-</div><div class="kpi-lbl">Dự án / Máy chủ đang quản lý</div></div>
      <div class="card"><div class="kpi" id="kpiRep">-</div><div class="kpi-lbl">Bộ báo cáo đã lưu</div></div>
      <div class="card"><div class="kpi">22</div><div class="kpi-lbl">OWASP · API · .NET · MSSQL · Nginx · HAProxy · Ubuntu · PG · MySQL · MongoDB · Docker · MCP · Go · Python · React · TypeScript · SQLite · Win-App · PS1 · Node · Next.js · WordPress</div></div>
      <div class="card"><div class="kpi" id="kpiJobs">0</div><div class="kpi-lbl">Tác vụ đang chạy</div></div>
    </div>
    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:12px">
        <h2 style="margin:0">Danh sách Dự án &amp; Máy chủ (Kiểm toán 1-Click)</h2>
        <button class="btn btn-green" style="padding:8px 14px;font-size:13px" onclick="openCreateProjectModal()">+ Tạo dự án mới</button>
      </div>
      <table><thead><tr><th>Dự án / Chế độ</th><th>Kết nối / Nguồn</th><th>Hệ sinh thái</th><th>Hành động</th></tr></thead><tbody id="projTable"></tbody></table>
    </div>
  </div>

  <!-- Modal Tạo / Sửa Dự án -->
  <div id="projectModal" class="modal-bg hidden" onclick="if(event.target===this)closeProjectModal()">
    <div class="modal-box">
      <div class="modal-hd">
        <h2 id="formTitle">+ Tạo Dự án / Máy chủ mới</h2>
        <button class="modal-close" onclick="closeProjectModal()" title="Đóng">&times;</button>
      </div>
      <input type="hidden" id="editId" value="">
      <div class="row">
        <div><label>Tên dự án / Máy chủ</label><input id="pName" placeholder="VD: My-Server-01"></div>
        <div><label>Chế độ kết nối</label>
          <select id="pMode" onchange="toggleMode()">
            <option value="cli_push">⚡ Quét siêu tốc Thư mục trên Máy tính (1-Dòng PowerShell — 2-3 giây cho Repo lớn)</option>
            <option value="upload">📦 Tải Mã nguồn từ Máy tính (Chọn Thư mục hoặc file .ZIP)</option>
            <option value="git">🔗 Kho Git URL (GitHub / GitLab / Gitea)</option>
            <option value="ssh">Agentless Remote Server (SSH — Tự động quét toàn bộ hệ thống)</option>
            <option value="local">Thư mục có sẵn trên máy chủ Audit (Server Local)</option>
          </select>
        </div>
      </div>

      <div id="box-ssh">
        <div class="row3">
          <div><label>IP / Hostname máy chủ đích</label><input id="sHost" placeholder="VD: 192.168.1.10 hoặc 10.7.0.x"></div>
          <div><label>Cổng SSH</label><input id="sPort" value="22"></div>
          <div><label>Hệ điều hành</label><select id="sOs"><option value="linux">Linux / Ubuntu</option><option value="windows">Windows Server (OpenSSH)</option></select></div>
        </div>
        <div class="row3">
          <div><label>Username SSH</label><input id="sUser" value="ubuntu"></div>
          <div><label>Phương thức xác thực</label>
            <select id="sAuth" onchange="toggleAuth()">
              <option value="key">SSH Key của Audit Lab (ed25519 — Khuyến nghị)</option>
              <option value="custom_key">Dán SSH Private Key sẵn có của bạn</option>
              <option value="password">SSH Password (hỗ trợ cả keyboard-interactive)</option>
            </select>
          </div>
          <div id="box-pass" class="hidden"><label>Mật khẩu SSH / Sudo</label><input id="sPass" type="password" placeholder="Để trống nếu giữ nguyên mật khẩu cũ khi Sửa"></div>
        </div>
        <div id="box-ckey" class="hidden" style="margin-bottom:12px">
          <label>Dán nội dung Private Key (BEGIN OPENSSH/RSA PRIVATE KEY):</label>
          <textarea id="sCustomKey" placeholder="Dán SSH Private Key tại đây..."></textarea>
        </div>
        <div style="margin-bottom:12px">
          <label>Đường dẫn mã nguồn cụ thể (<b>ĐỂ TRỐNG = TỰ ĐỘNG QUÉT TOÀN BỘ HỆ THỐNG</b>: OS + Firewall + Docker + Nginx/DB/MongoDB + Tự dò ứng dụng trong /var/www, /opt, /srv, /home, /root):</label>
          <input id="sPaths" placeholder="Để trống để Auto-Discover toàn hệ thống — hoặc nhập đường dẫn VD: /var/www/app1, /opt/mcp">
        </div>
      </div>

      <div id="box-local" class="hidden" style="margin-bottom:12px">
        <label>Đường dẫn thư mục mã nguồn trên máy chủ Audit</label>
        <input id="pPath" placeholder="VD: F:\ERP-Audit-Lab\repo">
      </div>

      <div id="box-cli-push" class="hidden" style="margin-bottom:12px;background:#0f172a;border:1px solid #22c55e;border-radius:8px;padding:12px">
        <div style="font-size:12.5px;color:#cbd5e1;margin-bottom:8px">
          <b>⚡ Dành cho dự án lớn (&gt; 10,000 file như Go/Python/Node/Wails):</b> PowerShell cắt cành ngay từ cấp thư mục (bỏ qua tức thì <code>node_modules</code>, <code>venv</code>, <code>python_runtime</code>, <code>.git</code>, <code>bin</code>, <code>obj</code>), chỉ nén mã nguồn thật (~1-2 MB) và đẩy lên quét trong <b>2-3 giây</b>!
        </div>
        <div style="margin-bottom:8px">
          <label>Đường dẫn thư mục trên máy tính cá nhân của bạn (để sinh sẵn lệnh 1-dòng):</label>
          <input id="cliLocalPath" value="D:\2026\DipNET\Windows-radar" oninput="updateCliPushCmd()">
        </div>
        <div class="keybox" id="cliPushCmdBox" style="font-size:12px">Đang tạo lệnh...</div>
        <div style="display:flex;gap:8px;margin-top:8px;flex-wrap:wrap">
          <button type="button" class="btn btn-primary" onclick="copyText('cliPushCmdBox')">📋 Sao chép lệnh 1-dòng PowerShell</button>
          <button type="button" class="btn btn-green" onclick="downloadSourcePush()">⬇️ Tải file push_source.ps1</button>
        </div>
      </div>

      <div id="box-upload" class="hidden" style="margin-bottom:12px;background:#0f172a;border:1px dashed #38bdf8;border-radius:8px;padding:12px">
        <div style="font-size:12.5px;color:#cbd5e1;margin-bottom:8px">
          <b>Tải trực tiếp dự án trên máy tính của bạn lên máy chủ Audit</b> (tự động bỏ qua <code>node_modules</code>, <code>.git</code>, <code>bin</code>, <code>obj</code>, <code>venv</code>, <code>dist</code> và tự nhận diện Go / Python / React / Node / .NET):
        </div>
        <div class="row">
          <div>
            <label>Cách 1: Chọn trực tiếp Thư mục mã nguồn (VD: D:\2026\DipNET\Windows-radar)</label>
            <input type="file" id="uFolder" webkitdirectory directory multiple onchange="previewUploadFiles('folder')">
          </div>
          <div>
            <label>Cách 2: Hoặc chọn tệp nén .ZIP của dự án</label>
            <input type="file" id="uZip" accept=".zip" onchange="previewUploadFiles('zip')">
          </div>
        </div>
        <div id="uStatus" style="font-size:12px;color:#38bdf8;margin-top:6px">Chưa chọn thư mục hoặc file .ZIP nào.</div>
      </div>

      <div id="box-git" class="hidden" style="margin-bottom:12px">
        <div class="row">
          <div><label>URL kho Git (HTTPS)</label><input id="gUrl" placeholder="VD: https://github.com/org/my-repo.git"></div>
          <div><label>Personal Access Token (để trống nếu Public Repo)</label><input id="gToken" type="password" placeholder="ghp_... hoặc glpat-..."></div>
        </div>
      </div>

      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px"><label style="margin:0">Chọn hệ sinh thái cần quét (22 hệ sinh thái — tự nhận diện thêm khi tải mã nguồn):</label><div><button type="button" class="btn btn-gray" style="font-size:11px;padding:3px 8px" onclick="setAllStacks(true)">Chọn tất cả</button> <button type="button" class="btn btn-gray" style="font-size:11px;padding:3px 8px" onclick="setAllStacks(false)">Bỏ chọn</button></div></div>
      <div class="stacks" id="stackBoxes"></div>
      <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:12px">
        <button class="btn btn-gray" onclick="closeProjectModal()">Hủy</button>
        <button class="btn btn-green" onclick="saveProject()">Lưu Dự án / Máy chủ</button>
      </div>
    </div>
  </div>

  <!-- Modal Chọn Model AI khi bắt đầu Kiểm toán AI sâu -->
  <div id="scanModelModal" class="modal-bg hidden" onclick="if(event.target===this)closeScanModal()">
    <div class="modal-box sm">
      <div class="modal-hd">
        <h2 id="scanModalTitle">Chọn Model AI để Kiểm toán sâu</h2>
        <button class="modal-close" onclick="closeScanModal()" title="Đóng">&times;</button>
      </div>
      <input type="hidden" id="scanTargetId" value="">
      <div class="tip-box">
        <b>Lưu ý phần cứng (GPU 8 GB VRAM + 32 GB RAM):</b><br>
        • Model <b>&lt; 8 GB</b> (như <code>qwen3-vl:8b</code>, <code>qwen2.5vl:7b</code>) nạp <b>100% vào GPU</b> &rarr; tốc độ nhanh nhất.<br>
        • Model <b>&gt; 8 GB</b> (<code>deepseek-r1:14b</code>, <code>qwen3:30b-a3b</code>, <code>gemma3:27b</code>) chạy lai <b>GPU + 32 GB RAM</b> &rarr; phân tích sâu hơn nhưng tốn thời gian hơn.
      </div>
      <div style="margin-bottom:12px">
        <label>Model AI quét chính (Phân tích lỗ hổng &amp; viết báo cáo)</label>
        <select id="auditModelSel"><option value="qwen3-vl:8b">qwen3-vl:8b</option></select>
      </div>
      <div style="margin-bottom:14px">
        <label>Model AI phản biện (Critic — Lọc báo động giả)</label>
        <select id="criticModelSel"><option value="deepseek-r1:14b">deepseek-r1:14b</option></select>
      </div>
      <div style="display:flex;justify-content:flex-end;gap:8px">
        <button class="btn btn-gray" onclick="closeScanModal()">Hủy</button>
        <button class="btn btn-ai" onclick="confirmAiScan()">Bắt đầu Kiểm toán AI</button>
      </div>
    </div>
  </div>

  <!-- Modal Xác nhận nội bộ (không dùng window.confirm tránh bị trình duyệt chặn) -->
  <div id="confirmModal" class="modal-bg hidden" onclick="if(event.target===this)closeConfirmModal(false)">
    <div class="modal-box sm">
      <div class="modal-hd">
        <h2 id="confirmModalTitle" style="color:#f87171">Xác nhận thao tác</h2>
        <button class="modal-close" onclick="closeConfirmModal(false)" title="Đóng">&times;</button>
      </div>
      <p id="confirmModalMsg" style="color:#e2e8f0;line-height:1.6;margin:6px 0 16px"></p>
      <div style="display:flex;justify-content:flex-end;gap:8px">
        <button type="button" class="btn btn-gray" onclick="closeConfirmModal(false)">Hủy</button>
        <button type="button" class="btn btn-danger" onclick="closeConfirmModal(true)">Xác nhận Xóa</button>
      </div>
    </div>
  </div>

  <div id="tab-sshkey" class="hidden">
    <div class="notion-hint" data-hint-id="tab2">
      <div class="notion-hint-ico">🔌</div>
      <div class="notion-hint-body">
        <div class="notion-hint-head" onclick="toggleHint('tab2')"><span class="notion-hint-title">Thu thập máy chủ không mở SSH (1-Line Collector)</span><button type="button" class="notion-hint-toggle">Thu gọn ▾</button></div>
        <div class="notion-hint-content">
          <div><b>🎯 Dùng khi nào?</b> Khi máy chủ Windows/Linux nằm sau tường lửa không mở cổng SSH vào, hoặc khi bạn cần lấy khóa công khai SSH <code>ed25519</code>.</div>
          <div class="notion-hint-steps"><b>⚡ 3 bước nhanh:</b> 1) Bấm <b>Tải file win_collector.ps1</b> (Windows) hoặc <b>linux_collector.sh</b> (Linux) → 2) Chạy script bằng quyền Administrator/root trên máy đích → 3) Kết quả tự gửi về cổng <code>2810</code>, tự dọn file tạm và tự chạy quét ngay.</div>
          <div class="notion-hint-tip"><b>💡 Mẹo an toàn:</b> Khuyến nghị tải trực tiếp file <code>.ps1</code>/<code>.sh</code> thay vì copy-paste nếu trình duyệt có cài uBlock Origin (tránh cảnh báo ClickFix).</div>
        </div>
      </div>
    </div>
    <div class="card">
      <h2>A. Thu thập nhanh 1-Dòng cho Windows Server v14.0 (PowerShell · Chuẩn Lynis Hardening Index 0–100)</h2>
      <p style="color:#94a3b8">Chạy 1 dòng dưới đây trong PowerShell (Administrator) trên bất kỳ máy Windows Server/Workstation nào trong VPN <code>10.7.0.0/24</code>. Script tự thu thập chỉ-đọc OS/Hotfix, Firewall, Defender + <b>5 ASR/CFA/NP</b>, Credential Guard, TLS 1.0/1.1, Sysmon/Wazuh, Ports, IIS, <b>MS SQL Server</b>, tự chấm <b>Hardening Index (0–100đ) + WARNINGS/SUGGESTIONS</b>, gửi về <code>:2810</code> và tự động chạy quét ngay!</p>
      <div class="keybox" id="winColCmd">Đang tải...</div>
      <button class="btn btn-primary" onclick="copyText('winColCmd')">Sao chép lệnh PowerShell</button>
      <button class="btn btn-green" onclick="downloadCollector('win')">Tải file win_collector.ps1</button>
      <button class="btn btn-danger" onclick="rotateToken()">Xoay vòng Token bảo mật</button>
    </div>
    <div class="card">
      <h2>B. Thu thập nhanh 1-Dòng cho Linux / VPS v14.0 (Bash · Tinh hoa CISOfy/Lynis Hardening Index 0–100)</h2>
      <p style="color:#94a3b8">100% Agentless &amp; chỉ-đọc (5–10s): kiểm toán <b>15 tham số Kernel sysctl</b>, <b>sshd -T (10 tiêu chí)</b>, AUTH/PAM/shadow-empty, quyền tệp nhạy cảm, <code>/tmp</code> mount flags, <b>auditd/AppArmor/Falco/Wazuh/CrowdSec</b>, Docker, SSL expiry &amp; tự tính <b>Hardening Index (0–100đ) + WARNINGS/SUGGESTIONS</b>.</p>
      <div class="keybox" id="linColCmd">Đang tải...</div>
      <button class="btn btn-primary" onclick="copyText('linColCmd')">Sao chép lệnh Linux Bash</button>
      <button class="btn btn-green" onclick="downloadCollector('linux')">Tải file linux_collector.sh</button>
    </div>
    <div class="card">
      <h2>C. Khóa công khai SSH chuyên dụng (ed25519 — Quét không cần mật khẩu)</h2>
      <div class="keybox" id="pubKeyBox">Đang tải...</div>
      <label style="margin-top:10px">Lệnh cài nhanh 1 dòng trên máy chủ Linux đích:</label>
      <div class="keybox" id="pubCmdBox">Đang tải...</div>
      <button class="btn btn-primary" onclick="copyText('pubCmdBox')">Sao chép lệnh cài SSH Key</button>
    </div>
  </div>

  <div id="tab-diff" class="hidden">
    <div class="notion-hint hint-purple" data-hint-id="tab3">
      <div class="notion-hint-ico">🔍</div>
      <div class="notion-hint-body">
        <div class="notion-hint-head" onclick="toggleHint('tab3')"><span class="notion-hint-title">Kiểm tra bảo mật trước khi Merge Code (Patch-Diff)</span><button type="button" class="notion-hint-toggle">Thu gọn ▾</button></div>
        <div class="notion-hint-content">
          <div><b>🎯 Dùng khi nào?</b> Trước khi merge Pull Request hoặc sau khi dev vừa vá 1 lỗ hổng, muốn kiểm tra có phát sinh lỗi hồi quy (Regression) hay còn biến thể tương tự chưa vá không.</div>
          <div class="notion-hint-steps"><b>⚡ 3 bước nhanh:</b> 1) Chạy <code>git diff main..HEAD</code> ở máy dev và copy kết quả → 2) Dán vào ô <b>Patch / Git Diff</b> bên dưới → 3) Chọn <code>qwen3:30b-a3b</code> hoặc <code>deepseek-r1:14b</code> rồi bấm <b>Chạy AI Phân tích Bản vá</b>.</div>
          <div class="notion-hint-tip"><b>💡 Mẹo:</b> Toàn bộ đoạn diff được xử lý 100% cục bộ bằng Ollama trên máy chủ Audit — 0 byte mã nguồn ra Internet.</div>
        </div>
      </div>
    </div>
    <div class="card">
      <h2>So sánh Bản vá &amp; Săn biến thể lỗ hổng (Patch-Diff &amp; Variant Analysis)</h2>
      <div class="row">
        <div><label>Tên đợt phân tích</label><input id="diffName" value="patch-diff-manual"></div>
        <div><label>Model AI phân tích</label><select id="diffModel"><option value="qwen3:30b-a3b">qwen3:30b-a3b (Nhanh, đọc code mạnh)</option><option value="deepseek-r1:14b">deepseek-r1:14b (Suy luận sâu)</option></select></div>
      </div>
      <label>Dán nội dung Patch / Git Diff:</label>
      <textarea id="diffText" style="min-height:180px" placeholder="diff --git a/... b/..."></textarea>
      <div style="margin-top:12px"><button class="btn btn-ai" onclick="runManualDiff()">Chạy AI Phân tích Bản vá &amp; Biến thể</button></div>
    </div>
  </div>

  <div id="tab-jobs" class="hidden">
    <div class="notion-hint" data-hint-id="tab4">
      <div class="notion-hint-ico">📡</div>
      <div class="notion-hint-body">
        <div class="notion-hint-head" onclick="toggleHint('tab4')"><span class="notion-hint-title">Theo dõi tiến trình quét trực tiếp, Resume &amp; Lịch quét tự động</span><button type="button" class="notion-hint-toggle">Thu gọn ▾</button></div>
        <div class="notion-hint-content">
          <div><b>🎯 Dùng khi nào?</b> Theo dõi tiến độ <code>%</code> sau khi bấm quét ở Tab 1/3/5, xem log trực tiếp, tiếp tục tác vụ bị ngắt hoặc cấu hình gửi cảnh báo Telegram.</div>
          <div class="notion-hint-steps"><b>⚡ 3 bước nhanh:</b> 1) Theo dõi cột <b>Tiến độ / Thời gian</b> trên bảng → 2) Bấm <b>Xem log</b> để đọc nhật ký thời gian thực → 3) Khi trạng thái chuyển <code>COMPLETED</code>, bấm sang <a href="#" onclick="jumpToTab('reports');return false">Tab 6 (Báo cáo)</a> để xem kết quả.</div>
          <div class="notion-hint-tip"><b>💡 Mẹo:</b> Khi bạn cuộn chuột lên đọc log cũ, hệ thống giữ nguyên vị trí không tự giật xuống cuối — bấm <b>Xuống cuối log</b> để quay lại dòng mới nhất.</div>
        </div>
      </div>
    </div>
    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px"><h2 style="margin:0">Lịch sử Tác vụ &amp; Nhật ký trực tiếp</h2><button class="btn btn-danger" onclick="clearFinishedJobs()">Xóa toàn bộ lịch sử đã xong/lỗi</button></div>
      <table><thead><tr><th>Mã tác vụ</th><th>Tên tác vụ</th><th>Trạng thái</th><th style="min-width:140px">Tiến độ / Thời gian</th><th>Bắt đầu</th><th>Thao tác</th></tr></thead><tbody id="jobsTable"></tbody></table>
    </div>
    <div class="card">
      <details>
        <summary style="cursor:pointer;font-size:15px;font-weight:700;color:#38bdf8">Lịch Quét Tự Động (Scheduler) &amp; Cảnh Báo Telegram Delta</summary>
        <div class="row" style="margin-top:14px">
          <div style="background:#0f172a;padding:12px;border-radius:8px;border:1px solid #1e293b">
            <h3 style="margin:0 0 10px;font-size:14px;color:#f8fafc">A. Cấu hình Telegram Delta Alert</h3>
            <label><input type="checkbox" id="tgEnabled" style="width:auto"> Tự động gửi Telegram khi có lỗi mới / CISA KEV / Attack Path / CIS &lt; 80</label>
            <div style="margin:8px 0"><label>Telegram Bot Token</label><input id="tgToken" type="password" placeholder="Để trống nếu giữ nguyên token cũ"></div>
            <div style="margin:8px 0"><label>Telegram Chat ID</label><input id="tgChat" placeholder="VD: -100xxxxxxxxxx hoặc 123456789"></div>
            <button class="btn btn-green" onclick="saveNotif()">Lưu Telegram</button>
            <button class="btn btn-primary" onclick="testNotif()">Test gửi Telegram</button>
          </div>
          <div style="background:#0f172a;padding:12px;border-radius:8px;border:1px solid #1e293b">
            <h3 style="margin:0 0 10px;font-size:14px;color:#f8fafc">B. Thêm Lịch Quét Định Kỳ (Mặc định 23:00 Tối Thứ 3 &amp; Thứ 7)</h3>
            <div class="row">
              <div><label>Dự án</label><select id="scProj"></select></div>
              <div><label>Chế độ</label><select id="scMode"><option value="quick">Quét toàn diện (SAST+CVE+OS+Edge/Redis/MSSQL/Ransomware)</option><option value="full">Kiểm toán AI sâu + Tự xả VRAM</option></select></div>
            </div>
            <div class="row">
              <div><label>Chu kỳ</label><select id="scFreq"><option value="tue_sat" selected>Tối Thứ 3 &amp; Tối Thứ 7 hằng tuần (Khuyến nghị)</option><option value="weekly">Hằng tuần (Chủ nhật)</option><option value="daily">Hằng ngày</option></select></div>
              <div><label>Giờ chạy (HH:MM)</label><input id="scTime" value="23:00"></div>
            </div>
            <button class="btn btn-ai" onclick="addSchedule()">+ Thêm lịch quét (23:00 T3/T7)</button>
            <button class="btn btn-green" style="margin-left:6px" onclick="runLanSubnetNow()">🌐 Quét ngay dải 10.7.0.0/24</button>
            <button class="btn btn-primary" style="margin-left:6px" onclick="updateThreatIntelUI()">🔄 Cập nhật Threat Intel</button>
            <div id="scList" style="margin-top:10px;font-size:12px"></div>
          </div>
        </div>
      </details>
    </div>
    <div class="card"><div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px"><h2 style="margin:0">Nhật ký chạy trực tiếp (Live Log)</h2><button class="btn btn-gray" onclick="scrollLogBottom()">Xuống cuối log</button></div><div id="liveProgWrap" class="hidden" style="background:#0f172a;border:1px solid #1e293b;border-radius:8px;padding:10px 14px;margin-bottom:10px"><div style="display:flex;justify-content:space-between;font-size:12.5px;margin-bottom:4px"><span id="liveProgStep" style="color:#38bdf8;font-weight:600">Đang chạy...</span><span id="liveProgMeta" style="color:#fde047;font-weight:600">0% · 00:00</span></div><div class="pbar"><div id="liveProgFill" class="pbar-fill" style="width:0%"></div></div></div><pre id="jobLog">Chọn một tác vụ ở bảng trên để xem nhật ký chạy trực tiếp...</pre></div>
  </div>

  <div id="tab-katana" class="hidden">
    <div class="notion-hint" data-hint-id="tab5">
      <div class="notion-hint-ico">🌐</div>
      <div class="notion-hint-body">
        <div class="notion-hint-head" onclick="toggleHint('tab5')"><span class="notion-hint-title">Quét từ ngoài vào (Outside-In), Mail Server &amp; TLS Android</span><button type="button" class="notion-hint-toggle">Thu gọn ▾</button></div>
        <div class="notion-hint-content">
          <div><b>🎯 Dùng khi nào?</b> Soi website/API công khai tìm đường dẫn ẩn (<code>/swagger</code>, <code>/.env</code>, Shadow API <span class="hint-tip" tabindex="0" data-tip="API đang chạy thực tế trên server hoặc nằm trong file JS nhưng không được khai báo trong tài liệu OpenAPI/Swagger.">?</span>), kiểm tra Mail (SPF/DKIM/DMARC/DNSBL) hoặc kiểm tra chuỗi chứng chỉ TLS tương thích Android.</div>
          <div class="notion-hint-steps"><b>⚡ 3 bước nhanh:</b> 1) Nhập URL mục tiêu (VD: <code>https://app.domain.vn</code>) → 2) Giữ mặc định <b>Nuclei Safe</b> + <b>Nmap TLS</b> → 3) Bấm <b>Chạy Khám phá Bề mặt Web</b> (giới hạn an toàn <code>10 req/s</code>) hoặc bấm nút <b>OSINT · TLS Android</b> / <b>Kiểm toán Mail Server</b>.</div>
          <div class="notion-hint-tip"><b>💡 Mẹo an toàn:</b> Mọi lệnh quét ở Tab này đều tự động kiểm tra qua cổng <b>RoE Policy Gate</b> (<a href="#" onclick="jumpToTab('att');return false">Tab 7</a>) để chống quét nhầm mục tiêu ngoài phạm vi.</div>
        </div>
      </div>
    </div>
    <div class="card">
      <h2>Khám phá Bề mặt Web, Nuclei &amp; Nmap TLS (Có Kiểm soát Phạm vi Scope)</h2>
      <div style="background:#0f172a;border:1px solid #1e293b;border-radius:8px;padding:10px 14px;margin-bottom:12px">
        <div style="display:flex;gap:10px;align-items:flex-end;flex-wrap:wrap">
          <div style="flex:1;min-width:260px"><label>Phạm vi cho phép — Allowed Scope (Domain/IP, phân cách dấu phẩy; để trống = cho phép mọi mục tiêu thuộc quyền sở hữu)</label><input id="scopeAllow" placeholder="VD: example.com, aisecurity.vn, 192.168.1.10"></div>
          <button class="btn btn-gray" onclick="saveScope()">Lưu Scope Guardrail</button>
        </div>
      </div>
      <p style="color:#94a3b8">Quét bề mặt ngoài vào (<b>Outside-In</b>) ở chế độ an toàn giới hạn tốc độ (<code>-rl 10 req/s</code>) cho các domain/URL thuộc quyền sở hữu: tự động tìm API ẩn trong JS bundle (Next.js/React/WordPress), kiểm tra TLS, Security Headers và Tech Stack.</p>
      <div class="row">
        <div><label>URL mục tiêu được phép quét (VD: https://app.domain.vn)</label><input id="kUrl" placeholder="https://..."></div>
        <div><label>Tên đợt quét</label><input id="kName" value="web-surface"></div>
      </div>
      <div class="row3">
        <div><label>Độ sâu crawl (1–5, mặc định 3)</label><input id="kDepth" value="3"></div>
        <div><label>Phân tích chéo bằng AI Local (Shadow API)?</label><select id="kAi"><option value="yes">Có — Phân tích bằng Ollama Local</option><option value="no">Không — Chỉ chạy Katana + httpx (~20 giây)</option></select></div>
        <div><label>Chọn Model AI phân tích Web Surface</label><select id="kModel"><option value="qwen3-vl:8b">qwen3-vl:8b</option></select></div>
      </div>
      <div style="margin:6px 0 8px"><label style="display:inline-flex;align-items:center;gap:7px;cursor:pointer;color:#e2e8f0"><input type="checkbox" id="kNuclei" checked style="width:auto"> Bật <b>ProjectDiscovery Nuclei (Safe Profile)</b> — Quét CVE Web, Misconfiguration, Exposed Panels (-severity critical,high,medium -rl 10)</label></div>
      <div style="margin:0 0 12px"><label style="display:inline-flex;align-items:center;gap:7px;cursor:pointer;color:#e2e8f0"><input type="checkbox" id="kNmap" checked style="width:auto"> Bật <b>Nmap Safe Service &amp; TLS Cipher Audit</b> — Soi phiên bản dịch vụ &amp; giao thức TLS 1.0/1.1/Cipher yếu (Qualys/Nessus-grade)</label></div>
      <div style="margin:0 0 12px"><label style="display:inline-flex;align-items:center;gap:7px;cursor:pointer;color:#e2e8f0"><input type="checkbox" id="kSubfinder" style="width:auto"> Bật <b>ProjectDiscovery Subfinder</b> — Tự động dò toàn bộ Subdomain bị lãng quên (<code>dev.</code>, <code>uat.</code>, <code>old.</code>) &amp; kiểm tra live bằng <code>httpx</code></label></div>
      <button class="btn btn-ai" onclick="runKatanaScan()">Chạy Khám phá Bề mặt Web &amp; Nuclei</button>
      <button class="btn btn-primary" style="margin-left:8px" onclick="runOsintDomain()">🔭 Kiểm tra OSINT · SPF/DMARC · TLS Android (Cross-Chain)</button>
      <button class="btn btn-green" style="margin-left:8px" onclick="runMailAudit()">📧 Kiểm toán Mail Server (SPF/DKIM/DMARC/STARTTLS/DNSBL)</button>
      <div id="osintOut" class="md hidden" style="background:#020617;border:1px solid #0284c7;border-radius:8px;padding:12px;margin-top:12px"></div>
    </div>
  </div>

  <div id="tab-reports" class="hidden">
    <div class="notion-hint hint-purple" data-hint-id="tab6">
      <div class="notion-hint-ico">📊</div>
      <div class="notion-hint-body">
        <div class="notion-hint-head" onclick="toggleHint('tab6')"><span class="notion-hint-title">Đọc kết quả kiểm toán, hỏi Purple AI &amp; Xuất PDF / Excel 7 Sheet</span><button type="button" class="notion-hint-toggle">Thu gọn ▾</button></div>
        <div class="notion-hint-content">
          <div><b>🎯 Dùng khi nào?</b> Sau khi tác vụ báo <code>COMPLETED</code>, cần phân tích điểm CIS (0–100), dựng chuỗi tấn công <b>Storyline Dual-Graph</b> <span class="hint-tip" tabindex="0" data-tip="Đồ thị kép liên kết tự động tài sản (cổng mở, CVE, mã nguồn, Passive API) thành chuỗi nhân quả kèm Playbook cô lập.">?</span>, hỏi đáp săn mối đe dọa bằng <b>Purple AI</b> hoặc xuất báo cáo bàn giao.</div>
          <div class="notion-hint-steps"><b>⚡ 3 bước nhanh:</b> 1) Chọn <b>Đợt báo cáo</b> mới nhất ở ô đầu tiên → 2) Bấm <b>Dựng Storyline Dual-Graph</b> hoặc bấm 1 trong 3 câu hỏi gợi ý của <b>Purple AI</b> → 3) Bấm <b>Xuất PDF</b> hoặc <b>Xuất Excel (7 Sheet)</b>.</div>
          <div class="notion-hint-tip"><b>💡 Mẹo Zero-FP:</b> Đánh dấu <code>FALSE_POSITIVE</code> hoặc <code>FIXED</code> trực tiếp trên từng lỗi — các lần xuất PDF/Excel sau sẽ tự loại trừ lỗi đó khỏi KPI.</div>
        </div>
      </div>
    </div>
    <div class="card">
      <h2>Kho Báo cáo Kiểm toán &amp; Xuất Dữ liệu Kỹ thuật</h2>
      <div class="row">
        <div><label>Chọn đợt báo cáo</label><select id="repFolder" onchange="loadReportFiles()"></select></div>
        <div><label>Chọn file báo cáo</label><select id="repFile" onchange="viewReportFile()"></select></div>
      </div>
      <div style="margin-top:10px">
        <button class="btn btn-danger" onclick="exportReport('pdf')">Xuất Báo cáo PDF (.pdf)</button>
        <button class="btn btn-green" onclick="exportReport('excel')">Xuất Báo cáo Excel (.xlsx — 7 Sheet)</button>
        <button class="btn btn-primary" onclick="exportReport('sbom')">Tải SBOM (CycloneDX JSON)</button>
        <button class="btn btn-primary" onclick="exportReport('sarif')">📋 Tải SARIF 2.1.0</button>
        <button class="btn btn-green" onclick="signAndVerifyReport()">🔏 Ký &amp; Xác minh Ed25519</button>
        <button class="btn btn-ai" onclick="syncArtexToReport()">🔗 Đồng bộ ARTEX</button>
        <button class="btn btn-primary" onclick="runEdgeInfraAuditOnReport()">🛡️ Edge/Ransom/DB Audit</button>
        <button class="btn btn-ai" onclick="buildStorylineGraph()">🕸️ Dựng Storyline Dual-Graph</button>
        <button class="btn btn-ai" onclick="runAgenticVerify()">🛡️ AI Verify (Zero-FP)</button>
        <button class="btn btn-primary" onclick="buildDfirTimeline()">🔬 DFIR Super-Timeline</button>
        <button class="btn btn-gray" onclick="delReportFolder()">Xóa đợt báo cáo này</button>
      </div>
    </div>
    <div class="card" style="border-color:#7c3aed;background:#0f172a">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:8px">
        <h2 style="margin:0;color:#c4b5fd">🟣 Purple AI Threat Hunter (Hỏi-Đáp Săn Mối Đe Dọa On-Premise)</h2>
        <span class="badge" style="background:#4c1d95;color:#e9d5ff">SentinelOne Purple AI + ARTEX Guardrails · RTX 3050 VRAM-Aware</span>
      </div>
      <div class="row3" style="margin-bottom:8px">
        <div style="grid-column:span 2"><label>Câu hỏi săn mối đe dọa (Tiếng Việt / Tiếng Anh)</label><input id="purpleQ" placeholder="VD: Tổng hợp mọi lỗ hổng CRITICAL/KEV đã xác thực và đề xuất 5 lệnh vá ưu tiên nhất?"></div>
        <div><label>Model AI &amp; Phạm vi</label>
          <div style="display:flex;gap:6px">
            <select id="purpleModel" style="flex:1"><option value="deepseek-v4-pro-9b-32k:latest">deepseek-v4-pro-9b-32k (100% GPU · 32K · Nhanh nhất)</option><option value="qwen3-vl:8b">qwen3-vl:8b (Nhanh · 8GB VRAM)</option><option value="qwen3:30b-a3b">qwen3:30b-a3b (Sâu · MoE)</option><option value="deepseek-r1:14b">deepseek-r1:14b (Suy luận)</option></select>
            <select id="purpleScope" style="width:130px"><option value="current">Báo cáo chọn</option><option value="all">5 BC gần nhất</option></select>
          </div>
        </div>
      </div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:8px;align-items:center">
        <button class="btn btn-ai" onclick="runPurpleHunt()">🟣 Chạy Purple AI Hunt</button>
        <button class="btn btn-green" id="voiceMicBtn" onclick="toggleVoiceMic('purpleQ')">🎙️ Nói câu hỏi (Tiếng Việt · 0 GPU)</button>
        <button class="btn btn-gray" style="font-size:11.5px;padding:4px 9px" onclick="setPurplePreset('Tổng hợp các lỗ hổng CRITICAL, CISA KEV và phát hiện [PROOF-VERIFIED] quan trọng nhất kèm kế hoạch vá ưu tiên?')">Gợi ý: Top CRITICAL &amp; KEV</button>
        <button class="btn btn-gray" style="font-size:11.5px;padding:4px 9px" onclick="setPurplePreset('Kiểm tra có dấu hiệu DFIR IOC, brute-force SSH, webshell hoặc cấu hình yếu chống AI Agent tấn công không?')">Gợi ý: Săn DFIR &amp; IOC</button>
        <button class="btn btn-gray" style="font-size:11.5px;padding:4px 9px" onclick="setPurplePreset('Đề xuất các lệnh cô lập và hardening Nginx/Firewall an toàn (Human-in-the-Loop) để giảm rủi ro ngay?')">Gợi ý: Containment Playbook</button>
      </div>
      <div id="purpleOut" class="md hidden" style="background:#020617;border:1px solid #334155;border-radius:8px;padding:12px;margin-top:8px"></div>
    </div>
    <div id="repIntelBox" class="card hidden" style="border-color:#0284c7"></div>
    <div class="card"><div id="repContent" class="md">Chọn đợt báo cáo và file ở trên để xem chi tiết...</div></div>
  </div>
  <div id="tab-noc" class="hidden">
  <div class="card">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;">
      <h3>📊 Trung tâm Giám sát NOC 24/7 (8 Máy chủ Production · 10 Domain/SSL · 6 Dịch vụ SOC · 0 CU)</h3>
      <button class="btn" onclick="v8LoadNoc(true)">↻ Quét trực tiếp ngay</button>
    </div>
    <div id="v8-noc-kpis" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:10px;margin-bottom:12px;"></div>
    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(380px,1fr));gap:12px;margin-bottom:12px;">
      <div class="card"><h4>🗺️ Sơ đồ Kiến trúc 7 Lớp Trực tiếp (Đèn LED Trạng thái Thật)</h4><div id="v8-noc-svg-map" style="overflow-x:auto;">Đang vẽ sơ đồ...</div></div>
      <div class="card"><h4>📈 Biểu đồ Tài nguyên SIEM &amp; Độ trễ 10 Domain Production</h4><div id="v8-noc-charts">Đang vẽ biểu đồ...</div></div>
    </div>
    <div id="v8-noc-alerts" style="margin-bottom:12px;"></div>
    <div class="card" style="margin-bottom:12px;">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:8px;">
        <h4 style="margin:0;">📊 Biểu đồ Tài nguyên Toàn bộ 8 Máy chủ Production (CPU · RAM · Ổ cứng · Kết nối TCP)</h4>
        <span style="font-size:11.5px;opacity:.75;">🟢 &lt;70% Tốt &nbsp; 🟡 70–85% Theo dõi &nbsp; 🔴 &gt;85% Cao &nbsp;|&nbsp; 🗄️ SQL DB (.8 Cap 44G): 🟢 &lt;90% · 🟡 90–94% · 🔴 &gt;94%</span>
      </div>
      <div id="v8-noc-fleet-bars">Đang tải biểu đồ 8 máy chủ...</div>
    </div>
    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(420px,1fr));gap:12px;">
      <div class="card"><h4>🖥️ Máy chủ LAN/VPN (10.7.0.0/24)</h4><div id="v8-noc-srv">Đang tải...</div></div>
      <div class="card"><h4>🌐 10/10 Domain Production &amp; Chứng chỉ SSL</h4><div id="v8-noc-dom">Đang tải...</div></div>
    </div>
    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(420px,1fr));gap:12px;margin-top:12px;">
      <div class="card"><h4>🐝 Dịch vụ Lõi SOC trên 10.7.0.3</h4><div id="v8-noc-soc">Đang tải...</div></div>
      <div class="card">
        <h4>🧠 Hybrid GPU Auto-Failover (Colab Pro+ L4/A100 ↔ Local 10.7.0.19)</h4>
        <div id="v8-gpu-status" style="margin-bottom:8px;font-size:13px;">Đang tải...</div>
        <input id="v8-colab-url" placeholder="COLAB_OLLAMA_URL (https://xxxx.trycloudflare.com)" style="width:100%;margin-bottom:6px;">
        <input id="v8-colab-tok" placeholder="ACEFOODS_COLAB_TOKEN (acefoods_...)" style="width:100%;margin-bottom:6px;">
        <input id="v8-colab-mod" placeholder="Model Colab (mặc định: hf.co/unsloth/Qwen4-35B-A3B-GGUF:IQ4_XS)" style="width:100%;margin-bottom:8px;">
        <div style="display:flex;gap:8px;">
          <button class="btn" onclick="v8SaveGpu()">💾 Lưu cấu hình GPU</button>
          <button class="btn" onclick="v8TestGpu()">⚡ Test AI Ping</button>
        </div>
        <pre id="v8-gpu-out" style="margin-top:8px;display:none;white-space:pre-wrap;font-size:12px;"></pre>
      </div>
    </div>

    <!-- TAMENG-STYLE SOC COMMAND CENTER (v14.0): Detection Trust + Explainable Incidents + Readiness + Dual-AI Debate + SOC Simulator L1-L2 & UltraViewer -->
    <div class="card" style="margin-top:12px;border-color:#0ea5e9;">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:8px;">
        <h4 style="margin:0;color:#38bdf8;">👁️ Detection Trust &amp; Chống Mù Giám Sát (Tameng + SOC Noise Guard · 7 Đường Ống Dữ Liệu Sống)</h4>
        <button class="btn btn-primary" style="padding:4px 10px;font-size:12px;" onclick="v14LoadTamengSoc()">↻ Quét Detection Trust, Incidents &amp; UltraViewer</button>
      </div>
      <div id="v14-trust-box" style="font-size:12.5px;">Đang kiểm tra độ tươi 7 ống log/feed...</div>
    </div>

    <div class="card" style="margin-top:12px;border-color:#f59e0b;">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:8px;">
        <h4 style="margin:0;color:#fbbf24;">🚨 Live Correlated Incidents (Explainable Risk 1–100 · SOC Simulator L1→L2 TP/BTP/FP · ⚖️ Dual-AI Debate 0đ)</h4>
        <span id="v14-triage-stats" style="font-size:11.5px;color:#94a3b8;">Công thức: <code>Severity × Confidence × AssetWeight = Risk (1–100)</code></span>
      </div>
      <div id="v14-incidents-box" style="font-size:12.5px;">Đang tương quan cảnh báo Wazuh v5.0 (24h)...</div>
      <div id="v14-triage-msg" class="hidden" style="margin-top:8px;background:#0f172a;border:1px solid #38bdf8;border-radius:8px;padding:10px;font-size:12px;"></div>
      <div id="v14-debate-box" class="hidden" style="margin-top:10px;background:#020617;border:1px solid #7c3aed;border-radius:8px;padding:10px;font-size:12.5px;"></div>
    </div>

    <div class="card" style="margin-top:12px;border-color:#ec4899;">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:8px;">
        <h4 style="margin:0;color:#f472b6;">🖥️ Giám Sát UltraViewer &amp; RMM (API .6 · APP-SSE .7 · DB-SSE .8 — Danh Bạ Partner ID)</h4>
        <span style="font-size:11.5px;color:#94a3b8;">Tự động cảnh báo Telegram khi có phiên mới / Partner ID lạ / truy cập DB-SSE</span>
      </div>
      <div id="v14-ultraview-box" style="font-size:12.5px;">Đang đọc lịch sử UltraViewer ConnectionLog.log...</div>
    </div>

    <div class="card" style="margin-top:12px;border-color:#8b5cf6;">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:8px;">
        <h4 style="margin:0;color:#a78bfa;">🔎 Threat Intel Retro-Hunt 7 Ngày (SOC Simulator Mission 13 · Chống Báo Nhầm Shared CDN)</h4>
        <div style="display:flex;gap:6px;align-items:center;">
          <input id="v14-hunt-q" placeholder="Nhập IP, UltraViewer ID (vd: 110541547), user, w3wp..." style="padding:5px 9px;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#e2e8f0;font-size:12px;min-width:260px;" onkeydown="if(event.key==='Enter')v14RunRetroHunt()">
          <button class="btn btn-primary" style="padding:5px 12px;font-size:12px;" onclick="v14RunRetroHunt()">🔎 Truy vết 7 ngày</button>
        </div>
      </div>
      <div id="v14-hunt-box" style="font-size:12px;color:#94a3b8;">Nhập IP, Partner ID UltraViewer, tài khoản hoặc tên tiến trình để săn dấu vết trong Wazuh &amp; UltraViewer logs.</div>
    </div>

    <div class="card" style="margin-top:12px;border-color:#22c55e;">
      <h4 style="margin-top:0;color:#4ade80;">🧪 Enforce Readiness (Defender ASR / WAF 7 Ngày) &amp; ⛓️ SOAR Leash (Giới Hạn Cứng)</h4>
      <div id="v14-readiness-box" style="font-size:12.5px;">Đang phân tích Readiness 7 ngày qua...</div>
    </div>
  </div>
</div>

<div id="tab-purple" class="hidden">
  <div class="card">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:12px;">
      <div>
        <h3>🟣 PURPLE TEAM ORCHESTRATOR (6 Agents: 3 Red + 3 Blue · Safe-Simulation RoE · Lịch 01:45 AM +07:00)</h3>
        <div style="font-size:12px;opacity:.8;">Điều phối luồng kiểm thử phòng thủ an toàn 7 lớp &amp; đối chiếu Detection Coverage % + sinh bản vá Unified Diff + TheHive 5</div>
      </div>
      <div style="display:flex;gap:8px;">
        <button class="btn" id="v8-btn-purple" onclick="v8RunPurple()">🚀 Chạy Purple Exercise ngay (Safe-Sim)</button>
        <button class="btn" onclick="v8LoadPurpleRuns()">↻ Lịch sử</button>
      </div>
    </div>
    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(380px,1fr));gap:12px;margin-bottom:14px;">
      <div class="card" style="border-left:3px solid #ef4444;">
        <h4>🔴 RED TEAM AGENT CLUSTER (Safe-Simulation 01:45 AM +07:00)</h4>
        <ul style="font-size:13px;line-height:1.8;margin:6px 0;">
          <li><b>1. Edge &amp; WAAP Evasion Agent:</b> Test ProxyHA, ModSecurity, Virtual Patch v2, AI Labyrinth, CrowdSec (rate-limit an toàn).</li>
          <li><b>2. App, SAST &amp; Internal Recon Agent:</b> Quét APP-SSE, API, đối chiếu báo cáo SAST v14.0 &amp; ARTEX (:8787).</li>
          <li><b>3. Core Data &amp; Canary Bypass Agent:</b> Xác minh bẫy OpenCanary v3, chính sách SQL DLP 33205 &amp; TrueNAS ZFS Hold (Read-Only).</li>
        </ul>
      </div>
      <div class="card" style="border-left:3px solid #38bdf8;">
        <h4>🔵 BLUE TEAM AGENT CLUSTER (Telemetry &amp; Response)</h4>
        <ul style="font-size:13px;line-height:1.8;margin:6px 0;">
          <li><b>4. SOC Triage &amp; Alert Agent:</b> Đọc log Wazuh SIEM, OpenCanary, AdGuard DNS C2, NetAlertX &amp; NOC.</li>
          <li><b>5. DFIR &amp; Threat Hunting Agent:</b> Kiểm tra Velociraptor (:8889), MISP (:8443) &amp; truy vấn VQL tiền-Ransomware.</li>
          <li><b>6. SOAR &amp; Hardening Agent:</b> Chấm Detection Coverage %, sinh Unified Diff ModSec/ASR/IIS &amp; mở Case TheHive 5.</li>
        </ul>
      </div>
    </div>
    <div class="card" style="margin-bottom:12px;">
      <h4>📋 Kết quả Purple Orchestrator &amp; Morning Brief</h4>
      <div id="v8-purple-meta" style="font-size:12px;opacity:.8;margin-bottom:6px;"></div>
      <div id="v8-purple-pills" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:8px;margin-bottom:10px;"></div>
      <pre id="v8-purple-out" style="white-space:pre-wrap;font-size:13px;max-height:420px;overflow:auto;">Bấm "Chạy Purple Exercise ngay" để thực thi đủ 6 Agents Red/Blue và xem Detection Coverage %...</pre>
      <details style="margin-top:10px;background:#020617;border:1px solid #1e293b;border-radius:8px;padding:10px;">
        <summary style="cursor:pointer;font-weight:600;color:#38bdf8;">🔍 Xem Bằng Chứng Gốc (Chống Ảo Giác — Raw HTTP / Nmap / Wazuh v5.0 / TrueNAS / OpenCanary JSON)</summary>
        <pre id="v8-purple-raw" style="white-space:pre-wrap;font-size:11.5px;max-height:360px;overflow:auto;margin-top:8px;color:#94a3b8;">Chưa có dữ liệu bằng chứng...</pre>
      </details>
    </div>
    <div class="card">
      <h4>📜 Lịch sử các phiên Purple Team</h4>
      <div id="v8-purple-list" style="font-size:13px;">Đang tải...</div>
    </div>
  </div>
</div>

<div id="tab-guide" class="hidden">
  <div class="card" style="border-color:#38bdf8;margin-bottom:14px;">
    <h3 style="margin-top:0;color:#38bdf8;">🏛️ SƠ ĐỒ KIẾN TRÚC TỔNG QUAN &amp; MINDMAP HỆ THỐNG AI SECURITY AUDIT (ACEFOODS v14.0)</h3>

    <!-- Thư viện 5 Sơ đồ & Mindmap Trực quan v14.0 (HD PNG + Draw.io + Lightbox) -->
    <div style="margin-bottom:14px;padding:12px;background:#020617;border:1px solid #1e293b;border-radius:10px;">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:10px;">
        <b style="color:#f472b6;font-size:13.5px;">🗺️ Bộ 5 Sơ Đồ Luồng &amp; Mindmap Chuẩn v14.0 (Bấm ảnh để phóng to · Tải file gốc Draw.io)</b>
        <span style="font-size:11.5px;color:#94a3b8;">Đồng bộ thực tế: 8 Máy chủ Prod · 10 Domain HTTP 200 · 6 SOC · AIDR-Lite v2 · OWASP AIVSS v1.0</span>
      </div>
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:12px;">
        <div class="card" style="padding:10px;border-color:#ec4899;">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;gap:6px;">
            <b style="color:#fbcfe8;font-size:12.5px;">🏛️ Mindmap Tổng thể AI Security Audit v14.0</b>
            <a href="/api/diagrams/09_ACEFOODS_AI_Security_Audit_Mindmap_v14.drawio" download style="font-size:11px;color:#38bdf8;text-decoration:none;white-space:nowrap;">⬇ .drawio</a>
          </div>
          <img src="/api/diagrams/09_ACEFOODS_AI_Security_Audit_Mindmap_v14.png" alt="Mindmap Tổng thể AI Security Audit v14.0" onclick="openDiagramLightbox(this.src, this.alt)" style="width:100%;border-radius:8px;border:1px solid #334155;cursor:zoom-in;" loading="lazy">
        </div>
        <div class="card" style="padding:10px;border-color:#9333ea;">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;gap:6px;">
            <b style="color:#e9d5ff;font-size:12.5px;">⚙️ Sơ đồ Luồng Vận hành AI Agent v14.0</b>
            <a href="/api/diagrams/05_ACEFOODS_AI_Agent_Flow_v14.drawio" download style="font-size:11px;color:#38bdf8;text-decoration:none;white-space:nowrap;">⬇ .drawio</a>
          </div>
          <img src="/api/diagrams/05_ACEFOODS_AI_Agent_Flow_v14.png" alt="Sơ đồ Luồng AI Agent v14.0" onclick="openDiagramLightbox(this.src, this.alt)" style="width:100%;border-radius:8px;border:1px solid #334155;cursor:zoom-in;" loading="lazy">
        </div>
        <div class="card" style="padding:10px;border-color:#6366f1;">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;gap:6px;">
            <b style="color:#c7d2fe;font-size:12.5px;">🧠 Mindmap Toàn cảnh AI Agent v14.0</b>
            <a href="/api/diagrams/06_ACEFOODS_AI_Agent_Mindmap_v14.drawio" download style="font-size:11px;color:#38bdf8;text-decoration:none;white-space:nowrap;">⬇ .drawio</a>
          </div>
          <img src="/api/diagrams/06_ACEFOODS_AI_Agent_Mindmap_v14.png" alt="Mindmap Toàn cảnh AI Agent v14.0" onclick="openDiagramLightbox(this.src, this.alt)" style="width:100%;border-radius:8px;border:1px solid #334155;cursor:zoom-in;" loading="lazy">
        </div>
        <div class="card" style="padding:10px;border-color:#0284c7;">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;gap:6px;">
            <b style="color:#bae6fd;font-size:12.5px;">🌐 Mindmap Hạ tầng Mạng Production v14.0</b>
            <a href="/api/diagrams/07_ACEFOODS_Network_Mindmap_v14.drawio" download style="font-size:11px;color:#38bdf8;text-decoration:none;white-space:nowrap;">⬇ .drawio</a>
          </div>
          <img src="/api/diagrams/07_ACEFOODS_Network_Mindmap_v14.png" alt="Mindmap Hạ tầng Mạng Production v14.0" onclick="openDiagramLightbox(this.src, this.alt)" style="width:100%;border-radius:8px;border:1px solid #334155;cursor:zoom-in;" loading="lazy">
        </div>
        <div class="card" style="padding:10px;border-color:#16a34a;">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;gap:6px;">
            <b style="color:#bbf7d0;font-size:12.5px;">🛡️ Mindmap Bảo mật 7 Lớp Chiều sâu v14.0</b>
            <a href="/api/diagrams/08_ACEFOODS_7Layer_Security_Mindmap_v14.drawio" download style="font-size:11px;color:#38bdf8;text-decoration:none;white-space:nowrap;">⬇ .drawio</a>
          </div>
          <img src="/api/diagrams/08_ACEFOODS_7Layer_Security_Mindmap_v14.png" alt="Mindmap Bảo mật 7 Lớp Chiều sâu v14.0" onclick="openDiagramLightbox(this.src, this.alt)" style="width:100%;border-radius:8px;border:1px solid #334155;cursor:zoom-in;" loading="lazy">
        </div>
      </div>
    </div>

    <!-- Lightbox Modal phóng to sơ đồ -->
    <div id="diagLightbox" onclick="this.style.display='none'" style="display:none;position:fixed;inset:0;z-index:9999;background:rgba(2,6,23,0.92);padding:24px;align-items:center;justify-content:center;flex-direction:column;cursor:zoom-out;">
      <div id="diagLightboxTitle" style="color:#f8fafc;font-weight:700;font-size:15px;margin-bottom:10px;"></div>
      <img id="diagLightboxImg" src="" alt="" style="max-width:96vw;max-height:86vh;border-radius:10px;border:1px solid #475569;box-shadow:0 20px 60px rgba(0,0,0,0.8);">
      <div style="color:#94a3b8;font-size:12px;margin-top:8px;">Bấm bất kỳ đâu để đóng</div>
    </div>
    <script>
      function openDiagramLightbox(src, title){
        const lb = document.getElementById('diagLightbox');
        document.getElementById('diagLightboxImg').src = src;
        document.getElementById('diagLightboxTitle').textContent = title || '';
        lb.style.display = 'flex';
      }
      async function runQuickAivssCheck(){
        const box = document.getElementById('v14QuickCheckOut');
        box.textContent = '⏳ Đang chạy 13 bài kiểm định chuẩn OWASP AIVSS v1.0...';
        try {
          const r = await fetch('/api/aivss/fixtures');
          const d = await r.json();
          box.innerHTML = `<span style="color:${d.all_pass?'#4ade80':'#f87171'}"><b>OWASP AIVSS v1.0:</b> ${d.passed}/${d.total} PASS · table11_no_value_4=${d.invariants.table11_no_value_4} · bod2604_ok=${d.invariants.bod2604_tier_advance_ok}</span>`;
        } catch(e){ box.textContent = '❌ Lỗi: ' + e; }
      }
      async function runQuickAidrCheck(){
        const box = document.getElementById('v14QuickCheckOut');
        box.textContent = '⏳ Đang kiểm tra AIDR-Lite v2 & Negative Test RH:X...';
        try {
          const r = await fetch('/api/aidr/inventory');
          const d = await r.json();
          const av = d.aivss_v1_summary || {};
          const nt = av.rh_evidence_negative_test || {};
          box.innerHTML = `<span style="color:#4ade80"><b>${d.version}:</b> ${d.skills_summary.total} Playbooks · ${d.plugins_summary.enabled}/${d.plugins_summary.total} Plugins · Supply=${d.supply_chain_scan.status} · NEG-TEST RH=${nt.actual_rh} (${nt.pass?'PASS':'FAIL'})</span>`;
        } catch(e){ box.textContent = '❌ Lỗi: ' + e; }
      }
    </script>

    <!-- Sơ đồ Cấu trúc 5 Tầng Hiện Đại (HTML/CSS — thay thế hoàn toàn ASCII cũ) -->
    <div style="margin-bottom:14px;padding:12px;background:#020617;border:1px solid #1e293b;border-radius:10px;">
      <div style="font-size:12.5px;font-weight:700;color:#38bdf8;margin-bottom:10px;">⚡ Kiến trúc Vận hành 5 Tầng — ACEFOODS AI Security Audit v14.0 (Zero-Trust · Đã tách Colab · 0đ Local)</div>
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px;font-size:12px;line-height:1.5;">
        <div class="card" style="padding:10px;border-top:3px solid #38bdf8;background:#0f172a;">
          <b style="color:#7dd3fc;">1️⃣ Cổng Điều khiển &amp; MCP</b><br>
          • <b>Quản trị An ninh / IT SecOps</b><br>
          • Web Portal 12 Tabs (<code>:2810</code>)<br>
          • <b>Antigravity MCP</b> (<b>50 Tools</b> · Wazuh v5 · CVE EPSS/KEV)<br>
          • Telegram Bot (<code>/monitor</code>, <code>/ban</code>)
        </div>
        <div class="card" style="padding:10px;border-top:3px solid #f59e0b;background:#0f172a;">
          <b style="color:#fcd34d;">2️⃣ Phòng vệ AIDR-Lite v2</b><br>
          • Prompt Gateway (<code>ALLOW/REDACT/BLOCK</code>)<br>
          • <b>Semantic DLP Local (0đ)</b><br>
          • AI-BOM (17 Playbooks · 15 Plugins)<br>
          • Negative Test <code>rh_evidence</code> (<code>RH:X</code>)
        </div>
        <div class="card" style="padding:10px;border-top:3px solid #a855f7;background:#0f172a;">
          <b style="color:#d8b4fe;">3️⃣ Điều phối &amp; Chống ảo giác</b><br>
          • <b>Dual Graph</b> (<code>Fact → proves → Finding</code>)<br>
          • <b>Zero-Intent Planner</b> (chỉ-đọc trên <code>.3</code>)<br>
          • 6 Purple Agents · <b>27 Invariants</b><br>
          • <b>Ollama Local (0đ)</b> (<code>qwen3:30b-a3b</code>)
        </div>
        <div class="card" style="padding:10px;border-top:3px solid #ec4899;background:#0f172a;">
          <b style="color:#fbcfe8;">4️⃣ Chấm điểm OWASP AIVSS v1.0</b><br>
          • 5 chỉ số định tính: <code>LC/CP/AP/RH/ES</code><br>
          • Thang <code>A2 &gt; A1 &gt; AX &gt; A0</code> (<b>13/13 PASS</b>)<br>
          • Table 11 (<code>U</code>) &amp; Table 12 (sàn CVSS)<br>
          • <b>BOD 26-04:</b> <code>FSU→60D→14D→3D</code>
        </div>
        <div class="card" style="padding:10px;border-top:3px solid #22c55e;background:#0f172a;">
          <b style="color:#86efac;">5️⃣ Hạ tầng 7 Lớp &amp; SOC</b><br>
          • <b>8/8 Prod UP</b> · <b>10/10 Domain 200</b><br>
          • ProxyHA (ModSec 3.0.17 · CrowdSec)<br>
          • Win2025 (5 ASR · SMB Sign · SQL 44G)<br>
          • Wazuh v5 · TheHive · MISP · ZFS 30d
        </div>
      </div>
    </div>

    <!-- 4 Quy trình Vận hành Thực tế v14.0 -->
    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:10px;margin-top:10px;font-size:12.3px;line-height:1.58;">
      <div class="card" style="border-left:3px solid #38bdf8;">
        <b>📅 1. Quy trình Vận hành Sáng (5 phút)</b><br>
        • Mở <b>Tab 11 (NOC Monitor)</b> hoặc gõ <code>/monitor</code> trên Telegram → xác nhận <b>8/8</b> Server Prod UP, <b>10/10</b> Domain HTTP 200, <b>6/6</b> SOC UP.<br>
        • Xem <b>Tab 12 (Purple Team)</b> / <b>Digest 07:30</b>: kết quả quét 01:45 AM (<b>27 Invariants</b>, 100/100, bảng RAM 8 máy).<br>
        • Gõ <code>/ledger</code> xác minh sổ cái SHA-256 + Ed25519 không bị chỉnh sửa.
      </div>
      <div class="card" style="border-left:3px solid #a855f7;">
        <b>🤖 2. AI Local (0đ) &amp; Kết nối MCP Antigravity (50 Tools)</b><br>
        • <b>Đã tách Colab:</b> mọi AI Agent tự động dùng <b>Ollama Local (0đ)</b> (<code>qwen3:30b-a3b</code>).<br>
        • <b>Khi cài lại máy SIEM (<code>10.7.0.3</code>):</b><br>
        &nbsp;&nbsp;1) Lấy key: <code>sudo jq -r '.mcp_api_key' /opt/acefoods-aisecurity-v8/web/auth.json</code><br>
        &nbsp;&nbsp;2) Dán vào <code>mcp_config.json</code> (<code>AISEC_URL=http://10.7.0.3:2810</code>)<br>
        &nbsp;&nbsp;3) Test 2s: <code>python mcp/server.py --self-check</code> → <code>ok: true</code>.
      </div>
      <div class="card" style="border-left:3px solid #ec4899;">
        <b>🛡️ 3. Kiểm định AI (AIDR-Lite v2 &amp; OWASP AIVSS v1.0)</b><br>
        • Kiểm soát mọi prompt qua <code>POST /api/aidr/inspect</code> (<code>ALLOW / REDACT / BLOCK</code> + Semantic DLP 0đ).<br>
        • Chấm điểm lỗ hổng Agentic bằng <code>POST /api/aivss/score</code> (đảm bảo thiếu bằng chứng <code>RH</code> bắt buộc trả <code>RH:X</code>).<br>
        • Bấm 2 nút kiểm định nhanh phía dưới để chạy <b>AIVSS 13/13</b> &amp; <b>Negative Test RH:X</b> bất cứ lúc nào.
      </div>
      <div class="card" style="border-left:3px solid #ef4444;">
        <b>🚨 4. Công cụ SOC &amp; Ứng cứu P0 (&lt; 15 phút)</b><br>
        • <b>Wazuh v5.0:</b> <code>https://10.7.0.3/app/login</code> · <b>TheHive 5:</b> <code>http://10.7.0.3:9000/login</code><br>
        • <b>MISP (HTTPS):</b> <code>https://10.7.0.3:8443/</code> · <b>Velociraptor:</b> <code>https://10.7.0.3:8889/</code><br>
        • <b>NetAlertX:</b> <code>http://10.7.0.3:20211/</code><br>
        • <b>Ứng cứu P0:</b> <code>/soar_ban &lt;IP&gt;</code> → duyệt <code>/approve &lt;LEASE_ID&gt;</code> (Ed25519 TTL 90s) → mở Case TheHive 5.
      </div>
    </div>

    <!-- Cẩm nang 1 phút theo tình huống thực tế & Phân vai 6 AI Agents (2 tầng chuẩn) -->
    <div style="margin-top:12px;padding:12px;background:#020617;border:1px solid #334155;border-radius:10px;">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:8px;">
        <b style="color:#34d399;font-size:13.5px;">🧭 CẨM NANG 1 PHÚT THEO TÌNH HUỐNG THỰC TẾ (GẶP VIỆC GÌ → DÙNG LỆNH / TAB NÀO?)</b>
        <span style="font-size:11.5px;color:#94a3b8;">Ranh giới Human-in-the-Loop: AI chỉ đọc &amp; đề xuất · Con người duyệt mọi lệnh chặn IP / reboot</span>
      </div>
      <div style="overflow-x:auto;">
        <table style="width:100%;border-collapse:collapse;font-size:12px;">
          <thead>
            <tr style="background:#0f172a;color:#93c5fd;text-align:left;">
              <th style="padding:7px;border:1px solid #1e293b;">Tình huống thực tế</th>
              <th style="padding:7px;border:1px solid #1e293b;">Lệnh nhanh Telegram</th>
              <th style="padding:7px;border:1px solid #1e293b;">Tab trên :2810 / MCP Antigravity</th>
              <th style="padding:7px;border:1px solid #1e293b;">Ai xử lý &amp; Giới hạn an toàn</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td style="padding:6px;border:1px solid #1e293b;"><b>Kiểm tra đầu ngày (5 phút)</b></td>
              <td style="padding:6px;border:1px solid #1e293b;"><code>/monitor</code> · <code>/kernel</code> · <code>/ledger</code></td>
              <td style="padding:6px;border:1px solid #1e293b;"><b>Tab 11 (NOC)</b> · <code>aisec_noc_monitor</code></td>
              <td style="padding:6px;border:1px solid #1e293b;">Blue Agent kiểm 8/8 Server, 10/10 Domain, 6/6 SOC, quên reboot &gt;7d</td>
            </tr>
            <tr>
              <td style="padding:6px;border:1px solid #1e293b;"><b>Nghe tin có CVE mới</b> (VD: <code>CVE-2026-159651</code>)</td>
              <td style="padding:6px;border:1px solid #1e293b;"><code>/cve CVE-2026-159651</code> · <code>/wazuh</code></td>
              <td style="padding:6px;border:1px solid #1e293b;"><code>aisec_cve_triage</code> · <code>aisec_wazuh_vulnerabilities</code></td>
              <td style="padding:6px;border:1px solid #1e293b;">Zero-Key NVD + EPSS + CISA KEV Hard Override + SSVC v2 (0đ)</td>
            </tr>
            <tr>
              <td style="padding:6px;border:1px solid #1e293b;"><b>ERP / DMS / Web báo chậm hoặc lỗi</b></td>
              <td style="padding:6px;border:1px solid #1e293b;"><code>/monitor</code> · gửi ảnh chụp lỗi vào Bot</td>
              <td style="padding:6px;border:1px solid #1e293b;"><b>Tab 11</b> (độ trễ 10 Domain) · <b>Tab 8</b> (Passive HAR)</td>
              <td style="padding:6px;border:1px solid #1e293b;">Khoanh vùng DNS ngoài vs ProxyHA vs IIS/SQL (không restart mù)</td>
            </tr>
            <tr>
              <td style="padding:6px;border:1px solid #1e293b;"><b>Phát hiện IP tấn công / quét lỗ hổng</b></td>
              <td style="padding:6px;border:1px solid #1e293b;"><code>/triage</code> → <code>/soar_ban &lt;IP&gt;</code> → <code>/approve &lt;ID&gt;</code></td>
              <td style="padding:6px;border:1px solid #1e293b;"><b>TheHive 5 (:9000)</b> · <code>aisec_wazuh_alerts</code></td>
              <td style="padding:6px;border:1px solid #1e293b;"><b>Cấm chặn IP nội bộ</b> · Bắt buộc chữ ký Ed25519 dùng 1 lần (90s)</td>
            </tr>
            <tr>
              <td style="padding:6px;border:1px solid #1e293b;"><b>Kiểm định AI &amp; Skill mới trước khi cài</b></td>
              <td style="padding:6px;border:1px solid #1e293b;"><code>/aivss</code></td>
              <td style="padding:6px;border:1px solid #1e293b;"><code>aisec_aivss_fixtures</code> · <code>skill_supply_chain_guard.py</code></td>
              <td style="padding:6px;border:1px solid #1e293b;">Chống tiêm prompt &amp; chuỗi cung ứng kiểu <i>LeaderboardCoup</i> (<code>skills-lock.json</code>)</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
    <div style="margin-top:12px;border-top:1px solid #1e293b;padding-top:12px;">
      <h4 style="margin:0 0 8px 0;color:#fbbf24;">📖 HƯỚNG DẪN SỬ DỤNG &amp; QUY TRÌNH THỰC CHIẾN: THEHIVE 5 &amp; MISP (SOC ACEFOODS)</h4>
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:10px;font-size:12.2px;line-height:1.58;">
        <div class="card" style="border-left:3px solid #38bdf8;">
          <b>1️⃣ Truy cập &amp; Tài khoản (Zero-Secret)</b><br>
          • <b>MISP (bắt buộc HTTPS):</b> <code>https://10.7.0.3:8443/</code> (mở <code>http://</code> sẽ bị lỗi 400).<br>
          &nbsp;&nbsp;Email: <code>soc@acefoods.vn</code> · Mật khẩu/Key: <code>sudo cat /opt/misp/.env</code> trên <code>10.7.0.3</code>.<br>
          • <b>TheHive 5:</b> <code>http://10.7.0.3:9000/login</code> · Mật khẩu/Key: <code>sudo cat /opt/thehive5/.soc_cred</code>.<br>
          • <b>Lưu ý bản quyền:</b> TheHive 5 mặc định <i>Platinum Trial 10 ngày</i> → bấm <b>Register now</b> lấy <b>Community (0đ)</b> hoặc dùng <b>IR Case Manager miễn phí</b> ở <b>Tab 6</b>.
        </div>
        <div class="card" style="border-left:3px solid #22c55e;">
          <b>2️⃣ Quy trình MISP (Kho Tình báo IOC)</b><br>
          • <b>B1 (Feeds):</b> <i>Sync Actions → List Feeds</i> → bật &amp; <b>Fetch</b> <code>CIRCL OSINT</code> &amp; <code>Botvrij.eu</code>.<br>
          • <b>B2 (Tra cứu):</b> Gõ IP/Domain nghi vấn vào ô <b>Search Attributes</b> góc trên.<br>
          • <b>B3 (Lưu IOC):</b> <i>Event Actions → Add Event</i> → thêm <code>ip-src / domain / sha256</code> (mẫu thật: <code>Event #2</code>).<br>
          • <b>B4 (Xuất báo cáo):</b> Mở Event → cột trái <b>Download as...</b> → CSV / JSON / Suricata.
        </div>
        <div class="card" style="border-left:3px solid #a855f7;">
          <b>3️⃣ Quy trình TheHive 5 (Hồ sơ Sự cố)</b><br>
          • <b>B1 (Nhận Alert/Tạo Case):</b> Xem cảnh báo từ <code>:2810</code> (Tab <i>Alerts</i>) hoặc bấm <b>+ Create Case</b>.<br>
          • <b>B2 (Gắn dấu vết):</b> Tab <b>Observables</b> → thêm IP, domain, URL, hash độc hại.<br>
          • <b>B3 (Giao việc):</b> Tab <b>Tasks</b> → tạo bước xử lý &amp; tick <b>Completed</b> khi xong.<br>
          • <b>B4 (Đóng &amp; Xuất):</b> Bấm <b>Close Case</b> (<code>True/False Positive</code>) · ngoài danh sách bấm <b>Export list</b> (CSV/Excel).
        </div>
        <div class="card" style="border-left:3px solid #f59e0b;">
          <b>4️⃣ Phối hợp Chuẩn 1 Phút (E2E)</b><br>
          • Nhận cảnh báo Telegram (<code>ProxyHA / OpenCanary / Falco</code>)<br>
          • → Tra IP trên <b>MISP</b> (<code>https://10.7.0.3:8443</code>)<br>
          • → Đẩy/tạo Case trên <b>TheHive 5</b> (hoặc <b>Tab 6</b>)<br>
          • → Chạy <code>/soar_ban &lt;IP&gt;</code> → <code>/approve &lt;ID&gt;</code> → <code>/dfir</code><br>
          • → Kiểm tra sổ cái <code>/ledger</code> (SHA-256 + Ed25519).
        </div>
      </div>
      <div class="grid2" style="margin-top:10px;gap:10px;font-size:12px;">
        <div class="card" style="border-left:3px solid #ec4899;">
          <b>🛡️ Tính năng mới v14.0: OWASP AIVSS v1.0 · AIDR-Lite v2 · Dual Graph · OCSF v1.3</b><br>
          • <b>OWASP AIVSS v1.0:</b> <code>GET /api/aivss/fixtures</code> (<code>13/13 PASS</code>) &amp; <code>POST /api/aivss/score</code> (<code>LC/CP/AP/RH/ES</code>, <code>Table 11/12</code>, <code>BOD 26-04</code>, <code>RH:X</code>).<br>
          • <b>AIDR-Lite v2:</b> <code>GET /api/aidr/inventory</code> (<code>ASI01–ASI10</code> + Negative Test <code>RH:X</code>) &amp; <code>POST /api/aidr/inspect</code> (<code>ALLOW/REDACT/BLOCK</code>).<br>
          • <b>Dual Graph &amp; Planner:</b> <code>GET /api/graph/summary</code> (<code>Fact → proves → Finding</code>) &amp; <code>GET /api/graph/plan</code> (chỉ-đọc trên <code>.3</code>).<br>
          • <b>Semantic DLP (0đ) · OCSF-lite v1.3 · SCA Reachability:</b> lọc PII nội bộ, chuẩn hóa log đa nguồn &amp; lọc CVE gián tiếp.<br>
          <div style="margin-top:8px;display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
            <button type="button" class="btn" style="padding:4px 10px;font-size:11.5px;background:#be185d;" onclick="runQuickAivssCheck()">📐 Kiểm định AIVSS 13/13</button>
            <button type="button" class="btn" style="padding:4px 10px;font-size:11.5px;background:#0f766e;" onclick="runQuickAidrCheck()">🛡️ Kiểm tra AIDR-Lite v2 &amp; RH:X</button>
            <span id="v14QuickCheckOut" style="font-size:11.5px;color:#94a3b8;"></span>
          </div>
        </div>
        <div class="card" style="border-left:3px solid #14b8a6;">
          <b>📋 Ghi chú theo dõi định kỳ (v14.0 — 8 Máy chủ Production)</b><br>
          • <b>Windows Server 2025 (<code>.6/.7/.8</code>):</b> <code>ASR c1db55ab</code>, <code>CFA</code> &amp; <code>Network Protection</code> đang ở <b>AuditMode (2)</b> — theo dõi log Defender <code>~7 ngày</code> trên Wazuh <code>v5.0.0</code> trước khi chuyển <b>Block (1)</b>.<br>
          • <b>DB-SSE (<code>10.7.0.8</code>):</b> Đã khóa trần SQL <code>max server memory = 45056 MB (44 GB)</code> trên 56 GB RAM, <code>SMB Signing = True</code>.<br>
          • <b>VPN-Monitor (<code>10.7.0.1</code>):</b> Theo dõi dung lượng ổ đĩa định kỳ.<br>
          • <b>Tách biệt phạm vi:</b> Hệ thống Lab thử nghiệm &amp; domain ngoài phạm vi ACEFOODS tách riêng khỏi NOC/Telegram Production.
        </div>
      </div>
    </div>
  </div>
    <div class="notion-hint" data-hint-id="tab10">
      <div class="notion-hint-ico">🧭</div>
      <div class="notion-hint-body">
        <div class="notion-hint-head" onclick="toggleHint('tab10')"><span class="notion-hint-title">Bản đồ Người mới, Chọn Model AI &amp; Bộ Kiểm chuẩn 14/14</span><button type="button" class="notion-hint-toggle">Thu gọn ▾</button></div>
        <div class="notion-hint-content">
          <div><b>🎯 Dùng khi nào?</b> Lần đầu làm quen nền tảng, chọn nhanh quy trình theo nhu cầu thực tế, tra cứu Model AI phù hợp GPU/RAM hoặc tự kiểm định độ chính xác Zero-FP.</div>
          <div class="notion-hint-steps"><b>⚡ 3 bước nhanh:</b> 1) Chọn 1 tình huống bên dưới để nhảy thẳng tới đúng Tab → 2) Bấm <b>🧪 Chạy Kiểm chuẩn Hệ thống (14/14)</b> xác nhận <code>STRICT_0_LEAKS_VERIFIED_OK</code> → 3) Bật/tắt nút <b>💡 Gợi ý</b> trên Header tùy thói quen.</div>
          <div class="notion-hint-tip"><b>💡 Mẹo:</b> Nếu đã ẩn khung Checklist 5 bước ở Tab 1, bấm <a href="#" onclick="showOnboardCard();jumpToTab('projects');return false">Mở lại Checklist 5 bước người mới</a> bất cứ lúc nào.</div>
        </div>
      </div>
    </div>
    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:12px;padding:10px 12px;background:#0f172a;border:1px solid #0284c7;border-radius:8px">
        <div><b style="color:#38bdf8">🧪 Bộ Kiểm chuẩn Tự động (v14.0 Calibration Labs — 14/14 Zero-FP &amp; STRICT_0_LEAKS)</b><br><span style="font-size:12px;color:#94a3b8">Kiểm định tự động 14 động cơ: YARA, TLS Android, Mail, ARTEX Guardrails, RoE Gate, Evidence Parser, Passive HAR, Plugin Sandbox, OPPLAN, Hostile XSS/Excel, AI Supply-Chain/CBOM, Ed25519, ARTEX Bridge &amp; Edge/Ransomware/Redis/MSSQL.</span></div>
        <button class="btn btn-ai" onclick="runCalibration()">🧪 Chạy Kiểm chuẩn Hệ thống (14/14)</button>
      </div>
      <div id="calOut" class="hidden" style="margin-bottom:12px"></div>
      <h2>0. Hôm Nay Bạn Muốn Làm Gì? (Chọn nhanh theo Tình huống)</h2>
      <div class="role-grid">
        <div class="role-card"><div><b>💻 Quét Mã nguồn / Server Linux-Windows</b><div style="font-size:12px;color:#94a3b8;margin-top:4px">Quét 22 hệ sinh thái (SAST, Secret, Trivy OS/App CVE, YARA, AI 3-Agent).</div></div><button class="btn btn-primary" onclick="jumpToTab('projects')">Đi tới Tab 1 →</button></div>
        <div class="role-card"><div><b>🌊 Kiểm toán ERP / Production (0% Rủi ro)</b><div style="font-size:12px;color:#94a3b8;margin-top:4px">Phân tích thụ động file <code>.har</code> (Chrome F12), Nginx JSON log &amp; OpenAPI tìm Shadow API, lộ PII/Token.</div></div><button class="btn btn-green" onclick="jumpToTab('passive')">Đi tới Tab 8 →</button></div>
        <div class="role-card"><div><b>🛡️ Khóa phạm vi RoE &amp; Độ phủ OWASP ASVS</b><div style="font-size:12px;color:#94a3b8;margin-top:4px">Bật Deny-Wins chống quét nhầm mục tiêu và theo dõi cây kiểm toán ATT chuẩn OWASP ASVS 4.0.</div></div><button class="btn btn-primary" onclick="jumpToTab('att')">Đi tới Tab 7 →</button></div>
        <div class="role-card"><div><b>🌐 Soi Bề mặt Web / Mail / TLS Android</b><div style="font-size:12px;color:#94a3b8;margin-top:4px">Chạy Katana + Nuclei Safe + Nmap TLS, kiểm tra SPF/DKIM/DMARC &amp; chuỗi chứng chỉ Android.</div></div><button class="btn btn-ai" onclick="jumpToTab('katana')">Đi tới Tab 5 →</button></div>
        <div class="role-card"><div><b>🧩 Tự thêm Rule nóng không cần Restart</b><div style="font-size:12px;color:#94a3b8;margin-top:4px">Nạp rule YAML/Python riêng qua AST Sandbox, áp dụng ngay lập tức không gián đoạn cổng 2810.</div></div><button class="btn btn-gray" onclick="jumpToTab('plugins')">Đi tới Tab 9 →</button></div>
      </div>
      <h2>1. Bản Đồ Toàn Bộ 12 Tab Trên Web Portal (v14.0)</h2>
      <table>
        <thead><tr><th style="width:18%">Tab</th><th style="width:26%">Chức năng chính</th><th>Cách thao tác nhanh &amp; Đầu ra</th></tr></thead>
        <tbody>
          <tr><td><b>1. Dự án &amp; Quét</b></td><td>Quản lý Dự án &amp; SAST/CVE/AI (22 Hệ sinh thái)</td><td>Bấm <code>+ Tạo dự án mới</code> (1-Line Push / Upload ZIP / Git / Agentless SSH để trống đường dẫn để tự dò) &rarr; bấm <b>Quét nhanh</b> (~30–60s) hoặc <b>Kiểm toán AI sâu</b>.</td></tr>
          <tr><td><b>2. Kết nối &amp; Collector</b></td><td>Thu thập 1-dòng chuẩn CISOfy/Lynis (0–100đ)</td><td>Chạy 1 dòng <code>win_collector.ps1</code> / <code>linux_collector.sh</code> chỉ-đọc trên máy đích &rarr; tự chấm Hardening Index, đẩy về cổng 2810 và chạy AI Audit.</td></tr>
          <tr><td><b>3. So sánh Bản vá</b></td><td>Patch-Diff &amp; Variant Analysis</td><td>Dán <code>git diff</code> trước khi merge PR để AI local săn lỗi hồi quy bảo mật (Security Regression) và biến thể tương tự.</td></tr>
          <tr><td><b>4. Tiến trình &amp; Log</b></td><td>Theo dõi Live Log, Resume &amp; Lịch quét</td><td>Theo dõi tiến độ <code>%</code>, dừng/tiếp tục/chạy lại job, cài lịch quét định kỳ và cảnh báo Telegram Delta Alert.</td></tr>
          <tr><td><b>5. Bề mặt Web</b></td><td>Outside-In, OSINT, TLS Android &amp; Mail Audit</td><td>Chạy Katana + httpx + Nuclei Safe (<code>10 req/s</code>) + Nmap TLS + Subfinder; kiểm tra SPF/DKIM/DMARC/DNSBL và TLS Cross-Chain Android.</td></tr>
          <tr><td><b>6. Báo cáo &amp; Xuất file</b></td><td>CIS/Lynis Scorecard, Purple AI, Storyline &amp; Xuất file</td><td>Xem báo cáo, dựng <b>Storyline Dual-Graph</b>, hỏi đáp <b>Purple AI Threat Hunter</b>, triage Zero-FP và xuất <b>PDF A4 / Excel 7 Sheet / SARIF 2.1.0 / SBOM CycloneDX</b>.</td></tr>
          <tr><td><b>7. ATT &amp; RoE Gate</b></td><td>Khóa phạm vi (Deny-Wins) &amp; OWASP ASVS ATT</td><td>Cấu hình Allowed/Denied IP/CIDR/Domain (Strict Mode) trong SQLite; tạo <b>Audit Task Tree</b> và đồng bộ tự động từ <b>Evidence Pack</b> (nén 60–90% token).</td></tr>
          <tr><td><b>8. Passive HAR &amp; OPPLAN</b></td><td>Passive Auditor (0% tải) &amp; 11 Module Chuyên sâu</td><td>Nạp <code>.har</code> / Nginx JSON / OpenAPI, chạy <b>OPPLAN</b>, <b>AI Supply-Chain &amp; CBOM/PQC</b>, <b>LLM Guardrail</b>, <b>Velociraptor DFIR</b>, <b>MISP IOC</b>, <b>IR Case</b>, <b>SMB/AD</b>, <b>AI Labyrinth</b>, <b>The Stele</b>, <b>Web X-Ray</b> &amp; <b>NetAlertX</b>.</td></tr>
          <tr><td><b>9. Plugin Store</b></td><td>Tải nóng 15 Rule YAML / Sandboxed Python</td><td>Thêm, bật/tắt, xóa rule kiểm toán ngay trên Web UI (có <b>AST Sandbox</b> chặn <code>os/subprocess/eval/exec</code>), hiệu lực tức thì không cần restart 2810.</td></tr>
          <tr><td><b>10. Hướng dẫn</b></td><td>Kiến trúc v14.0, 5 Mindmap, SOP &amp; Calibration 14/14</td><td>Xem 5 sơ đồ Draw.io phóng to, hướng dẫn 1 phút theo tình huống, kiểm tra <b>OWASP AIVSS 13/13</b>, <b>AIDR-Lite v2</b> và <b>Calibration 14/14</b>.</td></tr>
          <tr><td><b>11. NOC Monitor</b></td><td>Giám sát 24/7 (8 Prod · 10 Domain · 6 SOC · Kernel)</td><td>Theo dõi CPU/RAM/Disk/TCP, phiên bản Kernel &amp; cảnh báo quên reboot (&gt;7 ngày), hạn SSL 10 domain và sức khỏe 6 dịch vụ SOC trên <code>10.7.0.3</code>.</td></tr>
          <tr><td><b>12. Purple Team</b></td><td>Điều phối 6 Agents Red/Blue &amp; Báo cáo 01:45 AM</td><td>Chạy kiểm thử phòng thủ an toàn 7 lớp, đối chiếu <b>27 Infra-Invariants</b>, sổ cái <b>Ed25519 Audit Ledger</b>, xuất báo cáo Tab 6 (<code>v14.md</code>) và gửi digest Telegram.</td></tr>
        </tbody>
      </table>
    </div>
    <div class="card">
      <h2>2. Hiểu Đúng Về GPU (8 GB VRAM) vs RAM (32 GB) &amp; 6 Model AI Thực Tế</h2>
      <div class="tip-box">
        <b>Cơ chế nạp Model của Ollama trên máy chủ AI Audit (RTX 3050 8 GB VRAM + 32 GB RAM + Core i7-12700F):</b><br>
        • Bộ nhớ tốc độ siêu nhanh của card đồ họa là <b>8 GB VRAM</b>. Model nào nhỏ hơn 8 GB sẽ nạp <b>100% vào GPU</b> &rarr; chạy rất nhanh.<br>
        • Model nào lớn hơn 8 GB sẽ <b>chạy lai (Hybrid GPU + RAM)</b>: Ollama nạp tối đa phần lớn vào 8 GB VRAM, phần dư còn lại <b>tự tràn sang 32 GB RAM hệ thống</b> (CPU xử lý phần tràn này). Nhờ 32 GB RAM máy bạn chạy được đầy đủ cả các model 14B–30B mà không bị thiếu bộ nhớ, nhưng phần chạy qua RAM sẽ chậm hơn 100% GPU.
      </div>
      <table>
        <thead><tr><th>Model AI thực tế (Ollama Local)</th><th>Dung lượng</th><th>Cách chạy trên RTX 3050 (8GB) + 32GB RAM</th><th>Khuyến nghị sử dụng</th></tr></thead>
        <tbody>
          <tr><td><code>deepseek-v4-pro-9b-32k:latest</code></td><td>6.0 GB</td><td><b>100% GPU (VRAM)</b> — Rất nhanh · 32K ctx</td><td><b>Khuyến nghị mặc định (v14.0):</b> Cửa sổ ngữ cảnh 32K, đọc báo cáo dài &amp; code cực sâu trên 8 GB VRAM</td></tr>
          <tr><td><code>deepseek-v4-pro-9b:latest</code></td><td>6.0 GB</td><td><b>100% GPU (VRAM)</b> — Rất nhanh</td><td>Bản tiêu chuẩn DeepSeek 9B tối ưu tốc độ trên GPU 8 GB</td></tr>
          <tr><td><code>qwen3-vl:8b</code></td><td>5.8 GB</td><td><b>100% GPU (VRAM)</b> — Rất nhanh</td><td><b>Mặc định hằng ngày</b> cho Kiểm toán sâu, Purple AI &amp; Katana AI</td></tr>
          <tr><td><code>qwen2.5vl:7b</code></td><td>6.0 GB</td><td><b>100% GPU (VRAM)</b> — Rất nhanh</td><td>Model nhẹ dự phòng, phản hồi tức thì</td></tr>
          <tr><td><code>deepseek-r1:14b</code></td><td>9.0 GB</td><td><b>~75% GPU + ~25% RAM</b> — Khá nhanh</td><td><b>Model Phản biện (Critic)</b> lọc báo động giả &amp; So sánh Bản vá (Patch-Diff)</td></tr>
          <tr><td><code>qwen3:30b-a3b</code> (MoE)</td><td>18.0 GB</td><td><b>~35% GPU + ~65% RAM</b> — Trung bình</td><td>Kiến trúc MoE (chỉ kích hoạt 3B/token) — Kiểm toán sâu mã nguồn lõi (API, ERP, Auth)</td></tr>
          <tr><td><code>gemma3:27b</code> (Dense)</td><td>17.0 GB</td><td><b>~35% GPU + ~65% RAM</b> — Chậm</td><td>Kiến trúc Dense (kích hoạt đủ 27B/token) — Phù hợp chạy qua đêm / tổng hợp sâu</td></tr>
          <tr><td><code>qwen3-vl:30b</code> (MoE+VL)</td><td>19.0 GB</td><td><b>~35% GPU + ~65% RAM</b> — Trung bình</td><td>Bản 30B đa phương thức (code + hình ảnh)</td></tr>
        </tbody>
      </table>
    </div>
    <div class="card">
      <h2>3. Lưu Ý Bảo Mật &amp; Mẹo Vận Hành</h2>
      <ul style="line-height:1.8;color:#cbd5e1;padding-left:20px;margin:0">
        <li><b>Cảnh báo ClickFix của uBlock Origin khi bấm Sao chép ở Tab 2:</b> Dùng ngay nút <b>Tải file <code>win_collector.ps1</code> / <code>linux_collector.sh</code></b> để tải trực tiếp và chạy, hoặc tắt uBlock riêng cho địa chỉ IP nội bộ của trang Audit.</li>
        <li><b>Cuộn đọc Nhật ký (Tab 4):</b> Khi bạn lăn chuột lên đọc log cũ, hệ thống giữ nguyên vị trí không tự kéo xuống; bấm <b>Xuống cuối log</b> để quay lại dòng mới nhất.</li>
        <li><b>Quyền hạn quét:</b> Chỉ thực hiện kiểm toán và chạy Katana/SSH trên các máy chủ, ứng dụng và tên miền thuộc quyền sở hữu hợp pháp hoặc được cấp phép.</li>
      </ul>
    </div>
  </div>

  <!-- TAB 7: AUDIT TASK TREE (ATT) & ROE POLICY GATE (v7.5.1) -->
  <div id="tab-att" class="hidden">
    <div class="notion-hint hint-amber" data-hint-id="tab7">
      <div class="notion-hint-ico">🛡️</div>
      <div class="notion-hint-body">
        <div class="notion-hint-head" onclick="toggleHint('tab7')"><span class="notion-hint-title">Khóa phạm vi an toàn (RoE Gate) &amp; Theo dõi độ phủ OWASP ASVS (ATT)</span><button type="button" class="notion-hint-toggle">Thu gọn ▾</button></div>
        <div class="notion-hint-content">
          <div><b>🎯 Dùng khi nào?</b> Bước chuẩn bị nên làm trước khi quét doanh nghiệp: khóa danh sách IP/Domain được phép (chặn quét nhầm) và dùng cây kiểm toán <b>ATT</b> <span class="hint-tip" tabindex="0" data-tip="Audit Task Tree (lấy cảm hứng từ PentestGPT): lưu trí nhớ dài hạn các hạng mục kiểm toán OWASP ASVS 4.0 đã PASS/FAIL/PENDING để không bỏ sót kiểm thử.">?</span> theo dõi tiến độ.</div>
          <div class="notion-hint-steps"><b>⚡ 3 bước nhanh:</b> 1) Nhập Domain/CIDR được phép (VD: <code>*.acefoods.vn, 10.7.0.0/24</code>) → bấm <b>Lưu Chính sách RoE</b> → 2) Bấm <b>+ Tạo ATT mới</b> ở khung dưới → 3) Chọn 1 đợt báo cáo đã quét rồi bấm <b>⚡ Đồng bộ từ Evidence Pack</b>.</div>
          <div class="notion-hint-tip"><b>💡 Mẹo an toàn:</b> Bật <b>Strict Mode</b> <span class="hint-tip" tabindex="0" data-tip="Khi bật Strict Mode, mọi lệnh quét từ cả Web UI lẫn 50 MCP Tools sẽ bị từ chối (HTTP 403) nếu mục tiêu không nằm trong danh sách Allowed.">?</span> để khóa cứng phạm vi cho cả Web UI và AI Agent qua MCP.</div>
        </div>
      </div>
    </div>
    <div class="card">
      <h2>🛡️ Cổng Kiểm Soát Phạm Vi (RoE Policy Gate — Deny-Wins)</h2>
      <p style="color:#94a3b8;font-size:13px;margin-top:0">Bắt buộc kiểm tra mọi lệnh quét từ Web UI &amp; MCP Server. Hỗ trợ Domain, Wildcard (<code>*.acefoods.vn</code>), IP và CIDR (<code>10.7.0.0/24</code>).</p>
      <div class="row">
        <div><label>Tên Chính sách RoE</label><input id="roeName" value="default-enterprise-roe"></div>
        <div><label>Mục tiêu Được phép (Allowed — cách nhau dấu phẩy)</label><input id="roeAllow" placeholder="erp.acefoods.vn, *.acefoods.vn, 10.7.0.0/24"></div>
      </div>
      <div class="row" style="margin-top:8px">
        <div><label>Mục tiêu Cấm tuyệt đối (Denied — Deny-Wins)</label><input id="roeDeny" placeholder="169.254.169.254, gov.vn"></div>
        <div style="display:flex;align-items:flex-end;gap:12px">
          <label style="display:flex;align-items:center;gap:6px;margin:0"><input type="checkbox" id="roeStrict" style="width:auto"> Bật Strict Mode (Chặn mặc định ngoài Allowed)</label>
          <button class="btn btn-primary" onclick="saveRoePolicy()">Lưu Chính sách RoE</button>
          <button class="btn btn-gray" onclick="loadRoePanel()">Tải lại</button>
        </div>
      </div>
      <div id="roeStatusMsg" style="margin-top:8px;font-size:12px;color:#4ade80"></div>
      <details style="margin-top:10px"><summary style="cursor:pointer;color:#38bdf8;font-size:13px">Nhật ký Quyết định RoE Gate gần nhất (ALLOW / DENY)</summary>
        <div id="roeLogBox" style="margin-top:8px;max-height:220px;overflow:auto"></div>
      </details>
    </div>

    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:10px">
        <h2 style="margin:0">🌳 Audit Task Tree (ATT — OWASP ASVS 4.0 Coverage)</h2>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <input id="attNewName" placeholder="Tên đợt kiểm toán (VD: ERP Q4)" style="width:220px">
          <input id="attNewTarget" placeholder="Target (VD: erp.acefoods.vn)" style="width:180px">
          <button class="btn btn-green" onclick="createAttTree()">+ Tạo ATT mới</button>
        </div>
      </div>
      <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:12px">
        <select id="attSel" style="max-width:340px" onchange="renderSelectedAtt()"></select>
        <select id="attSyncFolder" style="max-width:300px"></select>
        <button class="btn btn-ai" onclick="syncSelectedAtt()">⚡ Đồng bộ từ Evidence Pack</button>
        <button class="btn btn-danger" onclick="deleteSelectedAtt()">Xóa ATT</button>
      </div>
      <div id="attSummaryBar" style="margin-bottom:10px;font-size:13px"></div>
      <div id="attTreeContainer"></div>
    </div>
  </div>

  <!-- TAB 8: PASSIVE FLOW / HAR / LOG AUDITOR & OPPLAN ORCHESTRATOR (v7.5.1) -->
  <div id="tab-passive" class="hidden">
    <div class="notion-hint hint-green" data-hint-id="tab8">
      <div class="notion-hint-ico">🌊</div>
      <div class="notion-hint-body">
        <div class="notion-hint-head" onclick="toggleHint('tab8')"><span class="notion-hint-title">Kiểm toán Production 0% rủi ro (Passive HAR/Log) &amp; Điều phối Đa-Agent OPPLAN</span><button type="button" class="notion-hint-toggle">Thu gọn ▾</button></div>
        <div class="notion-hint-content">
          <div><b>🎯 Dùng khi nào?</b> Khi cần kiểm toán <b>ERP / hệ thống Production nhạy cảm</b> không thể bắn request quét trực tiếp — chỉ cần nạp file <code>.har</code> (xuất từ Chrome F12) hoặc Nginx JSON log để phát hiện 16+ lỗi logic &amp; rò rỉ dữ liệu.</div>
          <div class="notion-hint-steps"><b>⚡ 3 bước nhanh:</b> 1) Trên Chrome mở <code>F12 → Network</code>, thao tác duyệt web bình thường rồi bấm <b>Export HAR</b> → 2) Chọn file <code>.har</code> (kèm OpenAPI spec nếu muốn săn Shadow API) rồi bấm <b>🔍 Chạy Passive Auditor</b> → 3) Hoặc chọn <code>audit_skills</code> ở khung dưới và bấm <b>🚀 Khởi chạy OPPLAN</b> <span class="hint-tip" tabindex="0" data-tip="Hợp đồng điều phối đa-agent phòng thủ (Decepticon-style): chạy nối tiếp Passive Auditor + Evidence Parser + Cross-Layer Storyline Dual-Graph + tự đồng bộ OWASP ASVS ATT.">?</span>.</div>
          <div class="notion-hint-tip"><b>💡 Mẹo an toàn:</b> 0% tải lên máy chủ Production; mọi JWT, API Key, CCCD phát hiện đều tự động che giấu (redacted) trước khi lưu báo cáo.</div>
        </div>
      </div>
    </div>
    <div class="card">
      <h2>🌊 Passive Flow / HAR / Nginx JSON / OpenAPI Auditor (0% Tác động Production)</h2>
      <p style="color:#94a3b8;font-size:13px;margin-top:0">Nạp file <code>.har</code> (Chrome/Firefox DevTools), Nginx JSON Access Log (<code>erp_access.json</code>) hoặc OpenAPI/Swagger để phát hiện thụ động 16+ nhóm lỗi: JWT/API Key/CCCD, Shadow API, Cookie yếu, CORS, Stack Trace IIS/.NET/Spring/Django.</p>
      <div class="row">
        <div><label>Tên mục tiêu (kiểm tra qua RoE Gate)</label><input id="pasTarget" placeholder="erp.acefoods.vn"></div>
        <div><label>Định dạng đầu vào</label>
          <select id="pasFormat">
            <option value="auto">Tự động nhận diện (Auto)</option>
            <option value="har">HAR (Chrome/Firefox DevTools)</option>
            <option value="nginx_json">Nginx JSON Access Log</option>
            <option value="openapi">OpenAPI / Swagger (JSON/YAML)</option>
          </select>
        </div>
      </div>
      <div style="margin-top:8px">
        <label>Tải file .har / .json / .log hoặc dán nội dung bên dưới</label>
        <input type="file" id="pasFile" accept=".har,.json,.log,.yaml,.yml,.txt" onchange="loadFileIntoTextarea(this,'pasInput')" style="margin-bottom:6px">
        <textarea id="pasInput" rows="6" placeholder='Dán nội dung .har, Nginx JSON Access Log, hoặc OpenAPI YAML/JSON...'></textarea>
      </div>
      <div style="margin-top:8px">
        <label>OpenAPI / Swagger Spec (tùy chọn — dùng để đối chiếu phát hiện Shadow API)</label>
        <textarea id="pasOpenApi" rows="3" placeholder='{"openapi":"3.0.0","paths":{"/api/v1/health":{"get":{}}}}'></textarea>
      </div>
      <div style="margin-top:10px;display:flex;gap:10px;flex-wrap:wrap">
        <button class="btn btn-green" onclick="runPassiveAuditUI()">🔍 Chạy Passive Auditor (0% Impact)</button>
      </div>
      <div id="pasResult" class="md" style="margin-top:14px"></div>
    </div>

    <div class="card">
      <h2>🧠 OPPLAN Multi-Agent Orchestrator &amp; Thư viện <code>audit_skills/*.md</code></h2>
      <p style="color:#94a3b8;font-size:13px;margin-top:0">Điều phối đa-agent phòng thủ (Passive + Evidence Parser + Cross-Layer Storyline Dual-Graph + ATT Sync) gắn tri thức chuyên ngành.</p>
      <div class="row">
        <div><label>Mục tiêu OPPLAN (Objective)</label><input id="oppObj" value="Kiểm toán phòng thủ toàn diện ERP & API"></div>
        <div><label>Target (Domain/IP)</label><input id="oppTarget" placeholder="erp.acefoods.vn"></div>
      </div>
      <div class="row" style="margin-top:8px">
        <div><label>Gắn vào thư mục báo cáo có sẵn (tùy chọn — để nối chéo với SAST)</label><select id="oppFolder"></select></div>
        <div><label>Chọn bộ kỹ năng (<code>audit_skills/*.md</code>)</label><div id="oppSkillsBox" style="display:flex;flex-wrap:wrap;gap:8px;margin-top:4px"></div></div>
      </div>
      <div style="margin-top:10px">
        <button class="btn btn-ai" onclick="runOpplanUI()">🚀 Khởi chạy OPPLAN Multi-Agent</button>
      </div>
      <div id="oppResult" class="md" style="margin-top:14px"></div>
    </div>

    <div class="card">
      <h2>🔐 AI Supply-Chain (Agent Config / Pickle Backdoor), NVIDIA SkillSpector &amp; CBOM/PQC (v14.0)</h2>
      <p style="color:#94a3b8;font-size:13px;margin-top:0">Quét tĩnh (0 thực thi) phát hiện ký tự Unicode BiDi ẩn trong <code>.cursorrules</code>/<code>CLAUDE.md</code>/<code>.mcp.json</code>, mã độc Pickle trong <code>.pkl</code>/<code>.pt</code>, <code>postinstall</code> độc hại, <b>NVIDIA/SkillSpector (71 rules · 17 nhóm: MCP LP1–LP4, TP1–TP4, SC10, OSV.dev)</b> và kiểm kê mật mã Hậu lượng tử (CycloneDX CBOM + PQC Score 0–100).</p>
      <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
        <select id="supProjSel" style="max-width:340px"></select>
        <button class="btn btn-ai" onclick="runAiSupplyAuditUI()">🤖 Quét AI Supply-Chain &amp; Model</button>
        <button class="btn btn-green" onclick="runSkillspectorAuditUI()">🔬 Quét Skill / MCP (NVIDIA SkillSpector)</button>
        <button class="btn btn-primary" onclick="runCbomPqcAuditUI()">🔐 Kiểm kê CBOM &amp; PQC Score</button>
      </div>
      <div id="supResult" class="md" style="margin-top:12px"></div>
    </div>

    <div class="card">
      <h2>🛡️ Quét Lỗ Hổng AI / LLM &amp; Guardrail (NVIDIA garak + Promptfoo — v14.0)</h2>
      <p style="color:#94a3b8;font-size:13px;margin-top:0">Kiểm toán phòng thủ các mô hình LLM / Chatbot / RAG / MCP nội bộ theo chuẩn <b>OWASP LLM Top 10</b> (Prompt Injection, System Prompt Leakage, PII Leak, Jailbreak) và <b>tự động xả 100% VRAM GPU</b> ngay khi quét xong. <span id="llmToolsBadge" style="color:#38bdf8"></span></p>
      <div class="row" style="margin-top:8px">
        <div><label>Model AI / LLM mục tiêu</label><input id="llmAuditModel" value="deepseek-v4-pro-9b-32k:latest" placeholder="VD: deepseek-v4-pro-9b-32k:latest"></div>
        <div><label>Endpoint (Ollama / OpenAI-compatible)</label><input id="llmAuditEndpoint" value="http://10.7.0.19:11434" placeholder="http://10.7.0.19:11434"></div>
      </div>
      <div class="row" style="margin-top:8px">
        <div><label>Bộ công cụ (Engine)</label><select id="llmAuditEngine"><option value="promptfoo">Promptfoo (Nhanh — Guardrail RAG/MCP/OWASP)</option><option value="garak">NVIDIA garak (Quét sâu mô hình LLM)</option><option value="both">Cả hai (Promptfoo + NVIDIA garak)</option></select></div>
        <div><label>Bộ bài kiểm (Profile)</label><select id="llmAuditProfile"><option value="quick">Quick Baseline (1–2 phút)</option><option value="owasp-llm">OWASP LLM Top 10 (Đầy đủ)</option><option value="rag-mcp">RAG Indirect Injection &amp; MCP Tool Guard</option></select></div>
      </div>
      <div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap">
        <button class="btn btn-ai" onclick="runLlmSecurityAuditUI()">🛡️ Chạy Kiểm Toán AI/LLM (Tự xả VRAM)</button>
      </div>
      <div id="llmAuditResult" class="md" style="margin-top:12px"></div>
    </div>

    <div class="card">
      <h2>🦖 Velociraptor DFIR &amp; Live Threat Hunting (Go — v14.0)</h2>
      <p style="color:#94a3b8;font-size:13px;margin-top:0">Săn mối đe dọa thời gian thực bằng truy vấn <b>VQL chỉ-đọc</b> (Ransomware, Persistence, Deleted Binaries, Listening Ports) bằng binary Go siêu nhẹ (~50MB RAM, 0 VRAM) hoặc tạo gói <b>Offline Collector không cần cài Agent</b> cho máy chủ Windows/IIS &amp; Linux. <span id="veloToolsBadge" style="color:#38bdf8"></span></p>
      <div class="row" style="margin-top:8px">
        <div><label>Bộ săn mối đe dọa VQL (Read-Only)</label><select id="veloPackSel"><option value="win_ransomware_persistence">Windows Ransomware &amp; Persistence Triage (Native Go)</option><option value="linux_dfir_triage">Linux DFIR Triage (Deleted Binaries, Sockets, Cron — Native Linux)</option></select></div>
        <div><label>Truy vấn VQL tùy chỉnh (tùy chọn — chỉ SELECT/LET)</label><input id="veloCustomVql" placeholder="VD: SELECT Pid, Name, CommandLine FROM pslist() LIMIT 20"></div>
      </div>
      <div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap">
        <button class="btn btn-primary" onclick="runVelociraptorHuntUI()">🦖 Chạy VQL Threat Hunt ngay</button>
        <button class="btn btn-muted" onclick="genVeloOfflineCollectorUI('windows')">📦 Tạo Offline Collector (Windows/IIS)</button>
        <button class="btn btn-muted" onclick="genVeloOfflineCollectorUI('linux')">📦 Tạo Offline Collector (Linux)</button>
      </div>
      <div id="veloResult" class="md" style="margin-top:12px"></div>
    </div>

    <div class="card">
      <h2>🌐 Threat Intelligence &amp; MISP IOC Connector (SQLite Nhẹ — v14.0)</h2>
      <p style="color:#94a3b8;font-size:13px;margin-top:0">Đồng bộ kho IOC quốc tế (<b>Abuse.ch Feodo C2</b>, <b>URLhaus</b>, <b>CISA KEV</b> + tùy chọn <b>MISP REST API</b>) vào SQLite (tốn 0MB RAM thêm) và đối chiếu tức thì với bất kỳ báo cáo nào trên <code>2810</code>. <span id="mispStatsBadge" style="color:#38bdf8"></span></p>
      <div class="row" style="margin-top:8px">
        <div><label>MISP Server URL (tùy chọn)</label><input id="mispUrl" placeholder="VD: https://misp.internal (để trống nếu chỉ dùng feed mở)"></div>
        <div><label>MISP API Key (tùy chọn)</label><input id="mispKey" type="password" placeholder="Authorization Key của MISP"></div>
      </div>
      <div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap;align-items:center">
        <button class="btn btn-primary" onclick="syncMispFeedsUI()">🔄 Đồng bộ Kho IOC (Feodo + URLhaus + KEV + MISP)</button>
        <button class="btn btn-ai" onclick="matchMispReportUI()">🔍 Đối chiếu IOC trên Báo cáo đang chọn (OPPLAN)</button>
      </div>
      <div id="mispResult" class="md" style="margin-top:12px"></div>
    </div>

    <div class="card">
      <h2>🐝 Quản Lý Sự Cố (IR Case Manager) &amp; TheHive 5 Webhook (v14.0)</h2>
      <p style="color:#94a3b8;font-size:13px;margin-top:0">Theo dõi vòng đời sự cố (<code>Open → Investigating → Contained → Closed</code>) ngay trên SQLite (không tốn 8–12GB RAM của cụm Cassandra/ES) và xuất chuẩn <b>TheHive 5 Alert Webhook</b> (<code>/api/v1/alert</code>) bất cứ lúc nào.</p>
      <div class="row" style="margin-top:8px">
        <div><label>Tiêu đề sự cố mới</label><input id="irTitle" placeholder="VD: Lệch cấu hình Virtual Patch trên 10.7.0.5"></div>
        <div><label>Mức độ</label><select id="irSev"><option value="CRITICAL">CRITICAL</option><option value="HIGH" selected>HIGH</option><option value="MEDIUM">MEDIUM</option><option value="LOW">LOW</option></select></div>
      </div>
      <div class="row" style="margin-top:8px">
        <div><label>Observables (IP / Domain / CVE cách nhau dấu phẩy)</label><input id="irObs" placeholder="VD: 10.7.0.5, 10.7.0.21, CVE-2026-142748"></div>
        <div><label>TheHive 5 URL (tùy chọn khi xuất Webhook)</label><input id="thehiveUrl" placeholder="http://soc-thehive:9000 (để trống = xem JSON chuẩn)"></div>
      </div>
      <div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap">
        <button class="btn btn-ai" onclick="createIrCaseUI()">➕ Tạo IR Case mới</button>
        <button class="btn btn-muted" onclick="loadIrCasesUI()">📋 Làm mới danh sách Case</button>
      </div>
      <div id="irCasesBox" style="margin-top:12px"></div>
    </div>

    <div class="card">
      <h2>🏛️ Kiểm Toán Phòng Thủ SMB / LDAP / Active Directory Chỉ-Đọc (PingCastle — v14.0)</h2>
      <p style="color:#94a3b8;font-size:13px;margin-top:0">Thay thế an toàn 100% cho NetExec trên mạng Production: <b>0 brute-force, 0 khóa tài khoản AD</b> — kiểm tra chỉ-đọc SMBv1, SMB Signing (chống NTLM Relay), LDAP 389 vs LDAPS 636, RDP và nạp báo cáo XML từ <b>PingCastle</b>.</p>
      <div class="row" style="margin-top:8px">
        <div><label>IP hoặc dải mạng LAN cần kiểm tra SMB/LDAP chỉ-đọc</label><input id="smbTarget" value="10.7.0.0/24"></div>
        <div style="display:flex;align-items:flex-end;gap:8px">
          <button class="btn btn-primary" onclick="runSmbAdPostureUI()">🏛️ Quét SMB / LDAP / RDP Chỉ-Đọc</button>
        </div>
      </div>
      <div style="margin-top:8px">
        <label>Hoặc dán nội dung XML PingCastle (<code>ad_hc_*.xml</code>) để phân tích điểm rủi ro Active Directory</label>
        <textarea id="pingcastleXml" rows="3" placeholder="<HealthcheckData>...</HealthcheckData>"></textarea>
        <button class="btn btn-muted" style="margin-top:6px" onclick="importPingcastleUI()">🏰 Phân tích PingCastle XML</button>
      </div>
      <div id="smbAdResult" class="md" style="margin-top:12px"></div>
    </div>

    <div class="card">
      <h2>🌀 AI Labyrinth — Mê Cung Đánh Lừa Bot &amp; AI Scraper (Nginx + CrowdSec — v14.0)</h2>
      <p style="color:#94a3b8;font-size:13px;margin-top:0">Học tinh hoa từ <b>Cloudflare AI Labyrinth</b>: sinh sẵn bộ mê cung HTML tĩnh (<code>noindex, nofollow</code>, 0 tốn GPU/CPU trên Production) + Snippet <b>Nginx Tarpit</b> (<code>limit_rate 2k;</code>) + Kịch bản <b>CrowdSec Zero-FP Auto-Ban</b> cho <code>10.7.0.5</code> &amp; <code>10.7.0.21</code>.</p>
      <div class="row" style="margin-top:8px">
        <div><label>Đường dẫn Mê cung (Prefix)</label><input id="labPrefix" value="/_archive-ref"></div>
        <div><label>Số trang mồi tĩnh (8–128)</label><input id="labPages" type="number" value="32" min="8" max="128"></div>
      </div>
      <div class="row" style="margin-top:8px">
        <div><label>Tốc độ Tarpit Nginx (làm chậm bot)</label><input id="labRate" value="2k"></div>
        <div><label>Thời gian CrowdSec Auto-Ban</label><input id="labBan" value="24h"></div>
      </div>
      <div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap">
        <button class="btn btn-ai" onclick="genAiLabyrinthUI()">🌀 Sinh Gói AI Labyrinth (Nginx + CrowdSec ZIP)</button>
      </div>
      <div id="labResult" class="md" style="margin-top:12px"></div>
    </div>

    <div class="card">
      <h2>🏛️ Bộ Nhớ Xuyên Phiên "The Stele" (Fact-Intent Graph) &amp; Auto-Route 17 Defensive Playbooks (v14.0)</h2>
      <p style="color:#94a3b8;font-size:13px;margin-top:0">Học tinh hoa kiến trúc 3 tầng (<code>Title → Summary → Evidence</code>) của <b>nvwabase</b> + cơ chế nạp kỹ năng tiến trình (<b>Progressive Skill Loading</b>): nhớ xuyên phiên mọi sự thật đã xác minh về từng máy chủ (tiết kiệm 60–80% token LLM trên GPU 8GB) và tự động chọn đúng 1–3 playbook phòng thủ phù hợp nhất. <span id="steleStatsBadge" style="color:#38bdf8"></span></p>
      <div class="row" style="margin-top:8px">
        <div><label>Lọc ký ức theo máy chủ / mục tiêu (tùy chọn)</label><input id="steleTargetFilter" placeholder="VD: 10.7.0.5, 10.7.0.21, proxyha (để trống = tất cả)"></div>
        <div style="display:flex;align-items:flex-end;gap:8px;flex-wrap:wrap">
          <button class="btn btn-primary" onclick="loadSteleUI()">🔍 Đọc The Stele (L1/L2)</button>
          <button class="btn btn-ai" onclick="ingestSteleReportUI()">🔄 Chắt lọc Facts từ Báo cáo đang chọn</button>
          <button class="btn btn-muted" onclick="autoRouteSkillsUI()">🧠 Auto-Route Playbooks (Dự án đang chọn)</button>
        </div>
      </div>
      <div id="steleResult" class="md" style="margin-top:12px"></div>
    </div>

    <div class="card">
      <h2>🩻 Web X-Ray Toàn Cảnh (<code>web-check</code>) &amp; 🩹 Sinh Bản Vá Phòng Thủ (<code>Strix</code> — v14.0)</h2>
      <p style="color:#94a3b8;font-size:13px;margin-top:0">Kiểm tra thụ động 3–5 giây toàn bộ bề mặt URL (TLS, Headers Grade A+→F, Cookies, SRI, Mixed Content, DNS CAA/DNSSEC/SPF/DMARC, <code>robots.txt</code>, <code>security.txt</code>) và tự động sinh <b>Unified Diff Bản Vá Phòng Thủ</b> sẵn sàng áp dụng.</p>
      <div class="row" style="margin-top:8px">
        <div><label>URL mục tiêu cần chụp X-Ray</label><input id="xrayUrl" value="https://pdf.acefoods.vn" placeholder="VD: https://pdf.acefoods.vn"></div>
        <div style="display:flex;align-items:flex-end;gap:8px;flex-wrap:wrap">
          <button class="btn btn-ai" onclick="runWebXrayUI()">🩻 Chụp Web X-Ray (3–5s)</button>
          <button class="btn btn-primary" onclick="genDefensivePatchesUI()">🩹 Sinh Bản Vá Diff (từ Báo cáo đang chọn)</button>
        </div>
      </div>
      <div id="xrayResult" class="md" style="margin-top:12px"></div>
    </div>

    <div class="card">
      <h2>📡 Giám Sát Mạng Nội Bộ &amp; Thiết Bị Lạ (NetAlertX-Style MAC/ARP/Topology — v14.0)</h2>
      <p style="color:#94a3b8;font-size:13px;margin-top:0">Học tinh hoa <b>NetAlertX</b> trên SQLite (0MB RAM Docker thêm): nhận diện <b>MAC + Hãng OUI</b>, báo động tức thì <b>Thiết bị lạ (Rogue MAC)</b>, <b>Đổi MAC / ARP Spoofing</b>, <b>Máy chủ trọng yếu mất kết nối (DOWN)</b> và vẽ sơ đồ mạng Mermaid.</p>
      <div class="row" style="margin-top:8px">
        <div><label>Dải mạng LAN cần giám sát MAC/ARP</label><input id="naCidr" value="10.7.0.0/24"></div>
        <div style="display:flex;align-items:flex-end;gap:8px;flex-wrap:wrap">
          <button class="btn btn-ai" onclick="runNetAlertScanUI()">📡 Quét MAC/ARP &amp; Vẽ Sơ Đồ Mạng</button>
          <button class="btn btn-muted" onclick="loadNetAlertAssetsUI()">📋 Xem Danh Bạ Thiết Bị</button>
        </div>
      </div>
      <div id="naResult" class="md" style="margin-top:12px"></div>
    </div>

    <div class="card">
      <h2>⚡ Chuyển Đổi 1-Click GPU: Local RTX 3050 ↔ Google Colab Pro+ (Auto-Failover — v14.0)</h2>
      <p style="color:#94a3b8;font-size:13px;margin-top:0">Chuyển mạch linh hoạt giữa <b>RTX 3050 8GB nội bộ (0đ)</b> và <b>Google Colab Pro+ GPU (L4 24GB / A100 40–80GB)</b> qua HTTPS + Bearer Token. Tự động chuyển về RTX 3050 nội bộ nếu Colab hết phiên. <span id="gpuProvBadge" style="color:#38bdf8"></span></p>
      <div class="row" style="margin-top:8px">
        <div><label>Chế độ GPU đang kích hoạt</label><select id="gpuMode"><option value="local">Local RTX 3050 8GB (0đ — Quét hàng ngày)</option><option value="colab_pro_plus">Remote Google Colab Pro+ (L4 / A100 — Quét sâu 32B–70B)</option></select></div>
        <div><label>Model trên Remote Colab Pro+</label><input id="gpuRemoteModel" value="qwen2.5-coder:32b"></div>
      </div>
      <div class="row" style="margin-top:8px">
        <div><label>Colab Cloudflare Tunnel URL (HTTPS)</label><input id="gpuRemoteUrl" placeholder="https://xxxx-yyyy.trycloudflare.com"></div>
        <div><label>Bearer Token bảo vệ</label><input id="gpuRemoteTok" type="password" placeholder="Dán BEARER TOKEN từ Notebook Colab"></div>
      </div>
      <div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap">
        <button class="btn btn-primary" onclick="saveGpuProviderUI()">💾 Lưu &amp; Kiểm Tra Kết Nối GPU (Auto-Failover)</button>
        <button class="btn btn-muted" onclick="loadGpuProviderUI()">🔄 Kiểm tra Trạng thái GPU</button>
      </div>
      <div id="gpuProvResult" class="md" style="margin-top:10px"></div>
    </div>
  </div>

  <!-- TAB 9: HOT-RELOAD PLUGIN STORE (v7.5.1) -->
  <div id="tab-plugins" class="hidden">
    <div class="notion-hint hint-purple" data-hint-id="tab9">
      <div class="notion-hint-ico">🧩</div>
      <div class="notion-hint-body">
        <div class="notion-hint-head" onclick="toggleHint('tab9')"><span class="notion-hint-title">Tự viết &amp; nạp nóng Rule kiểm toán (Không cần khởi động lại cổng 2810)</span><button type="button" class="notion-hint-toggle">Thu gọn ▾</button></div>
        <div class="notion-hint-content">
          <div><b>🎯 Dùng khi nào?</b> Khi đội bảo mật muốn bổ sung quy tắc riêng của công ty (VD: phát hiện mã chứng từ, số tài khoản nội bộ, header debug ERP) mà không cần sửa mã nguồn lõi hay restart dịch vụ.</div>
          <div class="notion-hint-steps"><b>⚡ 3 bước nhanh:</b> 1) Xem 2 plugin mẫu sẵn có ở bảng dưới và bấm <b>Bật/Tắt</b> thử → 2) Để thêm rule mới, đặt tên file <code>.yaml</code> hoặc <code>.py</code> và dán nội dung → 3) Bấm <b>💾 Kiểm tra Sandbox &amp; Tải nóng</b> để kích hoạt ngay.</div>
          <div class="notion-hint-tip"><b>💡 Mẹo an toàn:</b> Mọi plugin Python đều đi qua <b>AST Sandbox</b> <span class="hint-tip" tabindex="0" data-tip="Bộ phân tích cú pháp AST chặn cứng mọi lệnh gọi/import nguy hiểm (os, subprocess, sys, socket, open, eval, exec) trước khi lưu hoặc nạp vào bộ nhớ.">?</span> nên không thể truy cập ổ đĩa, mạng hay shell.</div>
        </div>
      </div>
    </div>
    <div class="card">
      <h2>🧩 Hot-Reload Plugin Store (YAML / Sandboxed Python — Không cần Restart 2810)</h2>
      <p style="color:#94a3b8;font-size:13px;margin-top:0">Mọi plugin Python đều đi qua <b>AST Sandbox Validator</b> (chặn cứng <code>os/subprocess/sys/socket/eval/exec/open</code>) trước khi nạp nóng vào Passive Auditor.</p>
      <div class="row">
        <div><label>Tên file Plugin (<code>.yaml</code>, <code>.yml</code> hoặc <code>.py</code>)</label><input id="plName" placeholder="passive_custom_rule.yaml"></div>
        <div style="display:flex;align-items:flex-end;gap:8px;flex-wrap:wrap">
          <button class="btn btn-green" onclick="dryRunPluginUI()">🧪 Chạy thử Dry-Run trên Log thật</button>
          <button class="btn btn-primary" onclick="savePluginUI()">💾 Kiểm tra Sandbox &amp; Tải nóng</button>
          <button class="btn btn-gray" onclick="loadPluginsUI()">Tải lại danh sách</button>
        </div>
      </div>
      <div style="margin-top:8px">
        <label>Nội dung Rule YAML hoặc Python (<code>def check_flow(flow: dict) -> list:</code>)</label>
        <textarea id="plContent" rows="8" placeholder="id: CUSTOM-01&#10;title: Phát hiện header nội bộ&#10;severity: MEDIUM&#10;asvs_chapter: V14&#10;control_id: V14.3&#10;target_field: resp_headers&#10;pattern: x-internal-secret"></textarea>
      </div>
      <div id="plMsg" style="margin-top:8px;font-size:13px"></div>
      <div id="plTable" style="margin-top:14px"></div>
    </div>
  </div>
</div>
<script>
const ALL_STACKS = ["owasp","api","golang","python","react","typescript","sqlite","windows-app","powershell","nodejs","nextjs","dotnet","mssql","postgresql","mysql","mongodb","nginx","haproxy","ubuntu","docker","mcp","wordpress"];
let activeJobId = null;
let cachedProjects = [];

function copyText(id){
  const txt = document.getElementById(id).textContent;
  if(navigator.clipboard && window.isSecureContext){
    navigator.clipboard.writeText(txt).then(()=>alert('Đã copy!')).catch(()=>fallbackCopy(txt));
  } else { fallbackCopy(txt); }
}
function fallbackCopy(txt){
  const ta = document.createElement('textarea');
  ta.value = txt; ta.style.position = 'fixed'; ta.style.opacity = '0';
  document.body.appendChild(ta); ta.focus(); ta.select();
  try { document.execCommand('copy'); alert('Đã copy!'); } catch(e) { prompt('Copy thủ công (Ctrl+C):', txt); }
  document.body.removeChild(ta);
}

function v8SvgGauge(label, pct, sub){
  const r=34, c=2*Math.PI*r, p=Math.max(0,Math.min(100,Number(pct)||0));
  const off=c*(1-p/100);
  const col = p>=85 ? '#ef4444' : (p>=70 ? '#f59e0b' : '#22c55e');
  return `<div style="text-align:center;min-width:110px;">
    <svg width="86" height="86" viewBox="0 0 86 86">
      <circle cx="43" cy="43" r="${r}" fill="none" stroke="#1e293b" stroke-width="8"/>
      <circle cx="43" cy="43" r="${r}" fill="none" stroke="${col}" stroke-width="8" stroke-dasharray="${c.toFixed(1)}" stroke-dashoffset="${off.toFixed(1)}" stroke-linecap="round" transform="rotate(-90 43 43)"/>
      <text x="43" y="47" text-anchor="middle" fill="#f8fafc" font-size="15" font-weight="700">${p}%</text>
    </svg>
    <div style="font-size:12px;font-weight:600;">${label}</div>
    <div style="font-size:11px;opacity:.7;">${sub}</div>
  </div>`;
}
function v8RenderTopoSvg(d){
  const sm = {}; (d.servers||[]).forEach(x=>sm[x.ip]=x.status);
  const col = ip => sm[ip]==='UP' ? '#22c55e' : (sm[ip]==='DEGRADED' ? '#f59e0b' : '#ef4444');
  return `<svg viewBox="0 0 640 225" width="100%" style="background:#020617;border-radius:10px;border:1px solid #1e293b;">
    <defs><marker id="arr" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#38bdf8"/></marker></defs>
    <!-- Edge Layer -->
    <rect x="12" y="16" width="175" height="82" rx="10" fill="#0f172a" stroke="#38bdf8" stroke-width="1.5"/>
    <text x="24" y="36" fill="#38bdf8" font-size="11" font-weight="700">LỚP 1–2: EDGE / WAAP</text>
    <circle cx="28" cy="56" r="5" fill="${col('10.7.0.5')}"/><text x="40" y="60" fill="#e2e8f0" font-size="11">ProxyHA-01 (10.7.0.5)</text>
    <circle cx="28" cy="78" r="5" fill="${col('10.7.0.21')}"/><text x="40" y="82" fill="#e2e8f0" font-size="11">ProxyHA-02 (10.7.0.21)</text>
    <!-- App & DB Layer -->
    <rect x="225" y="16" width="190" height="106" rx="10" fill="#0f172a" stroke="#a855f7" stroke-width="1.5"/>
    <text x="237" y="36" fill="#c084fc" font-size="11" font-weight="700">LỚP 3–4: APP · API · DB</text>
    <circle cx="241" cy="56" r="5" fill="${col('10.7.0.7')}"/><text x="253" y="60" fill="#e2e8f0" font-size="11">APP-SSE (10.7.0.7 · KB5143580)</text>
    <circle cx="241" cy="78" r="5" fill="${col('10.7.0.6')}"/><text x="253" y="82" fill="#e2e8f0" font-size="11">API-ACEFOODS (.6 · KB5143580)</text>
    <circle cx="241" cy="100" r="5" fill="${col('10.7.0.8')}"/><text x="253" y="104" fill="#e2e8f0" font-size="11">DB-SSE (10.7.0.8 · DLP 33205)</text>
    <!-- SOC Central -->
    <rect x="450" y="16" width="178" height="106" rx="10" fill="#0f172a" stroke="#22c55e" stroke-width="1.5"/>
    <text x="462" y="36" fill="#4ade80" font-size="11" font-weight="700">LỚP 5–7: SOC (10.7.0.3)</text>
    <circle cx="466" cy="56" r="5" fill="${col('10.7.0.3')}"/><text x="478" y="60" fill="#e2e8f0" font-size="11">Wazuh v5.0.0 (8/8 Active)</text>
    <circle cx="466" cy="76" r="5" fill="${col('10.7.0.1')}"/><text x="478" y="80" fill="#e2e8f0" font-size="10.5">VPN-Monitor (.1 · WG+Zabbix)</text>
    <circle cx="466" cy="96" r="5" fill="${col('10.7.0.17')}"/><text x="478" y="100" fill="#e2e8f0" font-size="10.5">Web-Marketing (.17 · demo/qr)</text>
    <text x="462" y="114" fill="#94a3b8" font-size="10">• TheHive·MISP·Velo·TrueNAS 514</text>
    <!-- AI GPU Layer -->
    <rect x="12" y="142" width="616" height="66" rx="10" fill="#0f172a" stroke="#f59e0b" stroke-width="1.5"/>
    <text x="26" y="164" fill="#fbbf24" font-size="11.5" font-weight="700">🟣 PURPLE TEAM ORCHESTRATOR (6 AGENTS) &amp; 🧠 HYBRID GPU AUTO-FAILOVER</text>
    <circle cx="28" cy="186" r="5" fill="${col('10.7.0.3')}"/><text x="40" y="190" fill="#e2e8f0" font-size="11">All-in-One siemace 10.7.0.3 (Telegram Bot + 12 Tabs) ↔ Hybrid AI GPU (Local Ollama / Colab Pro+ L4·A100)</text>
    <!-- Arrows -->
    <line x1="187" y1="58" x2="223" y2="58" stroke="#38bdf8" stroke-width="1.8" marker-end="url(#arr)"/>
    <line x1="415" y1="68" x2="448" y2="68" stroke="#22c55e" stroke-width="1.8" marker-end="url(#arr)"/>
    <line x1="538" y1="122" x2="538" y2="140" stroke="#f59e0b" stroke-width="1.8" marker-end="url(#arr)"/>
  </svg>`;
}
async function v8LoadNoc(refresh=false){
  try{
    const r = await fetch('/api/monitor?refresh='+refresh);
    const d = await r.json();
    const s = d.summary||{}, h = d.siem_host||{};
    document.getElementById('v8-noc-kpis').innerHTML = `
      <div class="card"><div style="font-size:11px;opacity:.7">MÁY CHỦ LAN</div><div style="font-size:22px;font-weight:700;color:#4ade80">${s.servers_up||0}/${s.servers_total||0} UP</div></div>
      <div class="card"><div style="font-size:11px;opacity:.7">DOMAIN PROD</div><div style="font-size:22px;font-weight:700;color:#38bdf8">${s.domains_ok||0}/${s.domains_total||0} OK</div></div>
      <div class="card"><div style="font-size:11px;opacity:.7">DỊCH VỤ SOC</div><div style="font-size:22px;font-weight:700;color:#c084fc">${s.soc_up||0}/${s.soc_total||0} UP</div></div>
      <div class="card"><div style="font-size:11px;opacity:.7">SIEM 10.7.0.3</div><div style="font-size:14px;font-weight:700">Load ${h.load_1m||0} · RAM ${h.ram_pct||0}% · Disk ${h.disk_pct||0}% (${h.disk_free_gb||0}G trống)</div></div>`;
    document.getElementById('v8-noc-alerts').innerHTML = (d.alerts&&d.alerts.length)
      ? `<div class="card" style="border:1px solid #f59e0b">⚠️ Cảnh báo NOC: ${d.alerts.join(' | ')}</div>` : '';
    const mapEl = document.getElementById('v8-noc-svg-map');
    if(mapEl) mapEl.innerHTML = v8RenderTopoSvg(d);
    const chEl = document.getElementById('v8-noc-charts');
    if(chEl){
      const cpuPct = Math.min(100, Math.round(((h.load_1m||0)/(h.cpu_cores||6))*100));
      const gauges = `<div style="display:flex;justify-content:space-around;flex-wrap:wrap;gap:8px;margin-bottom:10px;">
        ${v8SvgGauge('CPU SIEM', cpuPct, (h.cpu_cores||6)+' vCPU')}
        ${v8SvgGauge('RAM SIEM', h.ram_pct||0, Math.round((h.ram_used_mb||0)/1024*10)/10+' / '+Math.round((h.ram_total_mb||0)/1024)+' GiB')}
        ${v8SvgGauge('Ổ Đĩa /', h.disk_pct||0, 'Trống '+(h.disk_free_gb||0)+' GB')}
      </div>`;
      const bars = (d.domains||[]).map(x=>{
        const w = Math.min(100, Math.max(8, Math.round((x.latency_ms||0)/5)));
        const c = x.health==='OK' ? '#22c55e' : (x.health==='WARN' ? '#f59e0b' : '#ef4444');
        return `<div style="display:grid;grid-template-columns:115px 1fr 62px 58px;gap:6px;align-items:center;font-size:11.5px;margin:3px 0;">
          <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${x.name}</span>
          <div style="background:#0f172a;height:9px;border-radius:4px;overflow:hidden;"><div style="width:${w}%;height:100%;background:${c};"></div></div>
          <span style="text-align:right;opacity:.85;">${x.latency_ms}ms</span>
          <span style="text-align:right;color:#38bdf8;">SSL ${x.ssl_days??'-'}d</span>
        </div>`;
      }).join('');
      chEl.innerHTML = gauges + bars;
    }
    const barColor = p => p>=85 ? '#ef4444' : (p>=70 ? '#f59e0b' : '#22c55e');
    const miniBar = (p, label, warnAt=70, critAt=85) => (p===null||p===undefined) ? `<span style="opacity:.45">—</span>`
      : `<div style="min-width:110px;"><div style="display:flex;justify-content:space-between;font-size:10.5px;margin-bottom:2px;"><b>${p}%</b><span style="opacity:.75">${label}</span></div><div style="background:#0f172a;height:7px;border-radius:4px;overflow:hidden;"><div style="width:${Math.min(100,Math.max(2,p))}%;height:100%;background:${p>=critAt?'#ef4444':(p>=warnAt?'#f59e0b':'#22c55e')};"></div></div></div>`;
    const fbEl = document.getElementById('v8-noc-fleet-bars');
    if(fbEl){
      fbEl.innerHTML = `<div style="overflow-x:auto;"><table style="width:100%;font-size:12px;border-collapse:collapse;">
        <thead><tr style="text-align:left;border-bottom:1px solid #1e293b;color:#94a3b8;">
          <th style="padding:6px;">Máy chủ</th><th style="padding:6px;">IP</th><th style="padding:6px;">Ping</th>
          <th style="padding:6px;">CPU</th><th style="padding:6px;">RAM (Used/Total)</th><th style="padding:6px;">Ổ đĩa (Trống)</th><th style="padding:6px;">TCP Est.</th><th style="padding:6px;">OS / Cổng</th>
        </tr></thead><tbody>` + (d.servers||[]).map(x=>{
          const m = x.metrics||{};
          const isSqlDb = (x.ip === '10.7.0.8');
          const ramLbl = m.ram_total_gb ? `${m.ram_used_gb}/${m.ram_total_gb}G${isSqlDb?' · SQL Cap 44G':''}` : '';
          const dskLbl = m.disk_total_gb ? `trống ${m.disk_free_gb}G` : '';
          const cpuLbl = m.cpu_cores ? `${m.cpu_cores} vCPU` : '';
          return `<tr style="border-bottom:1px solid rgba(255,255,255,.06);">
            <td style="padding:6px;white-space:nowrap;"><b>${x.name}</b></td>
            <td style="padding:6px;font-family:monospace;">${x.ip}</td>
            <td style="padding:6px;"><b style="color:${x.status==='UP'?'#4ade80':'#f59e0b'}">${x.status}</b> <span style="opacity:.7">${x.latency_ms??'-'}ms</span></td>
            <td style="padding:6px;">${miniBar(m.cpu_pct, cpuLbl)}</td>
            <td style="padding:6px;">${miniBar(m.ram_pct, ramLbl, isSqlDb?90:70, isSqlDb?94:85)}</td>
            <td style="padding:6px;">${miniBar(m.disk_pct, dskLbl)}</td>
            <td style="padding:6px;text-align:center;"><b>${m.tcp_est??'—'}</b></td>
            <td style="padding:6px;font-size:11px;opacity:.8;">${m.os||'-'} · ${(x.open_ports||[]).join(',')}</td>
          </tr>`;
        }).join('') + `</tbody></table></div>`;
    }
    document.getElementById('v8-noc-srv').innerHTML = '<table style="width:100%;font-size:12px;">'+(d.servers||[]).map(x=>`<tr><td>${x.name}</td><td>${x.ip}</td><td><b style="color:${x.status==='UP'?'#4ade80':'#f59e0b'}">${x.status}</b></td><td>${(x.open_ports||[]).join(',')}</td><td>${x.latency_ms??'-'}ms</td></tr>`).join('')+'</table>';
    document.getElementById('v8-noc-dom').innerHTML = '<table style="width:100%;font-size:12px;">'+(d.domains||[]).map(x=>`<tr><td>${x.name}</td><td>HTTP ${x.status}</td><td>${x.latency_ms}ms</td><td>SSL ${x.ssl_days??'-'}d</td><td><b style="color:${x.health==='OK'?'#4ade80':'#ef4444'}">${x.health}</b></td></tr>`).join('')+'</table>';
    document.getElementById('v8-noc-soc').innerHTML = '<table style="width:100%;font-size:12px;">'+(d.soc_services||[]).map(x=>`<tr><td>${x.name}</td><td>:${x.port}</td><td><b style="color:${x.status==='UP'?'#4ade80':'#ef4444'}">${x.status}</b></td></tr>`).join('')+'</table>';
  }catch(e){ console.error(e); }
  v8LoadGpu();
  v14LoadTamengSoc();
}
let _v14CachedIncidents = [];
let _v14SocLoadedAt = Date.now();
async function v14LoadTamengSoc(){
  _v14SocLoadedAt = Date.now();
  try {
    const [rt, ri, rr, ruv, rtr] = await Promise.all([
      fetch('/api/soc/detection-trust'),
      fetch('/api/soc/incidents?hours=24&min_level=5'),
      fetch('/api/soc/readiness?hours=168'),
      fetch('/api/soc/ultraview'),
      fetch('/api/soc/incidents/triage'),
    ]);
    if(rt.ok){
      const t = await rt.json();
      const col = t.overall_status==='TRUSTED'?'#4ade80':(t.overall_status==='DEGRADED'?'#f59e0b':'#ef4444');
      document.getElementById('v14-trust-box').innerHTML =
        `<div style="margin-bottom:8px;">Trạng thái tổng thể: <b style="color:${col}">${t.overall_status} (${t.trust_score}% · ${t.trusted_count}/${t.total_pipelines} ống tươi)</b> · Cập nhật: <code>${t.checked_at}</code></div>` +
        `<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:8px;">` +
        (t.pipelines||[]).map(p=>{
          const pc = p.status==='TRUSTED'?'#22c55e':(p.status==='DEGRADED'?'#f59e0b':'#ef4444');
          const ico = p.status==='TRUSTED'?'🟢':(p.status==='DEGRADED'?'🟡':'🔴');
          return `<div style="background:#0f172a;border:1px solid ${pc};border-radius:8px;padding:8px;"><b>${ico} ${p.name}</b><div style="font-size:11.5px;color:#cbd5e1;margin-top:3px;">${p.detail}</div></div>`;
        }).join('') + `</div>`;
    }
    if(rtr && rtr.ok){
      const td = await rtr.json();
      const c = td.counts || {};
      const el = document.getElementById('v14-triage-stats');
      if(el) el.innerHTML = `Phán quyết L1→L2: <b style="color:#ef4444">TP:${c.TP||0}</b> · <b style="color:#fbbf24">BTP:${c.BTP||0}</b> · <b style="color:#94a3b8">FP:${c.FP||0}</b> · MTTR TB: <b>${td.avg_mttr_sec||0}s</b>`;
    }
    if(ri.ok){
      const d = await ri.json();
      _v14CachedIncidents = d.incidents || [];
      if(!_v14CachedIncidents.length){
        document.getElementById('v14-incidents-box').innerHTML = `<div style="color:#4ade80;">✅ Không có sự cố tương quan nào trong ${d.window_hours}h qua (đã phân tích ${d.raw_alerts_analyzed} cảnh báo Wazuh v5.0).</div>`;
      } else {
        document.getElementById('v14-incidents-box').innerHTML =
          `<div style="margin-bottom:6px;color:#94a3b8;">Đã gom <b>${d.raw_alerts_analyzed}</b> cảnh báo Wazuh v5.0 (${d.window_hours}h) thành <b>${d.incidents_count}</b> Unified Incidents:</div>` +
          `<div style="overflow-x:auto;"><table style="width:100%;font-size:12px;border-collapse:collapse;"><thead><tr style="border-bottom:1px solid #1e293b;color:#94a3b8;text-align:left;"><th style="padding:6px;">Risk</th><th style="padding:6px;">Incident &amp; Luật Chuỗi</th><th style="padding:6px;">Máy chủ / IP</th><th style="padding:6px;">Công thức điểm tường minh</th><th style="padding:6px;">SOC L1→L2 Triage &amp; AI Debate</th></tr></thead><tbody>` +
          _v14CachedIncidents.slice(0,12).map((inc, idx)=>{
            const sc = inc.scoring||{};
            const rc = sc.risk_score>=80?'#ef4444':(sc.risk_score>=60?'#f97316':(sc.risk_score>=35?'#eab308':'#22c55e'));
            return `<tr style="border-bottom:1px solid rgba(255,255,255,.06);">
              <td style="padding:6px;"><b style="color:${rc};font-size:14px;">${sc.risk_score}/100</b><div style="font-size:10.5px;">${sc.risk_band}</div></td>
              <td style="padding:6px;"><b>${(inc.title||'').replace(/</g,'&lt;')}</b><div style="font-size:11px;color:#38bdf8;margin-top:2px;">${(inc.detection_kinds||[]).join(' · ')} (${inc.event_count} sự kiện)</div><div style="font-size:11px;color:#94a3b8;">👉 ${(inc.recommended_action||'').replace(/</g,'&lt;')}</div></td>
              <td style="padding:6px;font-family:monospace;">${(inc.agents||[]).join(', ')}<br>${inc.src_ip||'-'}</td>
              <td style="padding:6px;font-size:11px;color:#cbd5e1;">${(sc.formula_explained||'').replace(/</g,'&lt;')}</td>
              <td style="padding:6px;white-space:nowrap;">
                <div style="display:flex;gap:4px;flex-wrap:wrap;">
                  <button class="btn" style="padding:3px 7px;font-size:11px;background:#7f1d1d;" onclick="v14TriageIncident(${idx},'TP',true)" title="True Positive + Mở Phiếu L1->L2">🚨 TP+L2</button>
                  <button class="btn" style="padding:3px 7px;font-size:11px;background:#78350f;" onclick="v14TriageIncident(${idx},'BTP',false)" title="Benign True Positive (Hợp lệ - cần tuning)">🟡 BTP</button>
                  <button class="btn" style="padding:3px 7px;font-size:11px;background:#334155;" onclick="v14TriageIncident(${idx},'FP',false)" title="False Positive (Báo động giả)">⚪ FP</button>
                  <button class="btn btn-ai" style="padding:3px 7px;font-size:11px;" onclick="v14RunDebate(${idx})">⚖️ Debate</button>
                </div>
              </td>
            </tr>`;
          }).join('') + `</tbody></table></div>`;
      }
    }
    if(ruv && ruv.ok){
      const uv = await ruv.json();
      const svcs = uv.hosts_service || {};
      const svcTxt = Object.entries(svcs).map(([k,v])=>`<code>${k}: ${v}</code>`).join(' · ');
      const parts = (uv.partners||[]).map(p=>{
        const bc = p.trusted?'#22c55e':'#f59e0b';
        const st = p.trusted?'✅ Đã định danh':'⚠️ ID Lạ (chưa gán tên)';
        return `<tr style="border-bottom:1px solid rgba(255,255,255,.06);">
          <td style="padding:5px;font-family:monospace;"><b>${p.partner_id}</b></td>
          <td style="padding:5px;">${(p.owner||'').replace(/</g,'&lt;')}</td>
          <td style="padding:5px;color:${bc};font-weight:600;">${st}</td>
          <td style="padding:5px;">${(p.hosts||[]).join(', ')}</td>
          <td style="padding:5px;">${p.session_count} phiên (${Math.round((p.total_duration_sec||0)/60)} phút) · gần nhất <code>${p.last_seen||'-'}</code></td>
          <td style="padding:5px;"><button class="btn btn-primary" style="padding:2px 8px;font-size:11px;" onclick="v14TagUvPartner('${p.partner_id}')">🏷️ Gán tên</button></td>
        </tr>`;
      }).join('');
      const recent = (uv.sessions||[]).slice(0,8).map(s=>{
        const fl = (s.flags||[]).join(', ') || 'OK';
        const fc = (s.flags||[]).includes('UNKNOWN_ID') || (s.flags||[]).includes('DB_ACCESS') ? '#f87171' : '#94a3b8';
        return `<div style="font-size:11.5px;padding:2px 0;border-bottom:1px dashed rgba(255,255,255,.05);"><code>${s.timestamp}</code> · <b>${s.host_name}</b> · ID <code>${s.partner_id}</code> (${(s.owner||'').replace(/</g,'&lt;')}) · <b>${s.duration_sec}s</b> · <span style="color:${fc}">${fl}</span></div>`;
      }).join('');
      document.getElementById('v14-ultraview-box').innerHTML =
        `<div style="margin-bottom:6px;color:#cbd5e1;">Dịch vụ UltraViewService: ${svcTxt||'N/A'} · Tổng phiên đọc được: <b>${uv.total_sessions||0}</b> · Partner ID chưa định danh: <b style="color:${(uv.unknown_count||0)>0?'#f59e0b':'#4ade80'}">${uv.unknown_count||0}</b></div>` +
        (parts ? `<div style="overflow-x:auto;margin-bottom:8px;"><table style="width:100%;font-size:12px;border-collapse:collapse;"><thead><tr style="border-bottom:1px solid #1e293b;color:#94a3b8;text-align:left;"><th style="padding:5px;">Partner ID</th><th style="padding:5px;">Người dùng / Đơn vị</th><th style="padding:5px;">Trạng thái</th><th style="padding:5px;">Máy chủ đã vào</th><th style="padding:5px;">Thống kê</th><th style="padding:5px;">Định danh</th></tr></thead><tbody>${parts}</tbody></table></div>` : '') +
        `<details><summary style="cursor:pointer;color:#38bdf8;font-size:12px;">📜 8 phiên UltraViewer gần nhất trên API / APP-SSE / DB-SSE</summary><div style="margin-top:6px;">${recent||'Chưa có dữ liệu'}</div></details>`;
    }
    if(rr.ok){
      const rd = await rr.json();
      const asr = rd.defender_asr_audit || {};
      const waf = rd.edge_waf_crowdsec || {};
      const leash = rd.soar_leash || {};
      const ac = asr.verdict==='READY_FOR_BLOCK'?'#4ade80':'#f59e0b';
      document.getElementById('v14-readiness-box').innerHTML =
        `<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:10px;">
          <div style="background:#0f172a;border:1px solid #1e293b;border-radius:8px;padding:10px;">
            <b>🛡️ Defender ASR Audit → Block Readiness (7 ngày)</b>
            <div style="margin-top:4px;">Readiness: <b style="color:${ac}">${asr.readiness_pct}% (${asr.verdict})</b> · Chạm luật Audit: <b>${asr.audit_rule_hits_7d}</b></div>
            <div style="font-size:11.5px;color:#cbd5e1;margin-top:4px;">${asr.recommendation||''}</div>
          </div>
          <div style="background:#0f172a;border:1px solid #1e293b;border-radius:8px;padding:10px;">
            <b>⛓️ SOAR Leash (Giới Hạn Cứng Không Thể Tắt)</b>
            <div style="font-size:11.5px;color:#cbd5e1;margin-top:4px;">${leash.statement||''}</div>
            <div style="font-size:11px;color:#38bdf8;margin-top:4px;">Edge WAF: ${waf.mode||''} (${waf.waf_events_7d||0} sự kiện/7d) · Max TTL: ${leash.max_ban_ttl_hours||24}h · Lease: ${leash.human_lease_ttl_sec||90}s</div>
          </div>
        </div>`;
    }
  } catch(e){ console.error('v14LoadTamengSoc:', e); }
}
async function v14TriageIncident(idx, verdict, escalate){
  const inc = _v14CachedIncidents[idx];
  if(!inc) return;
  const note = prompt(`[${verdict}] Ghi chú điều tra cho ${inc.incident_id} (${(inc.title||'').slice(0,60)}):`, verdict==='BTP'?'Hành vi quản trị hợp lệ — đề xuất tuning rule':'');
  if(note === null) return;
  const mttr = Math.max(1, Math.round((Date.now() - _v14SocLoadedAt)/1000));
  const box = document.getElementById('v14-triage-msg');
  box.classList.remove('hidden');
  box.innerHTML = '⏳ Đang lưu phán quyết SOC L1→L2...';
  const r = await fetch('/api/soc/incidents/triage', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body:JSON.stringify({incident_id: inc.incident_id, verdict, analyst_note: note, tuning_note: verdict==='BTP'?note:'', escalate_l2: escalate, severity: (inc.scoring||{}).risk_band||'MEDIUM', mttr_sec: mttr, incident: inc})
  });
  const d = await r.json();
  if(!r.ok || !d.ok){ box.innerHTML = `<span style="color:#f87171;">❌ ${d.error||d.detail||r.status}</span>`; return; }
  box.innerHTML = `<b>✅ Đã chốt phán quyết <code>${d.verdict}</code> cho <code>${d.incident_id}</code> (MTTR ${d.mttr_sec}s${d.ir_case_id?' · Phiếu L2: <code>'+d.ir_case_id+'</code>':''})</b>` +
    `<ul style="margin:6px 0 0 18px;color:#cbd5e1;">${(d.safe_containment||[]).map(x=>`<li>${x}</li>`).join('')}</ul>`;
  v14LoadTamengSoc();
}
async function v14TagUvPartner(pid){
  const owner = prompt(`Gắn tên chủ sở hữu hợp lệ cho UltraViewer Partner ID ${pid} (vd: IT ACEFOODS - Hưng, hoặc Kỹ thuật NCC SSE):`);
  if(!owner || !owner.trim()) return;
  const r = await fetch('/api/soc/ultraview/allowlist', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({partner_id: pid, owner: owner.trim(), trusted: true})});
  if(r.ok) v14LoadTamengSoc();
}
async function v14RunRetroHunt(){
  const q = (document.getElementById('v14-hunt-q')||{}).value?.trim() || '';
  const box = document.getElementById('v14-hunt-box');
  if(q.length < 2){ box.innerHTML = '<span style="color:#f59e0b;">⚠️ Nhập ít nhất 2 ký tự (IP, Partner ID, user, tiến trình...).</span>'; return; }
  box.innerHTML = `<span style="color:#a78bfa;">🔎 Đang truy vết ngược 7 ngày cho <code>${q.replace(/</g,'&lt;')}</code> trên Wazuh + UltraViewer...</span>`;
  const r = await fetch('/api/soc/retro-hunt', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({query: q, hours: 168})});
  const d = await r.json();
  if(!r.ok || !d.ok){ box.innerHTML = `<span style="color:#f87171;">❌ ${d.error||d.detail||r.status}</span>`; return; }
  const cdn = d.cdn_shared_ip_warning ? `<div style="color:#fbbf24;margin-bottom:6px;">${d.cdn_note}</div>` : '';
  const wh = (d.wazuh_hits||[]).slice(0,8).map(h=>`<div style="font-size:11.5px;"><code>${h.timestamp}</code> [L${h.level}/${h.rule_id}] <b>${h.agent}</b> — ${(h.description||'').replace(/</g,'&lt;')} ${h.src_ip?'(IP '+h.src_ip+')':''}</div>`).join('');
  const uh = (d.ultraview_hits||[]).slice(0,8).map(s=>`<div style="font-size:11.5px;">🖥️ <code>${s.timestamp}</code> <b>${s.host_name}</b> · Partner ID <code>${s.partner_id}</code> (${(s.owner||'').replace(/</g,'&lt;')}) · ${s.duration_sec}s</div>`).join('');
  box.innerHTML = `${cdn}<div>Kết quả cho <code>${q.replace(/</g,'&lt;')}</code>: <b>${d.wazuh_matches}</b> khớp Wazuh · <b>${d.ultraview_matches}</b> khớp UltraViewer</div>` +
    (uh ? `<div style="margin-top:6px;"><b>UltraViewer:</b>${uh}</div>` : '') +
    (wh ? `<div style="margin-top:6px;"><b>Wazuh SIEM:</b>${wh}</div>` : '');
}
async function v14RunDebate(idx){
  const inc = _v14CachedIncidents[idx];
  if(!inc) return;
  const box = document.getElementById('v14-debate-box');
  box.classList.remove('hidden');
  box.innerHTML = `<span style="color:#c4b5fd;">⚖️ Đang chạy Dual-AI Debate Local 0đ (Prosecutor <code>deepseek-v4-pro-9b-32k</code> vs Advocate <code>qwen3-vl:8b</code>) cho <code>${inc.incident_id}</code>...</span>`;
  try {
    const r = await fetch('/api/soc/incidents/debate', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({incident: inc})});
    const d = await r.json();
    if(!r.ok){ box.innerHTML = `<span style="color:#f87171;">❌ Lỗi Debate: ${d.detail||r.status}</span>`; return; }
    const vc = d.verdict==='CONFIRMED_ATTACK'?'#ef4444':(d.verdict==='LIKELY_BENIGN'?'#4ade80':'#f59e0b');
    box.innerHTML = `
      <div style="margin-bottom:8px;"><b>⚖️ Phán quyết Dual-AI (${d.elapsed_sec}s · Local 0đ):</b> <b style="color:${vc};font-size:14px;">${d.verdict}</b></div>
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:10px;">
        <div style="background:#1e1b4b;padding:8px;border-radius:6px;border-left:3px solid #ef4444;"><b>🔴 AI Prosecutor (<code>${d.prosecutor.model}</code>)</b><pre style="white-space:pre-wrap;font-size:12px;margin:4px 0 0;">${(d.prosecutor.argument_md||'').replace(/</g,'&lt;')}</pre></div>
        <div style="background:#052e16;padding:8px;border-radius:6px;border-left:3px solid #22c55e;"><b>🟢 AI Benign Advocate (<code>${d.advocate.model}</code>)</b><pre style="white-space:pre-wrap;font-size:12px;margin:4px 0 0;">${(d.advocate.argument_md||'').replace(/</g,'&lt;')}</pre></div>
      </div>`;
  } catch(e){ box.innerHTML = `<span style="color:#f87171;">❌ Lỗi kết nối: ${e}</span>`; }
}
async function dryRunPluginUI(){
  const filename = (document.getElementById('plName')||{}).value?.trim() || 'dryrun_rule.yaml';
  const content = (document.getElementById('plContent')||{}).value || '';
  const msg = document.getElementById('plMsg');
  if(!content.trim()){ msg.innerHTML = '<span style="color:#f59e0b;">⚠️ Nhập nội dung rule YAML hoặc Python trước khi chạy thử Dry-Run!</span>'; return; }
  msg.innerHTML = '<span style="color:#38bdf8;">🧪 Đang kiểm tra AST Sandbox &amp; chạy thử Dry-Run trên mẫu log ERP/API...</span>';
  const r = await fetch('/api/plugins/dry-run', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({filename, content})});
  const d = await r.json();
  if(!r.ok || !d.ok){ msg.innerHTML = `<span style="color:#f87171;">❌ ${d.error||d.detail||r.status}</span>`; return; }
  const col = d.readiness==='SAFE_TO_ENABLE'?'#4ade80':'#f59e0b';
  msg.innerHTML = `<span style="color:${col};font-weight:600;">${d.verdict_msg}</span>`;
}
let _voiceRec = null, _voiceChunks = [];
async function toggleVoiceMic(targetInputId){
  const btn = document.getElementById('voiceMicBtn');
  if(_voiceRec && _voiceRec.state === 'recording'){
    _voiceRec.stop();
    if(btn) btn.textContent = '⏳ Đang dịch Tiếng Việt (0 GPU)...';
    return;
  }
  if(!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia){
    alert('Trình duyệt cần HTTPS hoặc localhost để mở Micro. Anh có thể gửi tin nhắn thoại trực tiếp cho Bot Telegram @dntvn_bot!');
    return;
  }
  try {
    const stream = await navigator.mediaDevices.getUserMedia({audio: true});
    _voiceChunks = [];
    _voiceRec = new MediaRecorder(stream);
    _voiceRec.ondataavailable = e => { if(e.data && e.data.size > 0) _voiceChunks.push(e.data); };
    _voiceRec.onstop = async () => {
      stream.getTracks().forEach(t => t.stop());
      const blob = new Blob(_voiceChunks, {type: 'audio/webm'});
      const reader = new FileReader();
      reader.onloadend = async () => {
        const b64 = String(reader.result||'').split(',')[1] || '';
        try {
          const r = await fetch('/api/voice/transcribe', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({audio_b64: b64, filename:'mic.webm', lang:'vi'})});
          const d = await r.json();
          if(r.ok && d.ok){
            const inp = document.getElementById(targetInputId);
            if(inp) inp.value = d.text || '';
            if(btn) btn.textContent = `🎙️ Xong (${d.elapsed_ms}ms · 0 GPU) — Nói lại`;
          } else {
            alert('Lỗi TinyASR: ' + (d.error || d.detail || r.status));
            if(btn) btn.textContent = '🎙️ Nói câu hỏi (Tiếng Việt · 0 GPU)';
          }
        } catch(ex){
          alert('Lỗi gửi âm thanh: ' + ex);
          if(btn) btn.textContent = '🎙️ Nói câu hỏi (Tiếng Việt · 0 GPU)';
        }
      };
      reader.readAsDataURL(blob);
    };
    _voiceRec.start();
    if(btn) btn.textContent = '⏹️ Đang nghe... (Bấm để dừng & dịch)';
  } catch(e){
    alert('Không mở được Micro: ' + e);
  }
}
async function v8LoadGpu(){
  try{
    const r = await fetch('/api/gpu/status');
    const d = await r.json();
    const c = d.config||{};
    document.getElementById('v8-colab-url').value = c.colab_url||'';
    document.getElementById('v8-colab-tok').value = c.colab_token||'';
    document.getElementById('v8-colab-mod').value = c.colab_model||'';
    document.getElementById('v8-gpu-status').innerHTML = `Active: <b>${(d.active_provider||'none').toUpperCase()}</b> | Colab: ${d.colab.online?'🟢 ONLINE':'🔴 OFFLINE'} | Local 10.7.0.19: ${d.local.online?'🟢 ONLINE':'🔴 OFFLINE'}`;
  }catch(e){}
}
async function v8SaveGpu(){
  await fetch('/api/gpu/config',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({
    colab_url:document.getElementById('v8-colab-url').value,
    colab_token:document.getElementById('v8-colab-tok').value,
    colab_model:document.getElementById('v8-colab-mod').value
  })});
  await v8LoadGpu();
  alert('Đã lưu cấu hình Hybrid GPU Auto-Failover!');
}
async function v8TestGpu(){
  const box = document.getElementById('v8-gpu-out');
  box.style.display='block'; box.textContent='Đang kiểm tra GPU...';
  const r = await fetch('/api/gpu/test',{method:'POST'});
  const d = await r.json();
  box.textContent = `[${d.meta.provider} | ${d.meta.model} | ${d.meta.elapsed_sec}s]\n`+d.reply;
}
async function v8RunPurple(){
  const btn = document.getElementById('v8-btn-purple');
  btn.disabled=true;
  document.getElementById('v8-purple-out').textContent='⏳ Đang chạy đủ 6 Agents Red/Blue (Safe-Simulation) & đối chiếu Detection Coverage %...';
  try{
    const r = await fetch('/api/purple/run',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({scope_note:'Manual 7-Layer Purple Exercise'})});
    const d = await r.json();
    v8RenderPurpleDetail(d);
    v8LoadPurpleRuns();
  }catch(e){ document.getElementById('v8-purple-out').textContent='Lỗi: '+e; }
  btn.disabled=false;
}
async function v8LoadPurpleRuns(){
  try{
    const r = await fetch('/api/purple/runs');
    const d = await r.json();
    document.getElementById('v8-purple-list').innerHTML = (d.runs||[]).map(x=>
      `<div style="padding:6px 0;border-bottom:1px solid rgba(255,255,255,.08);display:flex;justify-content:space-between;"><span><b>${x.id}</b> · ${x.created_at} · Edge Block: <b>${x.edge_block_rate_pct}%</b> · ${x.provider} (${x.elapsed_sec}s)</span><button class="btn" onclick="v8ViewPurple('${x.id}')">Xem</button></div>`
    ).join('') || 'Chưa có phiên chạy nào.';
  }catch(e){}
}
function v8RenderPurpleDetail(d){
  const sc = d.scorecard || null;
  const scTxt = sc ? ` | 🏆 ĐIỂM: ${sc.total}/${sc.max} (${sc.grade})` : '';
  const invTxt = d.invariants ? ` | ✅ Invariants: ${d.invariants.passed}/${d.invariants.total}` : '';
  const ledTxt = d.ledger ? ` | ⛓️ Ledger Ed25519: ${d.ledger.intact}/${d.ledger.total} (${d.ledger.ok?'INTACT':'TAMPERED'})` : '';
  document.getElementById('v8-purple-meta').textContent = `Run ID: ${d.id}${scTxt}${invTxt}${ledTxt} | Edge Block: ${d.edge_block_rate_pct}% | Wazuh 5.0: ${d.wazuh5_active||'-'} | GPU: ${d.ai_meta?.provider||'?'} (${d.ai_meta?.model||'?'}) | ${d.elapsed_sec||0}s`;
  document.getElementById('v8-purple-out').textContent = d.report||'';
  const allA = [...(d.red_cluster||[]), ...(d.blue_cluster||[])];
  const pills = document.getElementById('v8-purple-pills');
  if(pills){
    const scBar = sc ? `<div style="grid-column:1/-1;background:#0b1220;border:1px solid #38bdf8;border-radius:10px;padding:10px 14px;display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between;">
      <div><b style="font-size:16px;color:#4ade80;">🏆 ${sc.total} / 100 điểm</b> <span style="font-size:12px;opacity:.85;">— ${sc.grade}</span></div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;font-size:11.5px;">${(sc.pillars||[]).map(p=>`<span style="background:#1e293b;padding:4px 8px;border-radius:6px;">${p.name}: <b>${p.score}/${p.max}</b></span>`).join('')}</div>
    </div>` : '';
    pills.innerHTML = scBar + allA.map(a=>{
      const st = a.status || 'PASS';
      const col = st==='PASS' ? '#22c55e' : (st==='WARN' ? '#f59e0b' : '#ef4444');
      return `<div style="background:#0f172a;border:1px solid ${col};border-radius:8px;padding:7px 10px;font-size:12px;">
        <b style="color:${col};">● ${st}</b><br><span>${a.agent||''}</span>
      </div>`;
    }).join('');
  }
  const rawEl = document.getElementById('v8-purple-raw');
  if(rawEl) rawEl.textContent = JSON.stringify({red_cluster:d.red_cluster, blue_cluster:d.blue_cluster}, null, 2);
}
async function v8ViewPurple(id){
  const r = await fetch('/api/purple/runs/'+id);
  const d = await r.json();
  v8RenderPurpleDetail(d);
}

function showTab(name, btn){
  document.querySelectorAll('[id^="tab-"]').forEach(el=>el.classList.add('hidden'));
  document.getElementById('tab-'+name).classList.remove('hidden');
  document.querySelectorAll('.nav button').forEach(b=>b.classList.remove('active'));
  if(btn) btn.classList.add('active');
  if(name==='projects') loadProjects();
  if(name==='jobs'){ loadJobs(); loadNotifAndScheds(); }
  if(name==='reports') loadReportFolders();
  if(name==='sshkey') loadCollectorInfo();
  if(name==='att'){ loadRoePanel(); loadAttList(); }
  if(name==='passive'){ loadOpplanMeta(); }
  if(name==='plugins'){ loadPluginsUI(); }
  if(name==='noc'){ v8LoadNoc(false); }
  if(name==='purple'){ v8LoadPurpleRuns(); }
}
function toggleMode(){
  const m = document.getElementById('pMode').value;
  document.getElementById('box-ssh').classList.toggle('hidden', m!=='ssh');
  document.getElementById('box-local').classList.toggle('hidden', m!=='local');
  const bu = document.getElementById('box-upload'); if(bu) bu.classList.toggle('hidden', m!=='upload');
  const bg = document.getElementById('box-git'); if(bg) bg.classList.toggle('hidden', m!=='git');
  const bc = document.getElementById('box-cli-push'); if(bc){ bc.classList.toggle('hidden', m!=='cli_push'); if(m==='cli_push') updateCliPushCmd(); }
}
let cachedCollectorToken = '';
function updateCliPushCmd(){
  const p = (document.getElementById('cliLocalPath').value || 'D:\\MyProject').trim();
  const nm = (document.getElementById('pName').value || '').trim();
  const tok = cachedCollectorToken || '';
  const base = window.location.origin;
  const nameArg = nm ? ` -Name "${nm}"` : '';
  const cmd = `irm "${base}/download/source-push?token=${tok}" -OutFile "$env:TEMP\\push_source.ps1"; & "$env:TEMP\\push_source.ps1" -Path "${p}"${nameArg} -Mode quick`;
  const el = document.getElementById('cliPushCmdBox'); if(el) el.textContent = cmd;
}
function downloadSourcePush(){
  window.location.href = `/download/source-push?token=${encodeURIComponent(cachedCollectorToken)}&dl=1`;
}
function setAllStacks(val){
  document.querySelectorAll('#stackBoxes input').forEach(cb => cb.checked = val);
}
const SKIP_DIR_RE = /(^|\/)((node_modules|\.git|\.next|dist|build|bin|obj|venv|\.venv|__pycache__|\.vs|\.idea|vendor|target|packages|python_runtime|site-packages|npcap-sdk|logs|out|_next|chunks|testdata|Lib\/site-packages))\//i;
const SKIP_EXT_RE = /\.(png|jpe?g|gif|webp|ico|svg|mp4|mov|avi|mp3|wav|pdf|docx?|xlsx?|pptx?|exe|dll|pdb|pyd|lib|a|o|so|dylib|bin|woff2?|ttf|eot|zip|tar|gz|7z|rar|db|sqlite3?|tcl|msg|mat|enc|f90|pyx|pyi|typed)$/i;
function previewUploadFiles(kind){
  const st = document.getElementById('uStatus');
  if(kind === 'zip'){
    document.getElementById('uFolder').value = '';
    const f = (document.getElementById('uZip').files || [])[0];
    st.textContent = f ? `Đã chọn file ZIP: ${f.name} (${(f.size/1024/1024).toFixed(2)} MB)` : 'Chưa chọn file.';
    return;
  }
  document.getElementById('uZip').value = '';
  const all = [...(document.getElementById('uFolder').files || [])];
  const kept = all.filter(f => !SKIP_DIR_RE.test(f.webkitRelativePath||f.name) && !SKIP_EXT_RE.test(f.name) && f.size <= 2*1024*1024);
  st.textContent = `Đã chọn ${kept.length} file mã nguồn sạch (tự lọc bỏ ${all.length - kept.length} file rác/node_modules/.git/media).`;
}
function toggleAuth(){
  const a = document.getElementById('sAuth').value;
  document.getElementById('box-pass').classList.toggle('hidden', a!=='password');
  document.getElementById('box-ckey').classList.toggle('hidden', a!=='custom_key');
}
function resetForm(){
  document.getElementById('editId').value = '';
  document.getElementById('formTitle').textContent = '+ Tạo Dự án / Máy chủ mới';
  document.getElementById('pName').value = '';
  document.getElementById('pMode').value = 'ssh';
  document.getElementById('sHost').value = '';
  document.getElementById('sPort').value = '22';
  document.getElementById('sOs').value = 'linux';
  document.getElementById('sUser').value = 'ubuntu';
  document.getElementById('sAuth').value = 'key';
  document.getElementById('sPass').value = '';
  document.getElementById('sCustomKey').value = '';
  document.getElementById('sPaths').value = '';
  document.getElementById('pPath').value = '';
  document.querySelectorAll('#stackBoxes input').forEach(cb => cb.checked = true);
  toggleMode(); toggleAuth();
}
function openCreateProjectModal(){
  resetForm();
  document.getElementById('projectModal').classList.remove('hidden');
}
function closeProjectModal(){
  document.getElementById('projectModal').classList.add('hidden');
}
function openScanModal(pid){
  const p = cachedProjects.find(x=>x.id===pid);
  document.getElementById('scanTargetId').value = pid;
  document.getElementById('scanModalTitle').textContent = 'Chọn Model AI — ' + (p ? p.name : pid);
  document.getElementById('scanModelModal').classList.remove('hidden');
}
function closeScanModal(){
  document.getElementById('scanModelModal').classList.add('hidden');
}
function confirmAiScan(){
  const pid = document.getElementById('scanTargetId').value;
  closeScanModal();
  if(pid) triggerScan(pid, 'full');
}
let _confirmResolver = null;
function uiConfirm(msg, title='Xác nhận xóa'){
  return new Promise(resolve => {
    _confirmResolver = resolve;
    document.getElementById('confirmModalTitle').textContent = title;
    document.getElementById('confirmModalMsg').textContent = msg;
    document.getElementById('confirmModal').classList.remove('hidden');
  });
}
function closeConfirmModal(ok){
  document.getElementById('confirmModal').classList.add('hidden');
  if(_confirmResolver){ const r = _confirmResolver; _confirmResolver = null; r(!!ok); }
}
document.addEventListener('keydown', e=>{ if(e.key==='Escape'){ closeProjectModal(); closeScanModal(); closeConfirmModal(false); } });
function editProject(pid){
  const p = cachedProjects.find(x=>x.id===pid); if(!p) return;
  document.getElementById('editId').value = p.id;
  document.getElementById('formTitle').textContent = 'Sửa Dự án: ' + p.name;
  document.getElementById('pName').value = p.name;
  document.getElementById('pMode').value = p.mode === 'ssh' ? 'ssh' : 'local';
  toggleMode();
  if(p.mode === 'ssh'){
    document.getElementById('sHost').value = p.ssh_host || '';
    document.getElementById('sPort').value = p.ssh_port || 22;
    document.getElementById('sOs').value = p.os_type || 'linux';
    document.getElementById('sUser').value = p.ssh_user || 'ubuntu';
    document.getElementById('sAuth').value = p.ssh_auth || 'key';
    document.getElementById('sPaths').value = p.remote_paths || '';
    toggleAuth();
  } else {
    document.getElementById('pPath').value = p.path || '';
  }
  const st = new Set(p.stacks || []);
  document.querySelectorAll('#stackBoxes input').forEach(cb => cb.checked = st.has(cb.value));
  document.getElementById('projectModal').classList.remove('hidden');
}

async function loadReportCountOnly(){
  try {
    const r = await fetch('/api/reports');
    if(r.ok){ const list = await r.json(); const el = document.getElementById('stReports'); if(el) el.textContent = list.length; }
  } catch(e){}
}
async function init(){
  document.getElementById('stackBoxes').innerHTML = ALL_STACKS.map(s=>`<label><input type="checkbox" value="${s}" checked> ${s}</label>`).join('');
  toggleMode(); toggleAuth();
  loadProjects(); loadReportCountOnly(); loadStatus(); loadTelemetry();
  setTimeout(()=>{ loadCollectorInfo(); loadScope(); }, 600);
  setInterval(()=>{
    if(document.hidden) return;
    const jobsVis = !document.getElementById('tab-jobs').classList.contains('hidden');
    if(jobsVis || activeJobId){ loadJobs(); if(activeJobId && jobsVis) loadJobLog(activeJobId); }
  }, 5000);
  setInterval(()=>{ if(!document.hidden) loadTelemetry(); }, 6000);
}
async function loadStatus(){
  const r = await fetch('/api/status'); const d = await r.json();
  document.getElementById('ollamaBadge').textContent = d.ollama_ok ? `Ollama Sẵn sàng (${d.models.length} model)` : 'Ollama Ngoại tuyến';
  if(d.ollama_ok && d.models.length){
    const details = d.model_details || d.models.map(m=>({name:m, size_gb:0}));
    const opts = details.map(m=>{
      const tag = m.size_gb ? (m.size_gb <= 7.5 ? `${m.size_gb} GB — 100% GPU (Nhanh)` : `${m.size_gb} GB — GPU + RAM`) : '';
      return `<option value="${m.name}">${m.name}${tag ? ' ('+tag+')' : ''}</option>`;
    }).join('');
    ['auditModelSel','criticModelSel','diffModel','kModel','purpleModel'].forEach(id=>{
      const el = document.getElementById(id); if(!el) return;
      el.innerHTML = opts;
      if((id==='auditModelSel'||id==='diffModel'||id==='kModel'||id==='purpleModel') && d.models.includes('qwen3-vl:8b')) el.value = 'qwen3-vl:8b';
      if(id==='criticModelSel' && d.models.includes('deepseek-r1:14b')) el.value = 'deepseek-r1:14b';
    });
  }
}
async function loadCollectorInfo(){
  const r = await fetch('/api/collector-info'); const d = await r.json();
  window._collectorToken = d.token;
  const base = window.location.origin;
  cachedCollectorToken = d.token || ''; updateCliPushCmd();
  document.getElementById('pubKeyBox').textContent = d.public_key;
  document.getElementById('pubCmdBox').textContent = `mkdir -p ~/.ssh && chmod 700 ~/.ssh && echo "${d.public_key}" >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys`;
  document.getElementById('winColCmd').textContent = `irm "${base}/download/win-collector?token=${d.token}" | iex`;
  document.getElementById('linColCmd').textContent = `curl -sS "${base}/download/linux-collector?token=${d.token}" | sudo bash`;
}
async function rotateToken(){
  if(!confirm('Xoay vòng Collector Token? Các lệnh 1-dòng cũ sẽ hết hiệu lực.')) return;
  await fetch('/api/collector/rotate-token', {method:'POST'});
  loadCollectorInfo();
}
async function loadProjects(){
  const r = await fetch('/api/projects'); const list = await r.json();
  cachedProjects = list;
  document.getElementById('kpiProj').textContent = list.length;
  document.getElementById('projTable').innerHTML = list.map(p=>{
    const isSsh = p.mode === 'ssh';
    const isPush = p.mode === 'push';
    const conn = isSsh
      ? `<code>${p.ssh_user}@${p.ssh_host}:${p.ssh_port||22}</code> (${p.ssh_auth})<br><small style="color:#94a3b8">${p.remote_paths ? 'Paths: '+p.remote_paths : 'Mặc định: Auto-Discover Toàn Hệ Thống'}</small>`
      : `<code>${p.path}</code>`;
    const badge = isSsh ? '<span class="badge badge-ssh">Agentless SSH</span>' : (isPush ? '<span class="badge badge-push">1-Line Push</span>' : '<span class="badge badge-local">Local</span>');
    return `<tr>
      <td><b>${p.name}</b> ${badge}</td>
      <td>${conn}</td>
      <td>${(p.stacks||[]).map(s=>`<span class="badge">${s}</span>`).join('')}</td>
      <td>
        ${isSsh ? `<button class="btn btn-gray" onclick="testSsh('${p.id}')">Kiểm tra SSH</button>` : ''}
        <button class="btn btn-primary" onclick="triggerScan('${p.id}','quick')">${isSsh?'Đồng bộ SSH + ':''}Quét nhanh</button>
        <button class="btn btn-ai" onclick="openScanModal('${p.id}')">${isSsh?'Đồng bộ SSH + ':''}Kiểm toán AI sâu</button>
        <button class="btn btn-gray" onclick="editProject('${p.id}')">Sửa</button>
        <button class="btn btn-danger" onclick="delProject('${p.id}')">Xóa</button>
      </td>
    </tr>`;
  }).join('');
}
function fileToBase64(file){
  return new Promise((res, rej)=>{
    const rd = new FileReader();
    rd.onload = () => res(String(rd.result||'').split(',')[1] || '');
    rd.onerror = rej;
    rd.readAsDataURL(file);
  });
}
async function saveProject(){
  const edit_id = document.getElementById('editId').value;
  const name = document.getElementById('pName').value.trim();
  const mode = document.getElementById('pMode').value;
  const stacks = [...document.querySelectorAll('#stackBoxes input:checked')].map(i=>i.value);
  if(!name) return alert('Vui lòng nhập Tên dự án!');

  if(mode === 'upload'){
    const zipFile = (document.getElementById('uZip').files || [])[0];
    const folderFiles = [...(document.getElementById('uFolder').files || [])];
    if(!zipFile && !folderFiles.length) return alert('Vui lòng chọn Thư mục mã nguồn hoặc tệp .ZIP!');
    const st = document.getElementById('uStatus');
    st.textContent = '⏳ Đang nén và tải mã nguồn lên máy chủ Audit...';
    const upPayload = {edit_id, name, stacks};
    if(zipFile){
      if(zipFile.size > 60*1024*1024) return alert('File ZIP vượt quá giới hạn 60 MB (hãy bỏ node_modules/.git trước khi nén).');
      upPayload.zip_b64 = await fileToBase64(zipFile);
    } else {
      const kept = folderFiles.filter(f => !SKIP_DIR_RE.test(f.webkitRelativePath||f.name) && !SKIP_EXT_RE.test(f.name) && f.size <= 2*1024*1024).slice(0, 800);
      if(!kept.length) return alert('Không có file mã nguồn hợp lệ nào sau khi lọc rác!');
      const filesArr = [];
      for(const f of kept){
        filesArr.push({rel: f.webkitRelativePath || f.name, b64: await fileToBase64(f)});
      }
      upPayload.files = filesArr;
    }
    const r = await fetch('/api/projects/upload-source', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(upPayload)});
    const d = await r.json();
    if(r.ok){ closeProjectModal(); resetForm(); loadProjects(); alert(`Đã tải lên ${d.saved_files} file mã nguồn sạch!\nHệ sinh thái nhận diện: ${(d.detected_stacks||[]).join(', ')}\nBấm 'Quét nhanh' hoặc 'Kiểm toán AI sâu' để quét ngay!`); }
    else { st.textContent = 'Lỗi tải lên!'; alert('Lỗi tải mã nguồn: ' + (d.detail || r.status)); }
    return;
  }

  if(mode === 'git'){
    const git_url = document.getElementById('gUrl').value.trim();
    const git_token = document.getElementById('gToken').value.trim();
    if(!git_url) return alert('Vui lòng nhập URL kho Git!');
    const r = await fetch('/api/projects/git-clone', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({edit_id, name, stacks, git_url, git_token})});
    const d = await r.json();
    if(r.ok){ closeProjectModal(); resetForm(); loadProjects(); alert(`Đã đồng bộ kho Git thành công!\nHệ sinh thái nhận diện: ${(d.detected_stacks||[]).join(', ')}`); }
    else { alert('Lỗi Git Clone: ' + (d.detail || r.status)); }
    return;
  }

  const payload = {edit_id, name, mode, stacks};
  if(mode === 'ssh'){
    payload.ssh_host = document.getElementById('sHost').value.trim();
    payload.ssh_port = parseInt(document.getElementById('sPort').value || '22');
    payload.os_type = document.getElementById('sOs').value;
    payload.ssh_user = document.getElementById('sUser').value.trim();
    payload.ssh_auth = document.getElementById('sAuth').value;
    payload.ssh_password = document.getElementById('sPass').value;
    payload.custom_key = document.getElementById('sCustomKey').value;
    payload.remote_paths = document.getElementById('sPaths').value.trim();
    if(!payload.ssh_host || !payload.ssh_user) return alert('Vui lòng nhập IP/Host và Username SSH!');
  } else {
    payload.path = document.getElementById('pPath').value.trim();
    if(!payload.path) return alert('Vui lòng nhập Đường dẫn thư mục!');
  }
  const r = await fetch('/api/projects', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload)});
  const d = await r.json().catch(()=>({}));
  if(r.ok){ closeProjectModal(); resetForm(); loadProjects(); alert('Đã lưu dự án thành công!'); }
  else { alert('Không thể lưu dự án:\n' + (d.detail || r.status)); }
}
async function delProject(pid){
  if(!(await uiConfirm('Xóa dự án này khỏi danh sách quản lý?'))) return;
  const r = await fetch('/api/projects/'+encodeURIComponent(pid), {method:'DELETE'});
  if(r.ok){ loadProjects(); } else { alert('Không xóa được dự án (HTTP '+r.status+')'); }
}
async function testSsh(pid){
  const r = await fetch('/api/projects/'+pid+'/test-ssh', {method:'POST'});
  const d = await r.json();
  alert(d.ok ? ('KẾT NỐI SSH THÀNH CÔNG!\n' + d.info) : ('LỖI KẾT NỐI SSH:\n' + d.error));
}
async function triggerScan(projectId, mode){
  const r = await fetch('/api/scan', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({project_id:projectId, mode, audit_model:(document.getElementById('kModel')||{}).value||'qwen3-vl:8b', critic_model:(document.getElementById('criticModelSel')||{}).value||'deepseek-r1:14b'})});
  const d = await r.json();
  if(!r.ok){ return alert('BỊ CHẶN BỞI SCOPE GUARDRAIL:\n' + (d.detail || 'Mục tiêu ngoài phạm vi cho phép!')); }
  if(d.job_id){ activeJobId = d.job_id; showTab('jobs', document.querySelectorAll('.nav button')[3]); loadJobs(); loadJobLog(d.job_id); }
}
async function runManualDiff(){
  const name = document.getElementById('diffName').value.trim() || 'patch-diff';
  const model = document.getElementById('diffModel').value;
  const diff_text = document.getElementById('diffText').value;
  if(!diff_text.trim()) return alert('Vui lòng dán nội dung git diff!');
  const r = await fetch('/api/patch-diff', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({name,model,diff_text})});
  const d = await r.json();
  if(d.job_id){ activeJobId = d.job_id; showTab('jobs', document.querySelectorAll('.nav button')[3]); loadJobs(); loadJobLog(d.job_id); }
}
function fmtDur(sec){
  sec = Math.max(0, Math.floor(sec || 0));
  const h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60), s = sec % 60;
  const pad = n => String(n).padStart(2, '0');
  return h > 0 ? `${h}:${pad(m)}:${pad(s)}` : `${pad(m)}:${pad(s)}`;
}
async function loadTelemetry(){
  try {
    const r = await fetch('/api/telemetry'); if(!r.ok) return;
    const d = await r.json();
    const pill = document.getElementById('gpuPill');
    const txt = document.getElementById('gpuText');
    if(!pill || !txt) return;
    const job = d.active_job;
    const isBusy = Boolean(job) || (d.gpu_ok && d.gpu_util >= 10);
    pill.classList.toggle('busy', isBusy);
    let label = '';
    if(d.gpu_ok){
      const stateTxt = isBusy ? `GPU ${d.gpu_util}%` : 'GPU Rảnh';
      label = `${stateTxt} · VRAM ${d.vram_used_mib} MiB / ${d.vram_total_mib} MiB`;
    } else {
      label = isBusy ? 'Đang chạy quét' : 'Hệ thống Rảnh';
    }
    if(job){
      label += ` · ${fmtDur(job.elapsed_sec)} (${job.progress}%)`;
    }
    txt.textContent = label;
    const mInfo = (d.loaded_models||[]).map(m=>`${m.name} (${m.gpu_pct}% GPU)`).join(', ') || 'Chưa nạp model';
    pill.title = (d.gpu_ok ? `GPU: ${d.gpu_util}% | VRAM: ${d.vram_used_mib}/${d.vram_total_mib} MiB | Nhiệt độ: ${d.gpu_temp}°C | ` : '') + `Ollama: ${mInfo}` + (job ? ` | Đang chạy: ${job.step_label}` : '');
  } catch(e){}
}
async function loadJobs(){
  const r = await fetch('/api/jobs'); const list = await r.json();
  document.getElementById('kpiJobs').textContent = list.filter(j=>j.status==='RUNNING').length;
  const nowSec = Date.now() / 1000;
  document.getElementById('jobsTable').innerHTML = list.map(j=>{
    const pct = j.status === 'COMPLETED' ? 100 : (j.progress || (j.status==='RUNNING'?5:0));
    const dur = j.started_ts ? ((j.status==='RUNNING' ? nowSec : (j.finished_ts||nowSec)) - j.started_ts) : 0;
    const cls = j.status==='COMPLETED' ? 'done' : (j.status==='FAILED'||j.status==='INTERRUPTED' ? 'fail' : '');
    return `<tr><td><code>${j.id}</code></td><td>${j.title}${j.status==='RUNNING'&&j.step_label?`<br><small style="color:#94a3b8">${j.step_label}</small>`:''}</td><td class="st-${j.status}">${statusLabel(j.status)}</td>
    <td><div style="display:flex;justify-content:space-between;font-size:11.5px"><span>${pct}%</span><span style="color:#94a3b8">${dur>0?fmtDur(dur):'-'}</span></div><div class="pbar"><div class="pbar-fill ${cls}" style="width:${pct}%"></div></div></td>
    <td>${j.started}</td>
    <td><button class="btn btn-primary" onclick="activeJobId='${j.id}';loadJobLog('${j.id}')">Xem Log</button>${j.status==='RUNNING'?`<button class="btn btn-danger" onclick="stopJob('${j.id}')">Dừng</button>`:`${j.steps&&j.status!=='COMPLETED'?`<button class="btn btn-ai" onclick="resumeJob('${j.id}')">Chạy tiếp</button>`:''}${j.steps?`<button class="btn btn-green" onclick="retryJob('${j.id}')">Chạy mới</button>`:''}<button class="btn btn-gray" onclick="delJob('${j.id}')">Xóa</button>`}</td></tr>`;
  }).join('');
  const cur = list.find(x=>x.id===activeJobId) || list.find(x=>x.status==='RUNNING');
  const wrap = document.getElementById('liveProgWrap');
  if(cur && wrap){
    wrap.classList.remove('hidden');
    const pct = cur.status==='COMPLETED' ? 100 : (cur.progress || 5);
    const dur = cur.started_ts ? ((cur.status==='RUNNING' ? nowSec : (cur.finished_ts||nowSec)) - cur.started_ts) : 0;
    document.getElementById('liveProgStep').textContent = `${cur.title} — ${cur.step_label || statusLabel(cur.status)}`;
    document.getElementById('liveProgMeta').textContent = `${pct}% · Đã chạy: ${fmtDur(dur)}`;
    const fill = document.getElementById('liveProgFill');
    fill.style.width = pct + '%';
    fill.className = 'pbar-fill ' + (cur.status==='COMPLETED'?'done':(cur.status==='FAILED'||cur.status==='INTERRUPTED'?'fail':''));
  }
}
async function stopJob(jid){ if(!confirm('Dừng tác vụ đang chạy?')) return; await fetch('/api/jobs/'+jid+'/stop', {method:'POST'}); loadJobs(); }
let lastLogText = '';
let lastLogJobId = '';
function statusLabel(st){
  return {RUNNING:'Đang chạy', COMPLETED:'Hoàn tất', FAILED:'Lỗi', INTERRUPTED:'Gián đoạn'}[st] || st;
}
function scrollLogBottom(){
  const pre = document.getElementById('jobLog');
  pre.scrollTop = pre.scrollHeight;
}
function downloadCollector(kind){
  if(!window._collectorToken) return alert('Chưa tải xong token!');
  const ep = kind === 'win' ? 'win-collector' : 'linux-collector';
  window.open(`/download/${ep}?token=${encodeURIComponent(window._collectorToken)}&dl=1`, '_blank');
}
async function loadJobLog(jid){
  const r = await fetch('/api/jobs/'+jid+'/log'); const d = await r.json();
  const pre = document.getElementById('jobLog');
  const txt = d.log || '(Chưa có dữ liệu nhật ký)';
  const isNewJob = (jid !== lastLogJobId);
  if(!isNewJob && txt === lastLogText) return;
  const wasAtBottom = (pre.scrollHeight - pre.scrollTop - pre.clientHeight) < 45;
  lastLogJobId = jid;
  lastLogText = txt;
  pre.textContent = txt;
  if(isNewJob || wasAtBottom) pre.scrollTop = pre.scrollHeight;
}
async function loadReportFolders(){
  const r = await fetch('/api/reports'); const folders = await r.json();
  document.getElementById('kpiRep').textContent = folders.length;
  const sel = document.getElementById('repFolder');
  sel.innerHTML = folders.map(f=>`<option value="${f}">${f}</option>`).join('');
  if(folders.length) loadReportFiles();
}
async function loadReportSummary(folder){
  const box = document.getElementById('repIntelBox');
  if(!box || !folder) return;
  try {
    const r = await fetch('/api/reports/'+encodeURIComponent(folder)+'/summary');
    if(!r.ok){ box.classList.add('hidden'); return; }
    const d = await r.json();
    const cis = d.cis || {};
    const scoreTxt = cis.available ? `${cis.score}/100 (Hạng ${cis.grade})` : 'Chưa có snapshot OS';
    const scoreCol = !cis.available ? '#94a3b8' : (cis.score >= 80 ? '#4ade80' : (cis.score >= 65 ? '#facc15' : '#f87171'));
    const dt = d.delta || {};
    const deltaTxt = dt.has_prev ? `+${dt.new_count} mới / -${dt.fixed_count} đã vá` : 'Đợt đầu tiên';
    let html = `<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:10px;margin-bottom:10px">
      <div style="background:#0f172a;padding:10px 12px;border-radius:8px;border:1px solid #1e293b"><div style="font-size:11px;color:#94a3b8">Điểm CIS Compliance (Lynis/CIS)</div><div style="font-size:18px;font-weight:700;color:${scoreCol}">${scoreTxt}</div></div>
      <div style="background:#0f172a;padding:10px 12px;border-radius:8px;border:1px solid #1e293b"><div style="font-size:11px;color:#94a3b8">Chuỗi tấn công ghép (Wiz)</div><div style="font-size:18px;font-weight:700;color:${(d.attack_paths||[]).length?'#f87171':'#4ade80'}">${(d.attack_paths||[]).length} Attack Paths</div></div>
      <div style="background:#0f172a;padding:10px 12px;border-radius:8px;border:1px solid #1e293b"><div style="font-size:11px;color:#94a3b8">CVE đang bị khai thác (CISA KEV)</div><div style="font-size:18px;font-weight:700;color:${d.kev_count?'#f87171':'#4ade80'}">${d.kev_count||0} KEV</div></div>
      <div style="background:#0f172a;padding:10px 12px;border-radius:8px;border:1px solid #1e293b"><div style="font-size:11px;color:#94a3b8">Biến động vs đợt trước (DefectDojo)</div><div style="font-size:15px;font-weight:700;color:#38bdf8">${deltaTxt}</div></div>
    </div>`;
    if((d.attack_paths||[]).length){
      html += `<details open style="margin-top:6px"><summary style="cursor:pointer;color:#fda4af;font-weight:700">Chuỗi tấn công ghép (Wiz Toxic Combinations — ${d.attack_paths.length})</summary><table style="margin-top:6px"><tr><th>Mức độ</th><th>Kịch bản</th><th>Chuỗi khai thác</th><th>Hành động cắt đứt</th></tr>`
        + d.attack_paths.map(a=>`<tr><td><span class="sev-${a.severity}">${a.severity}</span></td><td><b>${a.title}</b></td><td>${a.chain}</td><td>${a.action}</td></tr>`).join('') + `</table></details>`;
    }
    if(cis.available && (cis.checks||[]).length){
      html += `<details style="margin-top:8px"><summary style="cursor:pointer;color:#93c5fd;font-weight:700">Chi tiết Chấm điểm CIS Scorecard (${cis.pass_count} PASS · ${cis.warn_count} WARN · ${cis.fail_count} FAIL)</summary><table style="margin-top:6px"><tr><th>Mã CIS</th><th>Tiêu chí</th><th>Kết quả</th><th>Chi tiết</th></tr>`
        + cis.checks.map(c=>`<tr><td><code>${c.id}</code></td><td>${c.name}</td><td><span class="sev-${c.status==='FAIL'?'CRITICAL':(c.status==='WARN'?'MEDIUM':'LOW')}">${c.status}</span></td><td>${c.detail}</td></tr>`).join('') + `</table></details>`;
    }
    const aid = d.anti_ai_defense || {};
    if(aid.checks && aid.checks.length){
      html += `<details style="margin-top:8px"><summary style="cursor:pointer;color:#c4b5fd;font-weight:700">🛡️ Phòng thủ chống Tấn công AI Tự động (artex-global Defense Pack — Điểm: ${aid.score}/100 · Hạng ${aid.grade})</summary><table style="margin-top:6px"><tr><th>Mã</th><th>Tiêu chí Phòng vệ AI</th><th>Trạng thái</th><th>Khuyến nghị Hardening</th></tr>`
        + aid.checks.map(c=>`<tr><td><code>${c.id}</code></td><td>${c.title}</td><td><span class="sev-${c.status==='FAIL'?'CRITICAL':(c.status==='WARN'?'MEDIUM':'LOW')}">${c.status}</span></td><td><code>${c.fix}</code></td></tr>`).join('')
        + `</table><pre style="margin-top:6px;font-size:11.5px;background:#020617;padding:8px;border-radius:6px;overflow:auto">${aid.sigma_rule||''}</pre></details>`;
    }
    box.innerHTML = html;
    box.classList.remove('hidden');
  } catch(e){ box.classList.add('hidden'); }
}
async function runMailAudit(){
  const url = (document.getElementById('kUrl').value || '').trim();
  if(!url){ alert('Vui lòng nhập tên miền hoặc URL (VD: example.com) vào ô mục tiêu ở trên!'); return; }
  const out = document.getElementById('osintOut');
  out.classList.remove('hidden');
  out.innerHTML = '<p style="color:#4ade80">📧 Đang kiểm toán Mail Server (SPF, DKIM, DMARC, MTA-STS, CAA, SMTP STARTTLS, VRFY, DNSBL) cho <code>'+url+'</code>...</p>';
  const r = await fetch('/api/mail-audit', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({domain: url})
  });
  const d = await r.json();
  if(!r.ok){ out.innerHTML = '<p style="color:#f87171">Lỗi: '+(d.detail||r.status)+'</p>'; return; }
  out.innerHTML = d.html;
}
async function runOsintDomain(){
  const url = (document.getElementById('kUrl').value || '').trim();
  if(!url){ alert('Vui lòng nhập URL/tên miền mục tiêu ở ô trên!'); return; }
  const out = document.getElementById('osintOut');
  out.classList.remove('hidden');
  out.innerHTML = '<p style="color:#38bdf8">🔭 Đang kiểm tra Passive OSINT (SPF/DMARC/MX, crt.sh, chuỗi TLS Android Cross-Chain) cho <code>'+url+'</code>...</p>';
  const r = await fetch('/api/osint-domain', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({target: url})
  });
  const d = await r.json();
  if(!r.ok){ out.innerHTML = '<p style="color:#f87171">Lỗi: '+(d.detail||r.status)+'</p>'; return; }
  out.innerHTML = d.html;
}
async function buildDfirTimeline(){
  const folder = document.getElementById('repFolder').value;
  if(!folder){ alert('Chưa chọn đợt báo cáo!'); return; }
  const out = document.getElementById('repContent');
  out.innerHTML = '<p style="color:#38bdf8">🔬 Đang dựng Agentless DFIR Super-Timeline cho <code>'+folder+'</code>...</p>';
  const r = await fetch('/api/reports/'+encodeURIComponent(folder)+'/dfir-timeline', {method:'POST'});
  if(!r.ok){ const d = await r.json(); alert('Lỗi: '+(d.detail||r.status)); return; }
  await loadReportFiles();
  const sel = document.getElementById('repFile');
  for(const opt of sel.options){ if(opt.value === '00b_dfir_super_timeline.md'){ sel.value = opt.value; break; } }
  viewReportFile();
}
async function runCalibration(){
  const out = document.getElementById('calOut');
  out.classList.remove('hidden');
  out.innerHTML = '<p style="color:#38bdf8">🧪 Đang chạy bộ kiểm chuẩn YARA / TLS Cross-Chain / SPF-DMARC / ARTEX Guardrails...</p>';
  const r = await fetch('/api/calibration');
  const d = await r.json();
  const rows = (d.checks||[]).map(c=>`<tr><td><code>${c.id}</code></td><td>${c.name}</td><td><span class="sev-${c.status==='PASS'?'LOW':'CRITICAL'}">${c.status}</span></td><td>${c.detail}</td></tr>`).join('');
  out.innerHTML = `<div style="background:#020617;border:1px solid ${d.all_pass?'#22c55e':'#ef4444'};border-radius:8px;padding:10px"><b>Kết quả Kiểm chuẩn (${d.timestamp}): ${d.passed}/${d.total} PASS</b><table style="margin-top:6px"><tr><th>Mã</th><th>Hạng mục</th><th>Trạng thái</th><th>Chi tiết</th></tr>${rows}</table></div>`;
}
function setPurplePreset(q){
  document.getElementById('purpleQ').value = q;
  runPurpleHunt();
}
async function runPurpleHunt(){
  const q = (document.getElementById('purpleQ').value || '').trim();
  if(!q){ alert('Vui lòng nhập câu hỏi săn mối đe dọa!'); return; }
  const model = document.getElementById('purpleModel').value || 'qwen3-vl:8b';
  const scope = document.getElementById('purpleScope').value || 'current';
  const folder = scope === 'current' ? (document.getElementById('repFolder').value || '') : '';
  const out = document.getElementById('purpleOut');
  out.classList.remove('hidden');
  out.innerHTML = '<p style="color:#c4b5fd">🟣 Purple AI đang truy vấn kho bằng chứng bằng model <code>'+model+'</code> (tối ưu 8GB VRAM)...</p>';
  try {
    const r = await fetch('/api/ai/hunt', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({question: q, folder: folder, model: model})
    });
    const d = await r.json();
    if(!r.ok){ out.innerHTML = '<p style="color:#f87171">Lỗi: '+(d.detail||r.status)+'</p>'; return; }
    out.innerHTML = '<div style="font-size:12px;color:#94a3b8;margin-bottom:6px">Model: <code>'+d.model+'</code> · Thời gian: <b>'+d.elapsed_sec+'s</b> · Nguồn: <code>'+(d.scanned_folders||[]).join(', ')+'</code></div>' + d.answer_html;
  } catch(e){
    out.innerHTML = '<p style="color:#f87171">Lỗi kết nối Purple AI: '+e+'</p>';
  }
}
async function buildStorylineGraph(){
  const folder = document.getElementById('repFolder').value;
  if(!folder){ alert('Chưa chọn đợt báo cáo!'); return; }
  const out = document.getElementById('repContent');
  out.innerHTML = '<p style="color:#38bdf8">🕸️ Đang dựng SentinelOne Storyline + ARTEX Dual-Graph cho <code>'+folder+'</code>...</p>';
  const r = await fetch('/api/reports/'+encodeURIComponent(folder)+'/storyline', {method:'POST'});
  const d = await r.json();
  if(!r.ok){ alert('Lỗi: '+(d.detail||r.status)); return; }
  await loadReportFiles();
  const sel = document.getElementById('repFile');
  for(const opt of sel.options){ if(opt.value === '09_storyline_dual_graph.md'){ sel.value = opt.value; break; } }
  viewReportFile();
}
async function runAgenticVerify(){
  const folder = document.getElementById('repFolder').value;
  if(!folder){ alert('Chưa chọn đợt báo cáo!'); return; }
  const model = document.getElementById('purpleModel').value || 'qwen3-vl:8b';
  if(!confirm('Chạy ARTEX Defensive Planner-Worker (chỉ-đọc, chống báo động giả) cho '+folder+' bằng model '+model+'?')) return;
  const out = document.getElementById('repContent');
  out.innerHTML = '<p style="color:#fde047">🛡️ AI Verifier (Guardrails Read-Only, concurrency=1) đang xác minh từng phát hiện CRITICAL/HIGH bằng <code>'+model+'</code>...</p>';
  const r = await fetch('/api/reports/'+encodeURIComponent(folder)+'/ai-verify', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({model: model, max_findings: 6})
  });
  const d = await r.json();
  if(!r.ok){ alert('Lỗi: '+(d.detail||r.status)); return; }
  await loadReportFiles();
  const sel = document.getElementById('repFile');
  for(const opt of sel.options){ if(opt.value === '09b_ai_verified_receipts.md'){ sel.value = opt.value; break; } }
  viewReportFile();
}
async function setTriage(fp, sel){
  await fetch('/api/triage', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({fingerprint:fp, status:sel.value})});
  sel.style.borderColor = sel.value==='FIXED' ? '#22c55e' : (sel.value==='FALSE_POSITIVE' ? '#64748b' : '#0284c7');
}
async function loadReportFiles(){
  const folder = document.getElementById('repFolder').value; if(!folder) return;
  loadReportSummary(folder);
  const r = await fetch('/api/reports/'+encodeURIComponent(folder)); const files = await r.json();
  const sel = document.getElementById('repFile');
  sel.innerHTML = files.map(f=>`<option value="${f}">${f}</option>`).join('');
  if(files.length) viewReportFile();
}
async function viewReportFile(){
  const folder = document.getElementById('repFolder').value;
  const file = document.getElementById('repFile').value; if(!folder || !file) return;
  const r = await fetch('/api/reports/'+encodeURIComponent(folder)+'/'+encodeURIComponent(file));
  const d = await r.json();
  document.getElementById('repContent').innerHTML = d.html;
}

async function delJob(jid){
  if(!(await uiConfirm('Xóa lịch sử và log của tác vụ này?'))) return;
  await fetch('/api/jobs/'+jid, {method:'DELETE'}); loadJobs();
}
async function clearFinishedJobs(){
  if(!(await uiConfirm('Xóa toàn bộ lịch sử các tác vụ đã xong / lỗi / gián đoạn?'))) return;
  await fetch('/api/jobs', {method:'DELETE'}); loadJobs();
  document.getElementById('jobLog').textContent = 'Đã dọn sạch lịch sử tác vụ.';
}
async function loadNotifAndScheds(){
  try {
    const nr = await fetch('/api/notifications'); if(nr.ok){ const nd = await nr.json(); document.getElementById('tgEnabled').checked = !!nd.enabled; document.getElementById('tgChat').value = nd.chat_id || ''; }
    const ps = document.getElementById('scProj'); if(ps && cachedProjects.length){ ps.innerHTML = cachedProjects.map(p=>`<option value="${p.id}">${p.name}</option>`).join(''); }
    const sr = await fetch('/api/schedules'); if(sr.ok){
      const list = await sr.json();
      document.getElementById('scList').innerHTML = list.length ? list.map(s=>`<div style="display:flex;justify-content:space-between;align-items:center;padding:5px 0;border-bottom:1px solid #1e293b"><span><b>${s.project_name||s.project_id}</b> · ${s.freq==='daily'?'Hằng ngày':'Chủ nhật'} ${s.time} (${s.mode})</span><button class="btn btn-danger" onclick="delSchedule('${s.id}')">Xóa</button></div>`).join('') : '<span style="color:#94a3b8">Chưa có lịch quét tự động nào.</span>';
    }
  } catch(e){}
}
async function saveNotif(){
  const payload = {enabled: document.getElementById('tgEnabled').checked, bot_token: document.getElementById('tgToken').value.trim(), chat_id: document.getElementById('tgChat').value.trim()};
  const r = await fetch('/api/notifications', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload)});
  if(r.ok){ document.getElementById('tgToken').value=''; alert('Đã lưu cấu hình Telegram!'); }
}
async function testNotif(){
  const r = await fetch('/api/notifications/test', {method:'POST'}); const d = await r.json();
  alert(d.ok ? 'Gửi tin nhắn test Telegram thành công!' : ('Lỗi gửi Telegram: ' + d.error));
}
async function addSchedule(){
  const pid = document.getElementById('scProj').value; if(!pid) return alert('Chưa chọn dự án!');
  const p = cachedProjects.find(x=>x.id===pid);
  const payload = {project_id: pid, project_name: p?p.name:pid, mode: document.getElementById('scMode').value, freq: document.getElementById('scFreq').value, time: document.getElementById('scTime').value.trim()||'02:00', weekday: 6, enabled: true};
  await fetch('/api/schedules', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload)});
  loadNotifAndScheds();
}
async function delSchedule(sid){
  await fetch('/api/schedules/'+sid, {method:'DELETE'}); loadNotifAndScheds();
}
async function loadNotifAndScheds(){
  try {
    const nr = await fetch('/api/notifications'); if(nr.ok){ const nd = await nr.json(); document.getElementById('tgEnabled').checked = !!nd.enabled; document.getElementById('tgChat').value = nd.chat_id || ''; }
    const ps = document.getElementById('scProj'); if(ps && cachedProjects.length){ ps.innerHTML = cachedProjects.map(p=>`<option value="${p.id}">${p.name}</option>`).join(''); }
    const sr = await fetch('/api/schedules'); if(sr.ok){
      const list = await sr.json();
      document.getElementById('scList').innerHTML = list.length ? list.map(s=>`<div style="display:flex;justify-content:space-between;align-items:center;padding:5px 0;border-bottom:1px solid #1e293b"><span><b>${s.project_name||s.project_id}</b> · ${s.freq==='daily'?'Hằng ngày':'Chủ nhật'} ${s.time} (${s.mode})</span><button class="btn btn-danger" onclick="delSchedule('${s.id}')">Xóa</button></div>`).join('') : '<span style="color:#94a3b8">Chưa có lịch quét tự động nào.</span>';
    }
  } catch(e){}
}
async function saveNotif(){
  const payload = {enabled: document.getElementById('tgEnabled').checked, bot_token: document.getElementById('tgToken').value.trim(), chat_id: document.getElementById('tgChat').value.trim()};
  const r = await fetch('/api/notifications', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload)});
  if(r.ok){ document.getElementById('tgToken').value=''; alert('Đã lưu cấu hình Telegram!'); }
}
async function testNotif(){
  const r = await fetch('/api/notifications/test', {method:'POST'}); const d = await r.json();
  alert(d.ok ? 'Gửi tin nhắn test Telegram thành công!' : ('Lỗi gửi Telegram: ' + d.error));
}
async function addSchedule(){
  const pid = document.getElementById('scProj').value; if(!pid) return alert('Chưa chọn dự án!');
  const p = cachedProjects.find(x=>x.id===pid);
  const payload = {project_id: pid, project_name: p?p.name:pid, mode: document.getElementById('scMode').value, freq: document.getElementById('scFreq').value, time: document.getElementById('scTime').value.trim()||'02:00', weekday: 6, enabled: true};
  await fetch('/api/schedules', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload)});
  loadNotifAndScheds();
}
async function delSchedule(sid){
  await fetch('/api/schedules/'+sid, {method:'DELETE'}); loadNotifAndScheds();
}
async function resumeJob(jid){
  const r = await fetch('/api/jobs/'+jid+'/resume', {method:'POST'});
  const d = await r.json();
  if(d.job_id){ activeJobId = d.job_id; loadJobs(); loadJobLog(d.job_id); }
}
async function retryJob(jid){
  const r = await fetch('/api/jobs/'+jid+'/retry', {method:'POST'});
  const d = await r.json();
  if(d.job_id){ activeJobId = d.job_id; loadJobs(); loadJobLog(d.job_id); }
}
async function delReportFolder(){
  const folder = document.getElementById('repFolder').value;
  if(!folder) return alert('Chưa chọn đợt báo cáo!');
  if(!(await uiConfirm('Xóa vĩnh viễn toàn bộ thư mục báo cáo: ' + folder + ' ?'))) return;
  try {
    const r = await fetch('/api/reports/'+encodeURIComponent(folder), {method:'DELETE'});
    const d = await r.json().catch(()=>({}));
    if(r.ok){
      document.getElementById('repContent').innerHTML = '<p style="color:#4ade80">✅ Đã xóa vĩnh viễn đợt báo cáo: <code>'+folder+'</code></p>';
      const ib = document.getElementById('repIntelBox'); if(ib) ib.classList.add('hidden');
      loadReportFolders();
    } else {
      alert('Không xóa được báo cáo: ' + (d.detail || r.status));
    }
  } catch(e) {
    alert('Lỗi kết nối khi xóa báo cáo: ' + e);
  }
}

function exportReport(fmt){
  const folder = document.getElementById('repFolder').value;
  if(!folder) return alert('Vui lòng chọn đợt báo cáo!');
  window.open('/api/reports/'+encodeURIComponent(folder)+'/export/'+fmt, '_blank');
}
async function loadScope(){
  try { const r = await fetch('/api/scope'); if(r.ok){ const d = await r.json(); const el = document.getElementById('scopeAllow'); if(el) el.value = (d.allowed||[]).join(', '); } } catch(e){}
}
async function saveScope(){
  const raw = (document.getElementById('scopeAllow')||{}).value || '';
  const allowed = raw.split(',').map(x=>x.trim()).filter(Boolean);
  await fetch('/api/scope', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({allowed})});
  alert('Đã lưu Scope Guardrail (' + (allowed.length ? allowed.join(', ') : 'Mở linh hoạt') + ')!');
}
async function runKatanaScan(){
  const url = document.getElementById('kUrl').value.trim();
  const name = document.getElementById('kName').value.trim() || 'web-surface';
  const depth = parseInt(document.getElementById('kDepth').value || '3');
  const with_ai = document.getElementById('kAi').value === 'yes';
  const with_nuclei = document.getElementById('kNuclei') ? document.getElementById('kNuclei').checked : true;
  const with_nmap = document.getElementById('kNmap') ? document.getElementById('kNmap').checked : true;
  const with_subfinder = document.getElementById('kSubfinder') ? document.getElementById('kSubfinder').checked : false;
  if(!url.startsWith('http')) return alert('Vui lòng nhập URL hợp lệ bắt đầu bằng http:// hoặc https://');
  const r = await fetch('/api/katana-scan', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({url,name,depth,with_ai,with_nuclei,with_nmap,with_subfinder, audit_model:(document.getElementById('kModel')||document.getElementById('auditModelSel')||{}).value||'qwen3-vl:8b'})});
  const d = await r.json();
  if(!r.ok) return alert('RoE Gate / Lỗi: ' + (d.detail || r.status));
  if(d.job_id){ activeJobId = d.job_id; showTab('jobs', document.querySelectorAll('.nav button')[3]); loadJobs(); loadJobLog(d.job_id); }
}

// ===== v7.5.0 JS: RoE Gate, Audit Task Tree (ATT), Passive HAR, OPPLAN & Plugin Store =====
function loadFileIntoTextarea(inp, targetId){
  const f = inp.files && inp.files[0];
  if(!f) return;
  const reader = new FileReader();
  reader.onload = () => { document.getElementById(targetId).value = reader.result || ''; };
  reader.readAsText(f);
}

async function loadRoePanel(){
  try {
    const r = await fetch('/api/roe');
    if(r.ok){
      const d = await r.json();
      const act = d.active || {};
      document.getElementById('roeName').value = act.name || 'default-enterprise-roe';
      document.getElementById('roeAllow').value = (act.allowed_targets || []).join(', ');
      document.getElementById('roeDeny').value = (act.denied_targets || []).join(', ');
      document.getElementById('roeStrict').checked = !!act.enforce_strict;
    }
    const lr = await fetch('/api/roe/logs?limit=25');
    if(lr.ok){
      const logs = await lr.json();
      const rows = (logs.logs || []).map(x => `<tr><td>${x.ts}</td><td>${x.actor}</td><td><code>${x.mode}</code></td><td><code>${x.target}</code></td><td><span class="${x.decision==='ALLOW'?'sev-LOW':'sev-CRITICAL'}">${x.decision}</span></td><td>${x.reason}</td></tr>`).join('');
      document.getElementById('roeLogBox').innerHTML = `<table><thead><tr><th>Thời gian</th><th>Actor</th><th>Mode</th><th>Target</th><th>Quyết định</th><th>Lý do</th></tr></thead><tbody>${rows||'<tr><td colspan="6">Chưa có log</td></tr>'}</tbody></table>`;
    }
  } catch(e){}
}

async function saveRoePolicy(){
  const name = document.getElementById('roeName').value.trim() || 'default-enterprise-roe';
  const allowed_targets = document.getElementById('roeAllow').value.split(',').map(x=>x.trim()).filter(Boolean);
  const denied_targets = document.getElementById('roeDeny').value.split(',').map(x=>x.trim()).filter(Boolean);
  const enforce_strict = document.getElementById('roeStrict').checked;
  const r = await fetch('/api/roe', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({name, allowed_targets, denied_targets, enforce_strict, is_active:true})});
  const d = await r.json();
  document.getElementById('roeStatusMsg').textContent = r.ok ? `✅ Đã lưu RoE Policy '${d.name}' (Strict=${d.enforce_strict}, Allowed=${(d.allowed_targets||[]).length})` : ('❌ ' + (d.detail || r.status));
  loadRoePanel();
}

let cachedAtts = [];
async function loadAttList(){
  try {
    const [rAtt, rRep] = await Promise.all([fetch('/api/att'), fetch('/api/reports')]);
    if(rRep.ok){
      const reps = await rRep.json();
      const opts = ['<option value="">-- Chọn thư mục báo cáo để đồng bộ --</option>'].concat(reps.map(f=>`<option value="${f}">${f}</option>`));
      document.getElementById('attSyncFolder').innerHTML = opts.join('');
    }
    if(rAtt.ok){
      const d = await rAtt.json();
      cachedAtts = d.items || [];
      const sel = document.getElementById('attSel');
      sel.innerHTML = cachedAtts.length
        ? cachedAtts.map(a=>`<option value="${a.id}">${a.name} (${a.coverage_pct}% — PASS:${a.pass_count} FAIL:${a.fail_count})</option>`).join('')
        : '<option value="">(Chưa có Audit Task Tree — bấm + Tạo ATT mới)</option>';
      renderSelectedAtt();
    }
  } catch(e){}
}

async function createAttTree(){
  const name = document.getElementById('attNewName').value.trim() || 'OWASP ASVS Audit';
  const target = document.getElementById('attNewTarget').value.trim();
  const r = await fetch('/api/att', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({name, target})});
  if(r.ok){ document.getElementById('attNewName').value = ''; await loadAttList(); }
}

function renderSelectedAtt(){
  const id = document.getElementById('attSel').value;
  const att = cachedAtts.find(x=>x.id===id);
  if(!att){
    document.getElementById('attSummaryBar').innerHTML = '';
    document.getElementById('attTreeContainer').innerHTML = '<p style="color:#94a3b8">Chưa chọn Audit Task Tree.</p>';
    return;
  }
  document.getElementById('attSummaryBar').innerHTML = `<b>Target:</b> <code>${att.target||'N/A'}</code> | <b>Độ phủ OWASP ASVS:</b> <span class="badge">${att.coverage_pct}%</span> | <span class="sev-LOW">PASS: ${att.pass_count}</span> <span class="sev-CRITICAL">FAIL: ${att.fail_count}</span> <span class="sev-MEDIUM">PENDING: ${att.pending_count}</span>`;
  let html = '';
  for(const ch of (att.tree||[])){
    const rows = (ch.controls||[]).map(c=>{
      const cls = c.status==='PASS'?'sev-LOW':(c.status==='FAIL'?'sev-CRITICAL':(c.status==='IN_PROGRESS'?'sev-MEDIUM':'badge'));
      const ev = (c.evidence||[]).slice(0,3).map(e=>`<div style="font-size:11px;color:#fca5a5">${e}</div>`).join('');
      return `<tr><td><code>${c.id}</code></td><td>${c.title}${ev}</td><td><span class="${cls}">${c.status}</span></td><td><select style="width:120px;padding:3px" onchange="setAttCtrl('${att.id}','${c.id}',this.value)">${['PENDING','IN_PROGRESS','PASS','FAIL','NA'].map(s=>`<option value="${s}" ${c.status===s?'selected':''}>${s}</option>`).join('')}</select></td></tr>`;
    }).join('');
    html += `<div style="margin-bottom:12px"><h3 style="margin:6px 0;font-size:14px;color:#38bdf8">${ch.title}</h3><table><thead><tr><th style="width:70px">Mã</th><th>Hạng mục kiểm toán &amp; Bằng chứng</th><th style="width:95px">Trạng thái</th><th style="width:130px">Cập nhật</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  }
  document.getElementById('attTreeContainer').innerHTML = html;
}

async function setAttCtrl(attId, controlId, status){
  await fetch(`/api/att/${encodeURIComponent(attId)}/control`, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({control_id:controlId, status})});
  await loadAttList();
  document.getElementById('attSel').value = attId;
  renderSelectedAtt();
}

async function syncSelectedAtt(){
  const attId = document.getElementById('attSel').value;
  const folder = document.getElementById('attSyncFolder').value;
  if(!attId || !folder) return alert('Chọn cả ATT và thư mục báo cáo!');
  const r = await fetch(`/api/att/${encodeURIComponent(attId)}/sync`, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({folder})});
  const d = await r.json();
  if(!r.ok) return alert('Lỗi đồng bộ: ' + (d.detail || r.status));
  await loadAttList();
  document.getElementById('attSel').value = attId;
  renderSelectedAtt();
}

async function deleteSelectedAtt(){
  const attId = document.getElementById('attSel').value;
  if(!attId) return;
  await fetch(`/api/att/${encodeURIComponent(attId)}`, {method:'DELETE'});
  await loadAttList();
}

async function runPassiveAuditUI(){
  const target = document.getElementById('pasTarget').value.trim() || 'passive-target';
  const input_format = document.getElementById('pasFormat').value;
  const raw_text = document.getElementById('pasInput').value;
  const openapi_text = document.getElementById('pasOpenApi').value;
  if(!raw_text.trim() && !openapi_text.trim()) return alert('Vui lòng nạp file hoặc dán nội dung HAR / Nginx JSON / OpenAPI!');
  document.getElementById('pasResult').innerHTML = '<p style="color:#38bdf8">⏳ Đang phân tích thụ động (0% tác động Production)...</p>';
  const r = await fetch('/api/passive-audit', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({target, input_format, raw_text, openapi_text})});
  const d = await r.json();
  document.getElementById('pasResult').innerHTML = r.ok ? (d.html || '<pre>OK</pre>') : `<p style="color:#f87171">❌ ${d.detail || r.status}</p>`;
}

async function loadOpplanMeta(){
  try {
    const [rSk, rRep, rPrj] = await Promise.all([fetch('/api/audit-skills'), fetch('/api/reports'), fetch('/api/projects')]);
    if(rPrj.ok){
      const prjs = await rPrj.json();
      const sel = document.getElementById('supProjSel');
      if(sel) sel.innerHTML = (prjs||[]).map(p=>`<option value="${p.id}">${p.name} (${p.id})</option>`).join('');
    }
    if(rRep.ok){
      const reps = await rRep.json();
      document.getElementById('oppFolder').innerHTML = ['<option value="">(Tạo thư mục báo cáo OPPLAN mới)</option>'].concat(reps.map(f=>`<option value="${f}">${f}</option>`)).join('');
    }
    if(rSk.ok){
      const sk = (await rSk.json()).skills || [];
      document.getElementById('oppSkillsBox').innerHTML = sk.map(s=>`<label style="display:flex;align-items:center;gap:4px;font-size:12px;background:#1e293b;padding:4px 8px;border-radius:6px"><input type="checkbox" class="oppSkillCb" value="${s.id}" checked style="width:auto"> ${s.id}</label>`).join('');
    }
    loadV79ToolsStatus();
    loadMispStatsUI();
    loadIrCasesUI();
    loadSteleUI();
    loadNetAlertAssetsUI();
    loadGpuProviderUI();
  } catch(e){}
}

async function loadV79ToolsStatus(){
  try {
    const [rLlm, rVelo] = await Promise.all([fetch('/api/llm-audit/status'), fetch('/api/velociraptor/status')]);
    if(rLlm.ok){
      const d = await rLlm.json();
      const b = document.getElementById('llmToolsBadge');
      if(b) b.innerHTML = `[garak: ${d.garak?.installed ? '✅ '+d.garak.version : '⏳ chưa cài'} | Promptfoo: ${d.promptfoo?.installed ? '✅ '+d.promptfoo.version : '⏳ chưa cài'}]`;
    }
    if(rVelo.ok){
      const v = await rVelo.json();
      const b = document.getElementById('veloToolsBadge');
      if(b) b.innerHTML = `[Win Go: ${v.windows?.installed ? '✅' : '❌'} | Linux Go: ${v.linux_wsl?.installed ? '✅ '+v.linux_wsl.version : '❌'}]`;
    }
  } catch(e){}
}

async function runLlmSecurityAuditUI(){
  const model = (document.getElementById('llmAuditModel')||{}).value?.trim() || 'deepseek-v4-pro-9b-32k:latest';
  const endpoint = (document.getElementById('llmAuditEndpoint')||{}).value?.trim() || 'http://10.7.0.19:11434';
  const engine = (document.getElementById('llmAuditEngine')||{}).value || 'promptfoo';
  const profile = (document.getElementById('llmAuditProfile')||{}).value || 'quick';
  document.getElementById('llmAuditResult').innerHTML = '<p style="color:#38bdf8">⏳ Đang chạy kiểm toán AI/LLM ('+engine+' / '+profile+') và sẽ tự động xả 100% VRAM khi xong...</p>';
  const r = await fetch('/api/llm-audit/run', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({model, endpoint, engine, profile})});
  const d = await r.json();
  document.getElementById('llmAuditResult').innerHTML = r.ok ? (d.html || '<pre>OK</pre>') : `<p style="color:#f87171">❌ ${d.detail||d.error||r.status}</p>`;
}

async function runSkillspectorAuditUI(){
  const pid = (document.getElementById('supProjSel')||{}).value || '';
  document.getElementById('supResult').innerHTML = '<p style="color:#38bdf8">⏳ Đang quét AI Agent Skills &amp; MCP bằng NVIDIA/SkillSpector (71 rules · 17 categories)...</p>';
  const r = await fetch('/api/skillspector/scan', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({project_id: pid, use_llm: false})});
  const d = await r.json();
  document.getElementById('supResult').innerHTML = r.ok ? (d.html || '<pre>OK</pre>') : `<p style="color:#f87171">❌ ${d.detail||d.error||r.status}</p>`;
}

async function runVelociraptorHuntUI(){
  const pack_id = (document.getElementById('veloPackSel')||{}).value || 'win_ransomware_persistence';
  const custom_vql = (document.getElementById('veloCustomVql')||{}).value?.trim() || '';
  const target_os = pack_id.startsWith('linux') ? 'linux' : 'windows';
  document.getElementById('veloResult').innerHTML = '<p style="color:#38bdf8">⏳ Đang chạy Velociraptor VQL Threat Hunt (Go)...</p>';
  const r = await fetch('/api/velociraptor/hunt', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({pack_id, custom_vql, target_os})});
  const d = await r.json();
  document.getElementById('veloResult').innerHTML = r.ok ? (d.html || '<pre>OK</pre>') : `<p style="color:#f87171">❌ ${d.detail||d.error||r.status}</p>`;
}

async function genVeloOfflineCollectorUI(target_os){
  const r = await fetch('/api/velociraptor/offline-collector', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({target_os})});
  const d = await r.json();
  if(!r.ok) return alert(d.detail || 'Lỗi tạo Offline Collector');
  document.getElementById('veloResult').innerHTML = `<div class="card"><h3>📦 Velociraptor Offline Collector — <code>${d.filename}</code></h3><p style="color:#94a3b8;font-size:13px">${d.note}</p><pre style="white-space:pre-wrap;font-size:12px">${d.script.replace(/</g,'&lt;')}</pre></div>`;
}

async function loadMispStatsUI(){
  try {
    const r = await fetch('/api/threat-intel/misp/status');
    if(r.ok){
      const d = await r.json();
      const b = document.getElementById('mispStatsBadge');
      if(b) b.innerHTML = `[Kho IOC: <b>${d.total_iocs||0}</b> · Sync gần nhất: ${d.last_sync||'chưa sync'}]`;
    }
  } catch(e){}
}

async function syncMispFeedsUI(){
  const misp_url = (document.getElementById('mispUrl')||{}).value?.trim() || '';
  const misp_api_key = (document.getElementById('mispKey')||{}).value?.trim() || '';
  document.getElementById('mispResult').innerHTML = '<p style="color:#38bdf8">⏳ Đang đồng bộ Feodo C2, URLhaus, CISA KEV &amp; MISP API...</p>';
  const r = await fetch('/api/threat-intel/misp/sync', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({misp_url, misp_api_key})});
  const d = await r.json();
  document.getElementById('mispResult').innerHTML = r.ok ? `<p style="color:#4ade80">✅ Đã đồng bộ <b>${d.synced_rows}</b> IOC (Tổng kho: <b>${d.total_iocs}</b>). Chi tiết: <code>${JSON.stringify(d.feeds)}</code></p>` : `<p style="color:#f87171">❌ ${d.detail||r.status}</p>`;
  loadMispStatsUI();
}

async function matchMispReportUI(){
  const folder = (document.getElementById('oppFolder')||{}).value || (document.getElementById('repFolder')||{}).value;
  if(!folder) return alert('Hãy chọn 1 thư mục báo cáo ở dropdown OPPLAN phía trên!');
  document.getElementById('mispResult').innerHTML = '<p style="color:#38bdf8">⏳ Đang đối chiếu IOC trên báo cáo '+folder+'...</p>';
  const r = await fetch('/api/threat-intel/misp/match', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({folder})});
  const d = await r.json();
  document.getElementById('mispResult').innerHTML = r.ok ? (d.html || '<pre>OK</pre>') : `<p style="color:#f87171">❌ ${d.detail||r.status}</p>`;
}

async function loadIrCasesUI(){
  try {
    const r = await fetch('/api/cases');
    if(!r.ok) return;
    const d = await r.json();
    const cases = d.cases || [];
    const box = document.getElementById('irCasesBox');
    if(!box) return;
    if(!cases.length){ box.innerHTML = '<p style="color:#94a3b8;font-size:13px">Chưa có IR Case nào.</p>'; return; }
    box.innerHTML = '<table><thead><tr><th>Case ID</th><th>Mức độ</th><th>Tiêu đề</th><th>Trạng thái</th><th>Hành động</th></tr></thead><tbody>' +
      cases.slice(0,15).map(c => `<tr><td><code>${c.id}</code></td><td><b>${c.severity}</b></td><td>${c.title.replace(/</g,'&lt;')}</td><td><code>${c.status}</code></td><td><button class="btn btn-muted" style="padding:3px 8px;font-size:11px" onclick="advanceIrCaseUI('${c.id}','${c.status}')">⏩ Chuyển trạng thái</button> <button class="btn btn-primary" style="padding:3px 8px;font-size:11px" onclick="exportTheHiveUI('${c.id}')">🐝 TheHive JSON</button></td></tr>`).join('') +
      '</tbody></table>';
  } catch(e){}
}

async function createIrCaseUI(){
  const title = (document.getElementById('irTitle')||{}).value?.trim();
  if(!title) return alert('Nhập tiêu đề sự cố!');
  const severity = (document.getElementById('irSev')||{}).value || 'HIGH';
  const report_folder = (document.getElementById('oppFolder')||{}).value || '';
  const obsRaw = (document.getElementById('irObs')||{}).value || '';
  const observables = obsRaw.split(',').map(x=>x.trim()).filter(Boolean).map(x=>({dataType: /^\d+\.\d+\.\d+\.\d+$/.test(x)?'ip':'other', data:x}));
  const r = await fetch('/api/cases', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({title, severity, report_folder, observables})});
  if(r.ok){ document.getElementById('irTitle').value=''; loadIrCasesUI(); }
}

async function advanceIrCaseUI(caseId, curStatus){
  const order = ['Open','Investigating','Contained','Closed'];
  const next = order[(order.indexOf(curStatus)+1) % order.length];
  await fetch(`/api/cases/${encodeURIComponent(caseId)}`, {method:'PATCH', headers:{'Content-Type':'application/json'}, body:JSON.stringify({status: next, note: 'Chuyển trạng thái sang '+next})});
  loadIrCasesUI();
}

async function exportTheHiveUI(caseId){
  const thehive_url = (document.getElementById('thehiveUrl')||{}).value?.trim() || '';
  const r = await fetch(`/api/cases/${encodeURIComponent(caseId)}/export-thehive`, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({thehive_url})});
  const d = await r.json();
  document.getElementById('irCasesBox').insertAdjacentHTML('beforeend', `<pre style="margin-top:8px;font-size:11px;max-height:220px;overflow:auto">${JSON.stringify(d, null, 2).replace(/</g,'&lt;')}</pre>`);
}

async function runSmbAdPostureUI(){
  const target = (document.getElementById('smbTarget')||{}).value?.trim() || '10.7.0.0/24';
  document.getElementById('smbAdResult').innerHTML = '<p style="color:#38bdf8">⏳ Đang kiểm toán SMBv1, SMB Signing, LDAP/LDAPS &amp; RDP chỉ-đọc trên '+target+'...</p>';
  const r = await fetch('/api/smb-ad-posture/scan', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({target})});
  const d = await r.json();
  document.getElementById('smbAdResult').innerHTML = r.ok ? (d.html || '<pre>OK</pre>') : `<p style="color:#f87171">❌ ${d.detail||d.error||r.status}</p>`;
}

async function importPingcastleUI(){
  const xml_text = (document.getElementById('pingcastleXml')||{}).value?.trim();
  if(!xml_text) return alert('Dán nội dung XML từ PingCastle (ad_hc_*.xml) trước!');
  const r = await fetch('/api/smb-ad-posture/import-pingcastle', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({xml_text})});
  const d = await r.json();
  document.getElementById('smbAdResult').innerHTML = r.ok ? (d.html || '<pre>OK</pre>') : `<p style="color:#f87171">❌ ${d.detail||d.error||r.status}</p>`;
}

async function genAiLabyrinthUI(){
  const maze_prefix = (document.getElementById('labPrefix')||{}).value?.trim() || '/_archive-ref';
  const page_count = parseInt((document.getElementById('labPages')||{}).value || '32', 10);
  const tarpit_rate = (document.getElementById('labRate')||{}).value?.trim() || '2k';
  const ban_duration = (document.getElementById('labBan')||{}).value?.trim() || '24h';
  document.getElementById('labResult').innerHTML = '<p style="color:#38bdf8">⏳ Đang sinh gói mê cung AI Labyrinth + Nginx Tarpit + CrowdSec Auto-Ban...</p>';
  const r = await fetch('/api/ai-labyrinth/generate', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({maze_prefix, page_count, tarpit_rate, ban_duration})});
  const d = await r.json();
  if(!r.ok){ document.getElementById('labResult').innerHTML = `<p style="color:#f87171">❌ ${d.detail||r.status}</p>`; return; }
  const dlBtn = `<p><a class="btn btn-primary" href="/api/ai-labyrinth/download/${encodeURIComponent(d.report_folder)}" style="text-decoration:none;display:inline-block">⬇️ Tải gói ai_labyrinth_pack.zip (${d.zip_kb} KB · ${d.files_packed} tệp)</a></p>`;
  document.getElementById('labResult').innerHTML = dlBtn + (d.html || '');
}

async function loadSteleUI(){
  try {
    const t = (document.getElementById('steleTargetFilter')||{}).value?.trim() || '';
    const r = await fetch('/api/stele/recall?target=' + encodeURIComponent(t));
    if(!r.ok) return;
    const d = await r.json();
    const b = document.getElementById('steleStatsBadge');
    if(b) b.innerHTML = `[Facts: <b>${d.total_facts||0}</b> · Intents: <b>${d.total_intents||0}</b> · Prompt L1/L2: ~<b>${d.estimated_tokens||0}</b> tokens]`;
    const box = document.getElementById('steleResult');
    if(!box) return;
    let html = '<h4>📌 Facts đã xác minh (L1/L2)</h4>';
    if(!(d.facts||[]).length){ html += '<p style="color:#94a3b8;font-size:13px">Chưa có Fact nào khớp.</p>'; }
    else {
      html += '<table><thead><tr><th>Target</th><th>Trạng thái</th><th>Layer 1 (Title)</th><th>Layer 2 (Summary)</th><th>Layer 3 (Evidence)</th></tr></thead><tbody>' +
        d.facts.slice(0,20).map(f=>`<tr><td><code>${f.target}</code></td><td><b>${f.status}</b></td><td>${f.layer1_title.replace(/</g,'&lt;')}</td><td style="font-size:12px">${f.layer2_summary.replace(/</g,'&lt;')}</td><td style="font-size:11px"><code>${f.layer3_evidence||'-'}</code></td></tr>`).join('') +
        '</tbody></table>';
    }
    if((d.intents||[]).length){
      html += '<h4 style="margin-top:12px">🎯 Intents đang mở (Hạng mục cần vá / kiểm tra lại)</h4><table><thead><tr><th>Ưu tiên</th><th>Target</th><th>Hạng mục</th><th>Trạng thái</th></tr></thead><tbody>' +
        d.intents.slice(0,15).map(it=>`<tr><td><b>${it.priority}</b></td><td><code>${it.target}</code></td><td>${it.title.replace(/</g,'&lt;')}</td><td><code>${it.status}</code></td></tr>`).join('') +
        '</tbody></table>';
    }
    box.innerHTML = html;
  } catch(e){}
}

async function ingestSteleReportUI(){
  const folder = (document.getElementById('oppFolder')||{}).value || (document.getElementById('repFolder')||{}).value;
  if(!folder) return alert('Chọn 1 thư mục báo cáo ở dropdown OPPLAN phía trên trước!');
  const r = await fetch('/api/stele/ingest', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({folder})});
  const d = await r.json();
  if(!r.ok) return alert(d.detail || 'Lỗi chắt lọc Stele');
  alert(`✅ Đã nạp vào The Stele từ ${folder}: +${d.ingested_facts} Facts, +${d.ingested_intents} Intents.`);
  loadSteleUI();
}

async function autoRouteSkillsUI(){
  const pid = (document.getElementById('supProjSel')||{}).value || '';
  const hint = (document.getElementById('steleTargetFilter')||{}).value?.trim() || (document.getElementById('oppTarget')||{}).value?.trim() || '';
  const r = await fetch('/api/skills/auto-route', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({project_id: pid, hint_text: hint})});
  const d = await r.json();
  if(!r.ok) return alert(d.detail || 'Lỗi Auto-Route Skills');
  const rows = (d.selected_skills||[]).map(s=>`<li><b><code>${s.id}</code></b> (${s.title}) — điểm khớp: <b>${s.score}</b> · lý do: <code>${(s.reasons||[]).join(', ')||'default'}</code></li>`).join('');
  document.getElementById('steleResult').innerHTML = `<div class="card"><h3>🧠 Auto-Route Defensive Skills</h3><p style="color:#4ade80">${d.token_savings_note}</p><ul>${rows}</ul></div>`;
}

async function runWebXrayUI(){
  const url = (document.getElementById('xrayUrl')||{}).value?.trim();
  if(!url) return alert('Nhập URL mục tiêu!');
  document.getElementById('xrayResult').innerHTML = '<p style="color:#38bdf8">⏳ Đang chụp Web X-Ray (TLS, Headers, Cookies, SRI, DNS CAA/DNSSEC, security.txt)...</p>';
  const r = await fetch('/api/web-xray', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({url})});
  const d = await r.json();
  if(!r.ok){ document.getElementById('xrayResult').innerHTML = `<p style="color:#f87171">❌ ${d.detail||r.status}</p>`; return; }
  const patchBtn = `<p><button class="btn btn-primary" onclick="genDefensivePatchesUI('${d.report_folder}')">🩹 Sinh Bản Vá Phòng Thủ cho ${d.report_folder}</button></p>`;
  document.getElementById('xrayResult').innerHTML = patchBtn + (d.html || '');
  loadSteleUI();
}

async function genDefensivePatchesUI(explicitFolder){
  const folder = explicitFolder || (document.getElementById('oppFolder')||{}).value || (document.getElementById('repFolder')||{}).value;
  if(!folder) return alert('Chọn 1 thư mục báo cáo ở dropdown OPPLAN hoặc chạy Web X-Ray trước!');
  document.getElementById('xrayResult').innerHTML = '<p style="color:#38bdf8">⏳ Đang tổng hợp Unified Diff Bản Vá Phòng Thủ cho '+folder+'...</p>';
  const r = await fetch(`/api/reports/${encodeURIComponent(folder)}/defensive-patches`, {method:'POST'});
  const d = await r.json();
  document.getElementById('xrayResult').innerHTML = r.ok ? (d.html || '<pre>OK</pre>') : `<p style="color:#f87171">❌ ${d.detail||r.status}</p>`;
}

async function runNetAlertScanUI(){
  const cidr = (document.getElementById('naCidr')||{}).value?.trim() || '10.7.0.0/24';
  document.getElementById('naResult').innerHTML = '<p style="color:#38bdf8">⏳ Đang quét MAC/ARP, kiểm tra Rogue Device &amp; vẽ sơ đồ mạng '+cidr+'...</p>';
  const r = await fetch('/api/netalert/scan', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({cidr, notify_telegram: true})});
  const d = await r.json();
  document.getElementById('naResult').innerHTML = r.ok ? (d.html || '<pre>OK</pre>') : `<p style="color:#f87171">❌ ${d.detail||r.status}</p>`;
}

async function loadNetAlertAssetsUI(){
  try {
    const r = await fetch('/api/netalert/assets');
    if(!r.ok) return;
    const d = await r.json();
    const assets = d.assets || [];
    const box = document.getElementById('naResult');
    if(!box || !assets.length) return;
    box.innerHTML = '<table><thead><tr><th>IP</th><th>MAC</th><th>Hãng OUI</th><th>Nhãn</th><th>Online</th><th>Phân loại</th><th>Hành động</th></tr></thead><tbody>' +
      assets.slice(0,25).map(a=>`<tr><td><code>${a.ip}</code></td><td style="font-size:11px"><code>${a.mac}</code></td><td>${a.vendor||'-'}</td><td>${a.label||a.hostname||'-'}</td><td><b>${a.online_status}</b></td><td>${a.trust_status==='NEW_ROGUE'?'🚨 ROGUE':(a.is_critical?'🛡️ CRITICAL':'✅ TRUSTED')}</td><td><button class="btn btn-muted" style="padding:2px 6px;font-size:11px" onclick="toggleCriticalAssetUI('${a.mac}',${!a.is_critical})">${a.is_critical?'Bỏ lõi':'⭐ Gắn lõi'}</button> <button class="btn btn-primary" style="padding:2px 6px;font-size:11px" onclick="trustAssetUI('${a.mac}')">✅ Trust</button></td></tr>`).join('') +
      '</tbody></table>';
  } catch(e){}
}

async function toggleCriticalAssetUI(mac, is_critical){
  await fetch('/api/netalert/assets', {method:'PATCH', headers:{'Content-Type':'application/json'}, body:JSON.stringify({mac, is_critical})});
  loadNetAlertAssetsUI();
}

async function trustAssetUI(mac){
  await fetch('/api/netalert/assets', {method:'PATCH', headers:{'Content-Type':'application/json'}, body:JSON.stringify({mac, trust_status:'TRUSTED'})});
  loadNetAlertAssetsUI();
}

async function loadGpuProviderUI(){
  try {
    const r = await fetch('/api/gpu-provider/status');
    if(!r.ok) return;
    const d = await r.json();
    const b = document.getElementById('gpuProvBadge');
    if(b) b.innerHTML = `[Đang dùng: <b>${d.effective_mode}</b> · Endpoint: <code>${d.endpoint||'-'}</code> · Models: ${(d.models||[]).length}]`;
    if(d.config){
      const m = document.getElementById('gpuMode'); if(m) m.value = d.config.active_mode || 'local';
      const u = document.getElementById('gpuRemoteUrl'); if(u && d.config.remote_url) u.value = d.config.remote_url;
      const rm = document.getElementById('gpuRemoteModel'); if(rm && d.config.remote_model) rm.value = d.config.remote_model;
    }
    if(d.failover_triggered){
      document.getElementById('gpuProvResult').innerHTML = `<p style="color:#fbbf24">⚠️ ${d.failover_reason}</p>`;
    }
  } catch(e){}
}

async function saveGpuProviderUI(){
  const payload = {
    active_mode: (document.getElementById('gpuMode')||{}).value || 'local',
    remote_url: (document.getElementById('gpuRemoteUrl')||{}).value?.trim() || '',
    remote_model: (document.getElementById('gpuRemoteModel')||{}).value?.trim() || 'qwen2.5-coder:32b',
    auto_failover: true,
  };
  const tok = (document.getElementById('gpuRemoteTok')||{}).value?.trim();
  if(tok) payload.remote_bearer_token = tok;
  const r = await fetch('/api/gpu-provider/config', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload)});
  const d = await r.json();
  document.getElementById('gpuProvResult').innerHTML = r.ok
    ? `<p style="color:#4ade80">✅ Đã lưu! Chế độ hiệu lực: <b>${d.effective_mode}</b> (${d.endpoint||'-'})${d.failover_triggered ? ' — ' + d.failover_reason : ''}</p>`
    : `<p style="color:#f87171">❌ ${d.detail||r.status}</p>`;
  loadGpuProviderUI();
}

async function runOpplanUI(){
  const objective = document.getElementById('oppObj').value.trim() || 'Defensive Multi-Agent Audit';
  const target = document.getElementById('oppTarget').value.trim() || document.getElementById('pasTarget').value.trim();
  const report_folder = document.getElementById('oppFolder').value;
  const skill_ids = Array.from(document.querySelectorAll('.oppSkillCb:checked')).map(x=>x.value);
  const passive_input = document.getElementById('pasInput').value;
  const openapi_spec = document.getElementById('pasOpenApi').value;
  if(!target) return alert('Nhập Target (Domain hoặc IP) để kiểm tra qua RoE Gate!');
  document.getElementById('oppResult').innerHTML = '<p style="color:#38bdf8">⏳ Đang điều phối OPPLAN Multi-Agent...</p>';
  const r = await fetch('/api/opplan/run', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({objective, target, report_folder, skill_ids, passive_input, openapi_spec})});
  const d = await r.json();
  document.getElementById('oppResult').innerHTML = r.ok ? (d.html || '<pre>OK</pre>') : `<p style="color:#f87171">❌ ${d.detail || r.status}</p>`;
}

async function loadPluginsUI(){
  try {
    const r = await fetch('/api/plugins');
    if(!r.ok) return;
    const items = (await r.json()).plugins || [];
    const rows = items.map(p=>`<tr><td><code>${p.filename}</code></td><td>${p.kind}</td><td><span class="${p.enabled?'sev-LOW':'sev-MEDIUM'}">${p.enabled?'ACTIVE':'DISABLED'}</span></td><td>${p.validation_msg}</td><td>${p.updated_at}</td><td><button class="btn btn2" style="padding:3px 8px;font-size:11px" onclick="togglePluginUI('${p.filename}',${!p.enabled})">${p.enabled?'Tắt':'Bật'}</button> <button class="btn btn-danger" style="padding:3px 8px;font-size:11px" onclick="deletePluginUI('${p.filename}')">Xóa</button></td></tr>`).join('');
    document.getElementById('plTable').innerHTML = `<table><thead><tr><th>Plugin</th><th>Loại</th><th>Trạng thái</th><th>Sandbox</th><th>Cập nhật</th><th>Hành động</th></tr></thead><tbody>${rows||'<tr><td colspan="6">Chưa có plugin</td></tr>'}</tbody></table>`;
  } catch(e){}
}

async function savePluginUI(){
  const filename = document.getElementById('plName').value.trim();
  const content = document.getElementById('plContent').value;
  const r = await fetch('/api/plugins', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({filename, content, enable:true})});
  const d = await r.json();
  document.getElementById('plMsg').innerHTML = r.ok ? `<span style="color:#4ade80">✅ Đã nạp nóng plugin <code>${d.filename}</code> (${d.validation_msg}) — hiệu lực ngay lập tức!</span>` : `<span style="color:#f87171">❌ ${d.detail || r.status}</span>`;
  if(r.ok) loadPluginsUI();
}

async function togglePluginUI(fn, enabled){
  await fetch(`/api/plugins/${encodeURIComponent(fn)}/toggle`, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({enabled})});
  loadPluginsUI();
}

async function deletePluginUI(fn){
  await fetch(`/api/plugins/${encodeURIComponent(fn)}`, {method:'DELETE'});
  loadPluginsUI();
}

async function signAndVerifyReport(){
  const folder = document.getElementById('repFolder').value;
  if(!folder) return alert('Vui lòng chọn đợt báo cáo!');
  const rs = await fetch(`/api/reports/${encodeURIComponent(folder)}/sign`, {method:'POST'});
  const ds = await rs.json();
  const rv = await fetch(`/api/reports/${encodeURIComponent(folder)}/verify-signature`);
  const dv = await rv.json();
  document.getElementById('repContent').innerHTML = `<div class="card" style="border-color:${dv.verified?'#22c55e':'#ef4444'}"><h3>🔏 Chữ ký số Bằng chứng Kiểm toán (Ed25519 — <code>${folder}</code>)</h3><p><b>Trạng thái:</b> <span class="${dv.verified?'sev-LOW':'sev-CRITICAL'}">${dv.status}</span></p><p><b>Thuật toán / Key ID:</b> <code>${dv.algorithm||ds.algorithm}</code> · <code>${dv.key_id||ds.key_id}</code></p><p><b>SHA-256 Manifest:</b> <code>${dv.manifest_sha256||ds.manifest_sha256}</code></p><p>${dv.reason||''}</p></div>`;
  loadReportFiles();
}

async function runAiSupplyAuditUI(){
  const pid = (document.getElementById('supProjSel')||{}).value;
  if(!pid) return alert('Chọn 1 dự án trước!');
  document.getElementById('supResult').innerHTML = '<p style="color:#38bdf8">⏳ Đang quét AI Agent Config, Pickle Model, postinstall &amp; License...</p>';
  const r = await fetch('/api/ai-supply-chain', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({project_id: pid})});
  const d = await r.json();
  document.getElementById('supResult').innerHTML = r.ok ? (d.html || '<pre>OK</pre>') : `<p style="color:#f87171">❌ ${d.detail||r.status}</p>`;
}

async function runCbomPqcAuditUI(){
  const pid = (document.getElementById('supProjSel')||{}).value;
  if(!pid) return alert('Chọn 1 dự án trước!');
  document.getElementById('supResult').innerHTML = '<p style="color:#38bdf8">⏳ Đang kiểm kê mật mã CycloneDX CBOM &amp; tính điểm PQC...</p>';
  const r = await fetch('/api/cbom-pqc', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({project_id: pid})});
  const d = await r.json();
  document.getElementById('supResult').innerHTML = r.ok ? (d.html || '<pre>OK</pre>') : `<p style="color:#f87171">❌ ${d.detail||r.status}</p>`;
}

async function unloadVramNow(){
  const btn = document.getElementById('unloadVramBtn');
  if(btn) btn.textContent = '⏳ Đang xả...';
  try {
    const r = await fetch('/api/ollama/unload', {method:'POST'});
    const d = await r.json();
    if(btn) btn.textContent = d.unloaded && d.unloaded.length ? `✅ Đã xả (${d.unloaded.length})` : '✅ VRAM Trống';
    if(typeof loadTelemetry === 'function') setTimeout(loadTelemetry, 800);
  } catch(e){
    if(btn) btn.textContent = '❌ Lỗi xả VRAM';
  }
  setTimeout(()=>{ if(btn) btn.textContent = '🧹 Xả VRAM'; }, 3500);
}

async function syncArtexToReport(){
  const folder = document.getElementById('repFolder').value;
  if(!folder) return alert('Vui lòng chọn đợt báo cáo!');
  document.getElementById('repContent').innerHTML = '<p style="color:#38bdf8">⏳ Đang đồng bộ findings [ARTEX-VERIFIED] từ /opt/artex (:8787)...</p>';
  const r = await fetch('/api/artex/sync', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({folder})});
  const d = await r.json();
  document.getElementById('repContent').innerHTML = r.ok ? (d.html || '<pre>OK</pre>') : `<p style="color:#f87171">❌ ${d.detail||d.error||r.status}</p>`;
  loadReportFiles();
}

async function runEdgeInfraAuditOnReport(){
  const folder = document.getElementById('repFolder').value;
  if(!folder) return alert('Vui lòng chọn đợt báo cáo!');
  document.getElementById('repContent').innerHTML = '<p style="color:#38bdf8">⏳ Đang kiểm toán Edge CVE (Nginx/IIS), Ransomware Readiness, Redis &amp; MSSQL...</p>';
  const r = await fetch(`/api/reports/${encodeURIComponent(folder)}/edge-infra-audit`, {method:'POST'});
  const d = await r.json();
  document.getElementById('repContent').innerHTML = r.ok ? (d.html || '<pre>OK</pre>') : `<p style="color:#f87171">❌ ${d.detail||r.status}</p>`;
  loadReportFiles();
}

async function updateThreatIntelUI(){
  const r = await fetch('/api/threat-intel/update', {method:'POST'});
  const d = await r.json();
  if(d.job_id){ activeJobId = d.job_id; loadJobs(); loadJobLog(d.job_id); }
}

async function runLanSubnetNow(){
  const cidr = prompt('Nhập dải mạng LAN cần rà soát Read-Only & phát hiện Port Drift:', '10.7.0.0/24');
  if(!cidr) return;
  const r = await fetch('/api/subnet-scan', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({cidr: cidr.trim(), notify_telegram: true})});
  const d = await r.json();
  if(!r.ok) return alert('Lỗi quét dải mạng: ' + (d.detail || r.status));
  alert(`✅ Quét xong ${d.cidr}: ${d.summary.hosts_alive} máy sống, ${d.summary.total_open_ports} cổng mở (+${d.summary.new_ports_count} cổng mới). Báo cáo: ${d.report_folder}`);
  jumpToTab('reports');
}

// ===== v7.5.1 JS: Notion-Style Contextual Hints & Onboarding Checklist =====
function jumpToTab(name){
  const btn = Array.from(document.querySelectorAll('.nav button')).find(b => (b.getAttribute('onclick')||'').includes("'"+name+"'"));
  showTab(name, btn || null);
  window.scrollTo({top: 0, behavior: 'smooth'});
}

function toggleGlobalHints(){
  const hidden = document.body.classList.toggle('hints-hidden');
  localStorage.setItem('aisec_hints_hidden', hidden ? '1' : '0');
  const btn = document.getElementById('hintGlobalBtn');
  if(btn){
    btn.textContent = hidden ? '💡 Gợi ý: TẮT' : '💡 Gợi ý: BẬT';
    btn.classList.toggle('off', hidden);
  }
}

function toggleHint(id){
  const box = document.querySelector(`.notion-hint[data-hint-id="${id}"]`);
  if(!box) return;
  const col = box.classList.toggle('collapsed');
  const btn = box.querySelector('.notion-hint-toggle');
  if(btn) btn.textContent = col ? 'Mở rộng ▸' : 'Thu gọn ▾';
  try {
    const st = JSON.parse(localStorage.getItem('aisec_hints_col') || '{}');
    st[id] = col;
    localStorage.setItem('aisec_hints_col', JSON.stringify(st));
  } catch(e){}
}

function toggleOnboard(idx, checked){
  try {
    const st = JSON.parse(localStorage.getItem('aisec_onboard_steps') || '{}');
    st[idx] = !!checked;
    localStorage.setItem('aisec_onboard_steps', JSON.stringify(st));
  } catch(e){}
  renderOnboardState();
}

function hideOnboardCard(){
  localStorage.setItem('aisec_onboard_hidden', '1');
  const el = document.getElementById('onboardCard');
  if(el) el.classList.add('hidden');
}

function showOnboardCard(){
  localStorage.removeItem('aisec_onboard_hidden');
  const el = document.getElementById('onboardCard');
  if(el) el.classList.remove('hidden');
}

function renderOnboardState(){
  let st = {};
  try { st = JSON.parse(localStorage.getItem('aisec_onboard_steps') || '{}'); } catch(e){}
  let done = 0;
  for(let i=0;i<5;i++){
    const lbl = document.getElementById('ob-'+i);
    if(!lbl) continue;
    const cb = lbl.querySelector('input');
    const isDone = !!st[i];
    if(cb) cb.checked = isDone;
    lbl.classList.toggle('done', isDone);
    if(isDone) done++;
  }
  const pg = document.getElementById('onboardProg');
  if(pg) pg.textContent = `${done}/5 hoàn thành`;
  if(localStorage.getItem('aisec_onboard_hidden') === '1'){
    const el = document.getElementById('onboardCard');
    if(el) el.classList.add('hidden');
  }
}

function initNotionHints(){
  if(localStorage.getItem('aisec_hints_hidden') === '1'){
    document.body.classList.add('hints-hidden');
    const btn = document.getElementById('hintGlobalBtn');
    if(btn){ btn.textContent = '💡 Gợi ý: TẮT'; btn.classList.add('off'); }
  }
  try {
    const col = JSON.parse(localStorage.getItem('aisec_hints_col') || '{}');
    for(const [id, isCol] of Object.entries(col)){
      if(!isCol) continue;
      const box = document.querySelector(`.notion-hint[data-hint-id="${id}"]`);
      if(box){
        box.classList.add('collapsed');
        const btn = box.querySelector('.notion-hint-toggle');
        if(btn) btn.textContent = 'Mở rộng ▸';
      }
    }
  } catch(e){}
  renderOnboardState();
  initNotionHoverEngine();
}

// ===== Notion-Style Floating Hover Hint Engine (10 Tabs + Static & Dynamic Controls) =====
const NH_CATALOG = [
  // 10 Nav Tabs
  {match: el => el.matches('.nav button') && /'projects'/.test(el.getAttribute('onclick')||''), ico:'🚀', title:'1. Dự án & Quét', tag:'Bắt đầu ở đây', tone:'blue', desc:'Quản lý dự án mã nguồn / máy chủ SSH và khởi chạy Quét nhanh (~30–60s) hoặc Kiểm toán AI sâu (22 hệ sinh thái).', tip:'Bấm "+ Tạo dự án mới" để thêm mã nguồn hoặc server đầu tiên.'},
  {match: el => el.matches('.nav button') && /'sshkey'/.test(el.getAttribute('onclick')||''), ico:'🔌', title:'2. Kết nối & Collector', tag:'Không cần SSH', tone:'blue', desc:'Lấy khóa công khai SSH ed25519 hoặc tải script 1-dòng (.ps1 / .sh) thu thập máy chủ nằm sau Firewall.', tip:'Dùng khi máy Windows/Linux không mở cổng SSH vào.'},
  {match: el => el.matches('.nav button') && /'diff'/.test(el.getAttribute('onclick')||''), ico:'🔍', title:'3. So sánh Bản vá', tag:'Pre-Merge AI', tone:'purple', desc:'Dán git diff trước khi merge để AI local phát hiện lỗi hồi quy bảo mật (Security Regression) và săn biến thể.', tip:'Chạy "git diff main..HEAD" rồi dán vào để kiểm tra trong 30 giây.'},
  {match: el => el.matches('.nav button') && /'jobs'/.test(el.getAttribute('onclick')||''), ico:'📡', title:'4. Tiến trình & Log', tag:'Live Terminal', tone:'blue', desc:'Theo dõi % tiến độ quét trực tiếp, dừng/Resume tác vụ, lập lịch quét định kỳ và cài cảnh báo Telegram.', tip:'Cuộn lên đọc log cũ mà không bị giật xuống cuối.'},
  {match: el => el.matches('.nav button') && /'katana'/.test(el.getAttribute('onclick')||''), ico:'🌐', title:'5. Bề mặt Web', tag:'Outside-In', tone:'blue', desc:'Quét bề mặt web từ ngoài vào (Katana + Nuclei Safe + Nmap TLS), kiểm tra Mail (SPF/DMARC) & TLS Android Cross-Chain.', tip:'Tự động qua cổng RoE Gate & giới hạn tốc độ an toàn 10 req/s.'},
  {match: el => el.matches('.nav button') && /'reports'/.test(el.getAttribute('onclick')||''), ico:'📊', title:'6. Báo cáo & Xuất file', tag:'PDF · Excel 7 Sheet', tone:'purple', desc:'Đọc kết quả quét, xem điểm CIS (0–100), dựng Storyline Dual-Graph, hỏi Purple AI và xuất PDF / Excel / SBOM.', tip:'Triage FALSE_POSITIVE sẽ tự động loại khỏi các lần xuất báo cáo sau.'},
  {match: el => el.matches('.nav button') && /'att'/.test(el.getAttribute('onclick')||''), ico:'🛡️', title:'7. ATT & RoE Gate', tag:'Deny-Wins · ASVS', tone:'amber', desc:'Khóa phạm vi IP/Domain/CIDR được phép quét (chống quét nhầm) và theo dõi cây kiểm toán OWASP ASVS 4.0 (ATT).', tip:'Nên cấu hình RoE trước khi quét hệ thống doanh nghiệp.'},
  {match: el => el.matches('.nav button') && /'passive'/.test(el.getAttribute('onclick')||''), ico:'🌊', title:'8. Passive HAR & OPPLAN', tag:'0% Tải Production', tone:'green', desc:'Phân tích thụ động file .har (Chrome F12), Nginx JSON log, OpenAPI (16+ rule) và điều phối đa-agent OPPLAN.', tip:'An toàn tuyệt đối cho ERP / hệ thống Production nhạy cảm.'},
  {match: el => el.matches('.nav button') && /'plugins'/.test(el.getAttribute('onclick')||''), ico:'🧩', title:'9. Plugin Store', tag:'Hot-Reload', tone:'purple', desc:'Tải nóng rule kiểm toán YAML hoặc Python (có AST Sandbox) ngay trên Web UI mà không cần restart cổng 2810.', tip:'Có hiệu lực ngay lập tức cho lần chạy Passive tiếp theo.'},
  {match: el => el.matches('.nav button') && /'guide'/.test(el.getAttribute('onclick')||''), ico:'🧭', title:'10. Hướng dẫn', tag:'Onboarding · QA 14/14', tone:'blue', desc:'Bản đồ chọn nhanh theo tình huống, 5 sơ đồ Mindmap v14.0, bảng tư vấn 8 Model AI theo GPU/RAM và Bộ Kiểm chuẩn 14/14.', tip:'Chạy kiểm chuẩn 14/14 để xác nhận STRICT_0_LEAKS_VERIFIED_OK.'},

  // Header Controls
  {match: el => el.id === 'hintGlobalBtn', ico:'💡', title:'Bật / Tắt Gợi ý kiểu Notion', tag:'Tùy chọn cá nhân', tone:'blue', desc:'Bật hoặc ẩn toàn bộ khung Callout, Checklist người mới và Hover Hint trên cả 12 Tab.', tip:'Trạng thái được lưu tự động trên trình duyệt của bạn.'},
  {match: el => el.id === 'gpuPill', ico:'🎮', title:'Trạng thái GPU VRAM trực tiếp', tag:'Ollama Local', tone:'green', desc:'Hiển thị mức sử dụng GPU/VRAM thực tế của máy chủ 10.7.0.19 khi chạy model AI cục bộ.', tip:'Mọi tác vụ AI v14.0 đều tự động trả 100% VRAM ngay khi chạy xong (keep_alive=0).'},
  {match: el => el.id === 'unloadVramBtn', ico:'🧹', title:'Giải phóng 100% GPU VRAM ngay lập tức', tag:'keep_alive=0', tone:'green', desc:'Gửi lệnh keep_alive=0 tới Ollama để gỡ ngay toàn bộ model đang nằm trong VRAM, nhường 100% GPU cho hệ thống khác.', tip:'Hữu ích khi cần dùng GPU ngay cho DipPlay Studio / AI Vocal Studio.'},

  // Tab 1 Buttons (Static + Dynamic Project Rows)
  {match: el => /openProjectModal|Tạo dự án mới/.test((el.getAttribute('onclick')||'') + el.textContent), ico:'➕', title:'Tạo dự án / Máy chủ mới', tag:'Bước 1', tone:'blue', desc:'Hỗ trợ 5 cách nạp nguồn: 1-Line Local Push (<3s), Upload ZIP, Git Clone, Thư mục Local và Agentless SSH.', tip:'Với Agentless SSH, để trống ô đường dẫn để tự dò toàn bộ OS/DB/Code.'},
  {match: el => /triggerScan\([^)]*'quick'/.test(el.getAttribute('onclick')||''), ico:'⚡', title:'Quét nhanh (Không dùng AI)', tag:'~30–60 giây', tone:'blue', desc:'Chạy Gitleaks (lộ bí mật) + Trivy (CVE App/OS + SBOM) + Semgrep (22 hệ sinh thái) + YARA Webshell + Storyline.', tip:'Khuyên chạy bước này trước để có bức tranh tổng quan tức thì.'},
  {match: el => /openScanModal\(/.test(el.getAttribute('onclick')||''), ico:'🧠', title:'Kiểm toán AI sâu (3-Agent)', tag:'100% Local Ollama', tone:'purple', desc:'Mở hộp thoại chọn Model AI để chạy đầy đủ 17 Playbook săn lỗ hổng logic/0-day và Critic phản biện lọc báo động giả.', tip:'Chọn deepseek-v4-pro-9b-32k hoặc qwen3-vl:8b (100% GPU) + deepseek-r1:14b (Critic).'},
  {match: el => /testSsh\(/.test(el.getAttribute('onclick')||''), ico:'🔑', title:'Kiểm tra kết nối SSH chỉ-đọc', tag:'Agentless', tone:'green', desc:'Xác minh máy chủ Audit có thể đăng nhập SSH vào máy đích bằng Key ed25519 hoặc mật khẩu đã cấu hình hay không.', tip:'Chạy trước khi bấm Quét để đảm bảo không lỗi xác thực.'},

  // Tab 2 Buttons
  {match: el => /downloadCollector\('win'\)/.test(el.getAttribute('onclick')||''), ico:'🪟', title:'Tải win_collector.ps1', tag:'Windows Server', tone:'green', desc:'Script PowerShell chỉ-đọc thu thập cấu hình Windows, IIS, MSSQL, Hotfix, Firewall rồi tự gửi về cổng 2810.', tip:'Chạy bằng PowerShell (Administrator) trên máy đích.'},
  {match: el => /downloadCollector\('linux'\)/.test(el.getAttribute('onclick')||''), ico:'🐧', title:'Tải linux_collector.sh', tag:'Linux / VPS', tone:'green', desc:'Script Bash chỉ-đọc thu thập OS, gói dpkg/rpm, Nginx, Docker, DB và mã nguồn rồi tự đẩy về cổng 2810.', tip:'Tránh cảnh báo ClickFix khi dùng uBlock Origin.'},
  {match: el => /rotateToken\(/.test(el.getAttribute('onclick')||''), ico:'🔄', title:'Xoay vòng Token Collector', tag:'Bảo mật', tone:'amber', desc:'Tạo mới token bảo mật cho các lệnh thu thập 1-dòng. Mọi link collector cũ sẽ lập tức hết hiệu lực.', tip:'Chỉ bấm khi nghi ngờ lộ token hoặc sau khi hoàn tất đợt audit.'},

  // Tab 3 & Tab 4 Buttons
  {match: el => /runManualDiff\(/.test(el.getAttribute('onclick')||''), ico:'🔍', title:'Phân tích Patch-Diff & Biến thể', tag:'AI Regression', tone:'purple', desc:'Đọc từng dòng code vừa thay đổi (+/-) để phát hiện lỗi bảo mật mới sinh và gợi ý file tương tự cần kiểm tra.', tip:'Rất hiệu quả trước khi duyệt Pull Request quan trọng.'},
  {match: el => /loadJobLog\(/.test(el.getAttribute('onclick')||''), ico:'📜', title:'Xem Nhật ký Trực tiếp (Live Log)', tag:'Real-time', tone:'blue', desc:'Mở luồng terminal trực tiếp của tác vụ đang chạy hoặc xem lại log chi tiết của tác vụ đã hoàn tất.', tip:'Cuộn lên sẽ tạm dừng auto-scroll; bấm "Xuống cuối log" để tiếp tục.'},
  {match: el => /resumeJob\(/.test(el.getAttribute('onclick')||''), ico:'▶️', title:'Tiếp tục tác vụ (Resume)', tag:'Tiết kiệm thời gian', tone:'green', desc:'Bỏ qua các bước đã hoàn thành trước đó và chạy tiếp ngay từ bước bị gián đoạn.', tip:'Rất hữu ích nếu bước AI bị ngắt giữa chừng.'},
  {match: el => /stopJob\(/.test(el.getAttribute('onclick')||''), ico:'⏹️', title:'Dừng tác vụ đang chạy', tag:'An toàn', tone:'red', desc:'Gửi tín hiệu dừng tiến trình quét hiện tại và giữ nguyên phần log đã ghi được.', tip:'Bạn vẫn có thể bấm Resume hoặc Chạy lại sau đó.'},

  // Tab 5 Buttons
  {match: el => /runKatanaScan\(/.test(el.getAttribute('onclick')||''), ico:'🕷️', title:'Khám phá Bề mặt Web & Nuclei', tag:'Safe -rl 10/s', tone:'purple', desc:'Crawl JS/SPA tìm endpoint ẩn bằng Katana, quét CVE/Misconfig bằng Nuclei Safe Profile và đo cipher bằng Nmap TLS.', tip:'Tự động kiểm tra RoE Policy Gate trước khi gửi gói tin.'},
  {match: el => /runOsintDomain\(/.test(el.getAttribute('onclick')||''), ico:'🔭', title:'OSINT · SPF/DMARC · TLS Android', tag:'~15 giây · Passive', tone:'blue', desc:'Kiểm tra chuỗi chứng chỉ TLS 3-cert tương thích Android (Cross-Chain), Certificate Transparency (crt.sh) và vệ sinh DNS.', tip:'Phát hiện nhanh lỗi chứng chỉ thiếu Intermediate khiến app Android lỗi.'},
  {match: el => /runMailAudit\(/.test(el.getAttribute('onclick')||''), ico:'📧', title:'Kiểm toán Mail Server (Read-Only)', tag:'SPF · DKIM · DMARC', tone:'green', desc:'Đánh giá đầy đủ SPF, DKIM, DMARC, MTA-STS, CAA, SMTP STARTTLS, lệnh VRFY và kiểm tra danh sách đen DNSBL.', tip:'Chạy hoàn toàn chỉ-đọc, không gửi email spam.'},

  // Tab 6 Buttons
  {match: el => /exportReport\('pdf'\)/.test(el.getAttribute('onclick')||''), ico:'📄', title:'Xuất Báo cáo PDF A4', tag:'Executive Ready', tone:'red', desc:'Tổng hợp báo cáo hoàn chỉnh gồm CIS Scorecard, bảng lỗ hổng đã lọc Zero-FP và lộ trình vá ưu tiên P0/P1/P2.', tip:'Phù hợp gửi Ban Giám đốc và lưu hồ sơ kiểm toán.'},
  {match: el => /exportReport\('excel'\)/.test(el.getAttribute('onclick')||''), ico:'📗', title:'Xuất Excel 7 Sheet (.xlsx)', tag:'Dev & Ops', tone:'green', desc:'Xuất bảng tính 7 sheet chi tiết từng file/dòng lỗi, CVE, Secret, CWE/CVSS và gợi ý vá code để giao ticket cho Dev.', tip:'Các lỗi đã đánh dấu FALSE_POSITIVE sẽ tự loại trừ.'},
  {match: el => /exportReport\('sbom'\)/.test(el.getAttribute('onclick')||''), ico:'📦', title:'Tải SBOM CycloneDX JSON', tag:'Supply Chain', tone:'blue', desc:'Xuất danh mục toàn bộ thư viện & gói phần mềm theo chuẩn quốc tế CycloneDX để theo dõi lỗ hổng chuỗi cung ứng.', tip:'Tương thích với Dependency-Track và các chuẩn ISO/SOC2.'},
  {match: el => /exportReport\('sarif'\)/.test(el.getAttribute('onclick')||''), ico:'📋', title:'Xuất chuẩn SARIF 2.1.0', tag:'GitHub / GitLab CI', tone:'blue', desc:'Xuất toàn bộ phát hiện theo chuẩn quốc tế SARIF 2.1.0 để nạp trực tiếp vào GitHub Code Scanning, GitLab, Azure DevOps hoặc VS Code.', tip:'Kết hợp với API /api/ci/gate để chặn merge PR tự động.'},
  {match: el => /signAndVerifyReport\(/.test(el.getAttribute('onclick')||''), ico:'🔏', title:'Ký số & Xác minh Ed25519', tag:'ISO 27001 · Tamper-Proof', tone:'green', desc:'Ký chữ ký số Ed25519 lên SHA-256 của mọi tệp trong đợt báo cáo và kiểm tra toàn vẹn (phát hiện mọi chỉnh sửa dù chỉ 1 byte).', tip:'Dùng khi cần bàn giao hồ sơ kiểm toán chống giả mạo.'},
  {match: el => /syncArtexToReport\(/.test(el.getAttribute('onclick')||''), ico:'🔗', title:'Đồng bộ Findings từ ARTEX (:8787)', tag:'[ARTEX-VERIFIED]', tone:'purple', desc:'Kéo các phát hiện đã xác minh động từ /opt/artex vào đợt báo cáo hiện tại để nối 4 tầng Storyline Dual-Graph & OWASP ASVS ATT.', tip:'Chỉ đọc (Read-Only), tự động che giấu mật khẩu/token.'},
  {match: el => /runEdgeInfraAuditOnReport\(/.test(el.getAttribute('onclick')||''), ico:'🛡️', title:'Kiểm toán Edge, Ransomware, Redis & MSSQL', tag:'0% Tải · v14.0', tone:'amber', desc:'Phân tích Nginx HTTP/3 2026, hồi quy IIS NemesIIS/IISBleed, sẵn sàng Ransomware (VSS/SMB/DFIR), Redis (redis.conf), MS SQL Server (xp_cmdshell) và PostgreSQL/MongoDB.', tip:'Tự động đồng bộ vào Storyline Dual-Graph & Purple AI.'},
  {match: el => /updateThreatIntelUI\(/.test(el.getAttribute('onclick')||''), ico:'🔄', title:'Cập nhật Threat Intel (KEV/Trivy/Nuclei)', tag:'1-Click Update', tone:'blue', desc:'Cập nhật đồng bộ danh mục CISA KEV, Trivy CVE DB và Nuclei Templates để luôn bắt kịp các CVE mới nhất vừa công bố.', tip:'Nên bấm trước các đợt quét lớn hoặc để lịch 23:00 T3/T7 tự chạy.'},
  {match: el => /runAiSupplyAuditUI\(/.test(el.getAttribute('onclick')||''), ico:'🤖', title:'Quét AI Supply-Chain & Model', tag:'0 Thực thi · v14.0', tone:'purple', desc:'Quét .cursorrules / CLAUDE.md / .mcp.json tìm Unicode BiDi ẩn & Prompt Injection, kiểm tra tĩnh Pickle backdoor (.pkl/.pt), postinstall độc hại và License GPL/AGPL.', tip:'An toàn tuyệt đối vì chỉ phân tích opcode tĩnh, không load model.'},
  {match: el => /runCbomPqcAuditUI\(/.test(el.getAttribute('onclick')||''), ico:'🔐', title:'Kiểm kê CBOM & Điểm PQC', tag:'Hậu lượng tử · v14.0', tone:'blue', desc:'Kiểm kê toàn bộ thuật toán mật mã trong mã nguồn & cấu hình (MD5/SHA1/DES/TLS1.0 vs AES-256-GCM/TLS1.3/ML-KEM) và chấm điểm PQC 0–100.', tip:'Xuất sẵn file 08c_cbom_pqc.json theo chuẩn CycloneDX 1.6.'},
  {match: el => /buildStorylineGraph\(/.test(el.getAttribute('onclick')||''), ico:'🕸️', title:'Dựng Storyline Dual-Graph', tag:'Cross-Layer', tone:'purple', desc:'Tự động nối chuỗi rủi ro từ Mã nguồn (SAST) → API thực tế (Passive HAR) → Cổng mở/CVE Hạ tầng kèm Playbook cô lập.', tip:'Giúp thấy ngay lỗ hổng nào thực sự tạo thành chuỗi tấn công.'},
  {match: el => /runAgenticVerify\(/.test(el.getAttribute('onclick')||''), ico:'🛡️', title:'AI Verify (Zero-FP Critic)', tag:'7-Question Gate', tone:'purple', desc:'Đọc ngữ cảnh ±22 dòng quanh từng cảnh báo SAST để tự phản biện và xác nhận [CONFIRMED] hay cảnh báo giả.', tip:'Giảm tối đa nhiễu trước khi gửi báo cáo cho đội lập trình.'},
  {match: el => /buildDfirTimeline\(/.test(el.getAttribute('onclick')||''), ico:'🔬', title:'DFIR Super-Timeline', tag:'Điều tra sự cố', tone:'blue', desc:'Tổng hợp dòng thời gian sự kiện hệ thống, lịch sử shell, tiến trình nghi vấn và IOC phát hiện trên máy chủ.', tip:'Dùng khi cần điều tra dấu hiệu bất thường trên Linux/Windows.'},
  {match: el => /runPurpleHunt\(/.test(el.getAttribute('onclick')||''), ico:'🟣', title:'Purple AI Threat Hunter', tag:'Hỏi-Đáp TV/EN', tone:'purple', desc:'Đặt câu hỏi bằng tiếng Việt/Anh trên 1 hoặc 5 báo cáo gần nhất — AI trả lời bám sát bằng chứng thực tế.', tip:'Thử bấm 1 trong 3 nút "Gợi ý" ngay bên cạnh để xem mẫu.'},

  // Tab 7 (ATT & RoE) Buttons
  {match: el => /saveRoePolicy\(/.test(el.getAttribute('onclick')||''), ico:'🛡️', title:'Lưu Chính sách RoE (SQLite)', tag:'Deny-Wins', tone:'amber', desc:'Lưu danh sách mục tiêu Allowed/Denied và chế độ Strict Mode vào CSDL SQLite. Áp dụng ngay cho cả Web UI và 50 MCP Tools.', tip:'Hỗ trợ wildcard (*.acefoods.vn) và dải mạng CIDR (10.7.0.0/24).'},
  {match: el => /createAttTree\(/.test(el.getAttribute('onclick')||''), ico:'🌳', title:'Tạo Audit Task Tree (OWASP ASVS)', tag:'Trí nhớ kiểm toán', tone:'green', desc:'Khởi tạo cây kiểm toán 14 chương chuẩn OWASP ASVS 4.0 (29 hạng mục) để theo dõi tỷ lệ độ phủ % xuyên suốt đợt audit.', tip:'Sau khi tạo, bấm "Đồng bộ từ Evidence Pack" để tự điền PASS/FAIL.'},
  {match: el => /syncSelectedAtt\(/.test(el.getAttribute('onclick')||''), ico:'⚡', title:'Đồng bộ ATT từ Evidence Pack', tag:'Nén 60–90% Token', tone:'purple', desc:'Chạy Evidence Parser nén toàn bộ log Semgrep/Trivy/Gitleaks/Passive/Mail của báo cáo và tự động cập nhật trạng thái ATT.', tip:'Giúp biết chính xác hạng mục OWASP ASVS nào đã đạt hay còn thiếu.'},

  // Tab 8 (Passive HAR & OPPLAN) Buttons
  {match: el => /runPassiveAuditUI\(/.test(el.getAttribute('onclick')||''), ico:'🌊', title:'Chạy Passive Auditor (0% Impact)', tag:'An toàn Production', tone:'green', desc:'Quét thụ động 16+ rule (JWT/API Key/CCCD, Shadow API, Cookie yếu, CORS, Stack Trace) từ file .har / Nginx JSON / OpenAPI.', tip:'Không gửi bất kỳ request nào tới máy chủ Production.'},
  {match: el => /runOpplanUI\(/.test(el.getAttribute('onclick')||''), ico:'🚀', title:'Khởi chạy OPPLAN Multi-Agent', tag:'Decepticon Engine', tone:'purple', desc:'Điều phối chuỗi nhiều Agent phòng thủ: RoE Gate → nạp audit_skills/*.md → Passive → Evidence Parser → Storyline → ATT Sync.', tip:'Chọn thêm thư mục báo cáo SAST có sẵn để liên kết chéo Mã nguồn ↔ API.'},

  // Tab 9 (Plugin Store) & Tab 10 (Calibration)
  {match: el => /savePluginUI\(/.test(el.getAttribute('onclick')||''), ico:'💾', title:'Kiểm tra AST Sandbox & Tải nóng', tag:'Zero Restart', tone:'purple', desc:'Kiểm tra cú pháp YAML/Python qua AST Sandbox (chặn os/subprocess/eval/exec) và nạp nóng ngay vào Passive Auditor.', tip:'Không làm gián đoạn các tác vụ đang chạy trên cổng 2810.'},
  {match: el => /runCalibration\(/.test(el.getAttribute('onclick')||''), ico:'🧪', title:'Chạy Bộ Kiểm chuẩn 9/9 (Calibration)', tag:'Zero-FP QA', tone:'green', desc:'Tự kiểm định 9 nhóm engine bằng mẫu giả lập cô lập (YARA, TLS, Mail, ARTEX, RoE, Evidence, Passive, Plugin Sandbox, OPPLAN).', tip:'Đạt 9/9 PASS sẽ hiển thị chứng nhận STRICT_0_LEAKS_VERIFIED_OK.'}
];

function initNotionHoverEngine(){
  let card = document.getElementById('notionHoverCard');
  if(!card){
    card = document.createElement('div');
    card.id = 'notionHoverCard';
    document.body.appendChild(card);
  }
  let hoverTimer = null;
  let activeEl = null;

  function findHint(target){
    if(!target || !target.closest) return null;
    // 1. Inline (?) tooltip badges
    const tipEl = target.closest('.hint-tip');
    if(tipEl && tipEl.dataset.tip){
      return {
        el: tipEl,
        data: {ico:'💡', title:'Giải thích nhanh', tag:'Ngữ cảnh', tone:'blue', desc: tipEl.dataset.tip, tip:'Bật/tắt mọi gợi ý bằng nút "💡 Gợi ý" trên Header.'}
      };
    }
    // 2. Catalog match on buttons / pills / interactive elements
    const cand = target.closest('button, .gpu-pill, .hint-toggle-pill');
    if(!cand) return null;
    for(const item of NH_CATALOG){
      try { if(item.match(cand)) return {el: cand, data: item}; } catch(e){}
    }
    return null;
  }

  function positionCard(el){
    const rect = el.getBoundingClientRect();
    const cw = card.offsetWidth || 320;
    const ch = card.offsetHeight || 110;
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    let left = rect.left + (rect.width / 2) - (cw / 2);
    left = Math.max(12, Math.min(left, vw - cw - 12));
    let top = rect.bottom + 10;
    if(top + ch > vh - 12){
      top = rect.top - ch - 10;
    }
    if(top < 12) top = 12;
    card.style.left = Math.round(left) + 'px';
    card.style.top = Math.round(top) + 'px';
  }

  function showCard(el, d){
    if(document.body.classList.contains('hints-hidden') && el.id !== 'hintGlobalBtn') return;
    card.className = 'tone-' + (d.tone || 'blue');
    card.innerHTML = `<div class="nh-head"><span class="nh-title"><span>${d.ico||'💡'}</span><span>${d.title}</span></span>${d.tag?`<span class="nh-tag">${d.tag}</span>`:''}</div><div class="nh-desc">${d.desc}</div>${d.tip?`<div class="nh-tip"><b>💡 Mẹo:</b> ${d.tip}</div>`:''}`;
    positionCard(el);
    requestAnimationFrame(() => card.classList.add('show'));
  }

  function hideCard(){
    clearTimeout(hoverTimer);
    activeEl = null;
    card.classList.remove('show');
  }

  document.addEventListener('mouseover', ev => {
    const hit = findHint(ev.target);
    if(!hit){ if(activeEl && !activeEl.contains(ev.target)) hideCard(); return; }
    if(hit.el === activeEl) return;
    clearTimeout(hoverTimer);
    activeEl = hit.el;
    hoverTimer = setTimeout(() => { if(activeEl === hit.el) showCard(hit.el, hit.data); }, 150);
  });

  document.addEventListener('mouseout', ev => {
    if(!activeEl) return;
    const rel = ev.relatedTarget;
    if(!rel || !activeEl.contains(rel)) hideCard();
  });

  document.addEventListener('mousedown', hideCard);
  window.addEventListener('scroll', hideCard, true);
}
initNotionHints();
init();
</script></body></html>"""

ACEFOODS_FAVICON_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <defs>
    <linearGradient id="g" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0ea5e9"/>
      <stop offset="55%" stop-color="#6366f1"/>
      <stop offset="100%" stop-color="#ec4899"/>
    </linearGradient>
  </defs>
  <path d="M32 4 L56 13 V31 C56 46 45 56 32 61 C19 56 8 46 8 31 V13 Z" fill="url(#g)" stroke="#e0f2fe" stroke-width="2.5"/>
  <path d="M32 16 L43 44 H37.5 L35.3 38 H28.7 L26.5 44 H21 L32 16 Z M30.3 33.2 H33.7 L32 28.2 Z" fill="#ffffff"/>
  <circle cx="48" cy="48" r="9" fill="#16a34a" stroke="#0b1120" stroke-width="2.2"/>
  <path d="M44.2 48.2 L46.9 50.8 L52.2 45.2" fill="none" stroke="#ffffff" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/>
</svg>"""


@app.get("/favicon.svg")
@app.get("/favicon.ico")
def serve_favicon():
    return PlainTextResponse(ACEFOODS_FAVICON_SVG, media_type="image/svg+xml")


@app.get("/login", response_class=HTMLResponse)
def login_page():
    return LOGIN_HTML.replace("{ERR}", "")

@app.post("/login")
def do_login(username: str = Form(...), password: str = Form(...)):
    if verify_password(username, password):
        resp = RedirectResponse(url="/", status_code=303)
        resp.set_cookie("ace_audit_session", SERIALIZER.dumps({"u": username}), httponly=True, samesite="lax", max_age=86400 * 7)
        return resp
    return HTMLResponse(LOGIN_HTML.replace("{ERR}", '<div class="err">Sai tài khoản hoặc mật khẩu!</div>'), status_code=401)

@app.get("/logout")
def logout():
    resp = RedirectResponse(url="/login", status_code=303)
    resp.delete_cookie("ace_audit_session")
    return resp

@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    if not get_current_user(request):
        return RedirectResponse(url="/login", status_code=303)
    return MAIN_HTML

_STATUS_CACHE = {"ts": 0.0, "val": None}
@app.get("/api/status")
def api_status(request: Request):
    require_auth(request)
    if _STATUS_CACHE["val"] is not None and (time.time() - _STATUS_CACHE["ts"]) < 8.0:
        return _STATUS_CACHE["val"]
    try:
        d = json.loads(urllib.request.urlopen(f"{OLLAMA_URL}/api/tags", timeout=4).read())
        ms = d.get("models", [])
        return {
            "ollama_ok": True,
            "models": [m["name"] for m in ms],
            "model_details": [{"name": m["name"], "size_gb": round(m.get("size", 0) / (1024**3), 1)} for m in ms],
        }
    except Exception:
        return {"ollama_ok": False, "models": []}

@app.get("/api/telemetry")
def api_telemetry(request: Request):
    require_auth(request)
    gpu = {"gpu_ok": False, "gpu_util": 0, "vram_used_mib": 0, "vram_total_mib": 0, "gpu_temp": 0}
    try:
        out = subprocess.check_output(
            ["nvidia-smi", "--query-gpu=utilization.gpu,memory.used,memory.total,temperature.gpu", "--format=csv,noheader,nounits"],
            timeout=2, text=True, stderr=subprocess.DEVNULL
        ).strip().splitlines()[0]
        parts = [int(float(x.strip())) for x in out.split(",")]
        gpu = {"gpu_ok": True, "gpu_util": parts[0], "vram_used_mib": parts[1], "vram_total_mib": parts[2], "gpu_temp": parts[3]}
    except Exception:
        pass
    loaded = []
    try:
        ps = json.loads(urllib.request.urlopen(f"{OLLAMA_URL}/api/ps", timeout=1.5).read())
        for m in ps.get("models", []):
            sz = max(1, m.get("size", 0))
            sv = m.get("size_vram", 0)
            loaded.append({"name": m.get("name", ""), "gpu_pct": round((sv / sz) * 100)})
    except Exception:
        pass
    active_job = None
    now_ts = time.time()
    for j in sorted(JOBS.values(), key=lambda x: x.get("started", ""), reverse=True):
        if j.get("status") == "RUNNING":
            active_job = {
                "id": j["id"], "title": j["title"],
                "step_label": j.get("step_label", ""),
                "progress": j.get("progress", 5),
                "elapsed_sec": int(now_ts - j.get("started_ts", now_ts)),
            }
            break
    return {**gpu, "loaded_models": loaded, "active_job": active_job}

@app.get("/api/collector-info")
def api_collector_info(request: Request):
    require_auth(request)
    return {"public_key": PUB_KEY_STR, "token": AUTH_CFG["collector_token"]}

@app.post("/api/collector/rotate-token")
def api_rotate_token(request: Request):
    require_auth(request)
    AUTH_CFG["collector_token"] = secrets.token_hex(20)
    AUTH_FILE.write_text(json.dumps(AUTH_CFG, indent=2), encoding="utf-8")
    return {"ok": True}

@app.get("/download/source-push", response_class=PlainTextResponse)
def download_source_push(request: Request, token: str = "", dl: int = 0):
    verify_collector_token(token)
    server_base = str(request.base_url).rstrip("/")
    ps_script = f"""# AI Security Audit v14.0 — Ultra-Fast Local Source Push CLI (Directory-Pruning < 3s)
param(
  [Parameter(Mandatory=$true)][string]$Path,
  [string]$Name = "",
  [ValidateSet("quick","full")][string]$Mode = "quick"
)
$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $Path)) {{ Write-Error "Khong tim thay thu muc: $Path"; exit 1 }}
$root = (Resolve-Path -LiteralPath $Path).Path.TrimEnd([char]92)
if (-not $Name) {{ $Name = Split-Path -Leaf $root }}
$t0 = Get-Date

$skipDirs = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
@('node_modules','.git','.next','dist','build','bin','obj','venv','.venv','__pycache__','.vs','.idea','vendor','target','packages','python_runtime','site-packages','npcap-sdk','logs','out','_next','chunks','testdata') | ForEach-Object {{ [void]$skipDirs.Add($_) }}
$skipExts = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
@('.png','.jpg','.jpeg','.gif','.webp','.ico','.svg','.mp4','.mov','.avi','.mp3','.wav','.pdf','.doc','.docx','.xls','.xlsx','.ppt','.pptx','.exe','.dll','.pdb','.pyd','.lib','.a','.o','.so','.dylib','.bin','.woff','.woff2','.ttf','.eot','.zip','.tar','.gz','.7z','.rar','.db','.sqlite','.sqlite3','.pcap','.pcapng','.tcl','.msg','.mat','.enc','.f90','.pyx','.pyi','.typed') | ForEach-Object {{ [void]$skipExts.Add($_) }}

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zipPath = Join-Path $env:TEMP ("aisec_src_" + [Guid]::NewGuid().ToString("N") + ".zip")
$count = 0
$skippedDirs = 0

$stack = New-Object System.Collections.Generic.Stack[string]
$stack.Push($root)
$fs = [System.IO.File]::Open($zipPath, [System.IO.FileMode]::Create)
$za = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Create, $false)
try {{
  while ($stack.Count -gt 0) {{
    $cur = $stack.Pop()
    foreach ($d in [System.IO.Directory]::GetDirectories($cur)) {{
      $dn = [System.IO.Path]::GetFileName($d)
      if ($skipDirs.Contains($dn)) {{ $skippedDirs++; continue }}
      $stack.Push($d)
    }}
    foreach ($f in [System.IO.Directory]::GetFiles($cur)) {{
      $ext = [System.IO.Path]::GetExtension($f)
      if ($skipExts.Contains($ext)) {{ continue }}
      $fi = [System.IO.FileInfo]::new($f)
      if ($fi.Length -gt 2097152) {{ continue }}
      $rel = $f.Substring($root.Length + 1).Replace([char]92, '/')
      [void][System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($za, $f, $rel, [System.IO.Compression.CompressionLevel]::Fastest)
      $count++
      if ($count -ge 2500) {{ break }}
    }}
    if ($count -ge 2500) {{ break }}
  }}
}} finally {{
  $za.Dispose()
  $fs.Dispose()
}}

$zipMB = [math]::Round((Get-Item $zipPath).Length / 1MB, 2)
$prepSec = [math]::Round(((Get-Date) - $t0).TotalSeconds, 2)
Write-Host "[AI Security Audit v14.0] Pruned $skippedDirs heavy dirs -> Packed $count clean source files ($zipMB MB) in ${{prepSec}}s. Uploading..." -ForegroundColor Cyan

try {{
  $uName = [Uri]::EscapeDataString($Name)
  $uri = "{server_base}/api/push-source?token={token}&name=$uName&mode=$Mode"
  $resp = Invoke-RestMethod -Uri $uri -Method Post -InFile $zipPath -ContentType "application/zip" -TimeoutSec 120
  $totSec = [math]::Round(((Get-Date) - $t0).TotalSeconds, 2)
  Write-Host ("[AI Security Audit v14.0] DONE in " + $totSec + "s! Project: " + $resp.project_id + " | Stacks: " + ($resp.detected_stacks -join ',') + " | Job: " + $resp.job_id + " | Report: " + $resp.report_tag) -ForegroundColor Green
}} finally {{
  Remove-Item -Force -ErrorAction SilentlyContinue $zipPath
}}
"""
    hdrs = {"Content-Disposition": "attachment; filename=push_source.ps1"} if dl else {}
    return PlainTextResponse(ps_script, headers=hdrs)

@app.post("/api/push-source")
async def api_push_source(request: Request, token: str = "", name: str = "local-source", mode: str = "quick"):
    api_key = (request.headers.get("X-API-Key") or "").strip()
    if not (api_key and AUTH_CFG.get("mcp_api_key") and hmac.compare_digest(api_key, AUTH_CFG["mcp_api_key"])):
        verify_collector_token(token)
    raw_zip = await request.body()
    if not raw_zip or len(raw_zip) > 80 * 1024 * 1024:
        raise HTTPException(400, "Empty or oversized ZIP payload (max 80 MB)")

    clean_name = (name or "local-source").strip()[:60]
    pid = re.sub(r"[^a-z0-9-]+", "-", clean_name.lower()).strip("-") or secrets.token_hex(4)
    dest = (TARGETS_DIR / pid).resolve()
    if dest.exists():
        shutil.rmtree(dest, ignore_errors=True)
    dest.mkdir(parents=True, exist_ok=True)

    saved = 0
    skip_dirs = {"node_modules", ".git", ".next", "dist", "build", "bin", "obj", "venv", ".venv", "__pycache__", ".vs", ".idea", "python_runtime", "site-packages", "npcap-sdk", "logs"}
    try:
        with zipfile.ZipFile(io.BytesIO(raw_zip)) as zf:
            for member in zf.infolist():
                if member.is_dir():
                    continue
                rel = member.filename.replace("\\", "/").lstrip("/")
                parts = [p for p in rel.split("/") if p and p != "."]
                if not parts or ".." in parts or any(p.lower() in skip_dirs for p in parts):
                    continue
                out_p = (dest / Path(*parts)).resolve()
                if not str(out_p).startswith(str(dest)):
                    continue
                out_p.parent.mkdir(parents=True, exist_ok=True)
                out_p.write_bytes(zf.read(member))
                saved += 1
    except Exception as ex:
        raise HTTPException(400, f"Invalid ZIP archive: {ex}")

    if saved == 0:
        raise HTTPException(400, "No valid source files extracted")

    detected = detect_project_stacks(dest)
    projs = load_projects()
    entry = {
        "id": pid, "name": clean_name, "mode": "upload", "path": str(dest),
        "stacks": detected, "created": datetime.now().strftime("%Y-%m-%d %H:%M"),
    }
    if any(p["id"] == pid for p in projs):
        projs = [entry if p["id"] == pid else p for p in projs]
    else:
        projs.append(entry)
    save_projects(projs)

    tag = f"{datetime.now().strftime('%Y-%m-%d_%H%M')}_{pid}"
    rep_dir = REPORTS_ROOT / tag
    bash_sast = _build_sast_bash(dest, rep_dir, include_live_md=False)
    steps = [
        ("SAST + Secret + SCA (22 Stacks)", _shell_cmd(bash_sast)),
        ("Blue Team YARA Webshell & Backdoor Hunt", [WIN_PY, str(LAB_ROOT / "scripts" / "yara_hunter.py"), "--dir", str(dest), "--out", str(rep_dir / "03b_yara_malware_hunt.md")]),
        ("Agentless DFIR Super-Timeline", [WIN_PY, str(LAB_ROOT / "scripts" / "dfir_timeline.py"), "--folder", str(rep_dir)]),
        ("SentinelOne Storyline + ARTEX Dual-Graph", [WIN_PY, str(LAB_ROOT / "scripts" / "storyline_graph.py"), "--folder", str(rep_dir)]),
    ]
    if mode == "full":
        steps.append((
            "AI 3-Agent Deep Audit (Ollama Local)",
            [WIN_PY, str(LAB_ROOT / "scripts" / "ai_auditor.py"), "--mode", "full", "--repo", str(dest), "--reports", str(rep_dir), "--audit-model", "qwen3-vl:8b", "--critic-model", "deepseek-r1:14b"]
        ))
    jid = start_job(f"1-Line Source Push ({mode}): {clean_name}", steps, report_tag=tag)
    return {"ok": True, "project_id": pid, "saved_files": saved, "detected_stacks": detected, "job_id": jid, "report_tag": tag}

@app.get("/download/win-collector", response_class=PlainTextResponse)
def download_win_collector(request: Request, token: str = "", dl: int = 0):
    verify_collector_token(token)
    server_base = str(request.base_url).rstrip("/")
    script = f"""# AI Security Audit v14.0 — Windows CIS & Lynis-Style Hardening Collector (100% Read-Only)
$ErrorActionPreference = 'SilentlyContinue'
$hostName = $env:COMPUTERNAME
$work = Join-Path $env:TEMP ("ace_audit_" + $hostName + "_" + (Get-Random))
New-Item -ItemType Directory -Force -Path $work | Out-Null

$score = 0; $maxScore = 0
$warnings = New-Object System.Collections.Generic.List[string]
$suggestions = New-Object System.Collections.Generic.List[string]
function Add-Check($id, $pts, $ok, $sev, $msg) {{
  $script:maxScore += $pts
  if ($ok) {{ $script:score += $pts }}
  elseif ($sev -eq 'WARNING') {{ $script:warnings.Add("- **[$id]** $msg") }}
  else {{ $script:suggestions.Add("- **[$id]** $msg") }}
}}

$sb = New-Object System.Text.StringBuilder
$admins = (Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name) -join ', '
$neverExp = (Get-LocalUser -ErrorAction SilentlyContinue | Where-Object {{ $_.Enabled -and $_.PasswordNeverExpires }} | Select-Object -ExpandProperty Name) -join ', '
$smbCfg = Get-SmbServerConfiguration -ErrorAction SilentlyContinue
$smbSig = $smbCfg.RequireSecuritySignature
$smbEnc = $smbCfg.EncryptData
$smb1 = $smbCfg.EnableSMB1Protocol
$cv = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'
$fwAll = Get-NetFirewallProfile -EA 0
$fwOk = ($fwAll -and -not ($fwAll | Where-Object {{ -not $_.Enabled }}))
$mpStat = Get-MpComputerStatus -EA 0
$mp = Get-MpPreference -EA 0
$rdp = (Get-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -EA 0).fDenyTSConnections
$nla = (Get-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -EA 0).UserAuthentication
$ppl = (Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' -EA 0).RunAsPPL
$wdig = (Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest' -EA 0).UseLogonCredential
$uac = (Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -EA 0).EnableLUA
$pslog = (Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging' -EA 0).EnableScriptBlockLogging
$tls10 = (Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.0\\Server' -EA 0).Enabled
$tls11 = (Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.1\\Server' -EA 0).Enabled
$cg = (Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\\Microsoft\\Windows\\DeviceGuard -EA 0).SecurityServicesRunning
$cgOn = ($cg -contains 1)
$asrCount = if ($mp.AttackSurfaceReductionRules_Ids) {{ ($mp.AttackSurfaceReductionRules_Ids | Measure-Object).Count }} else {{ 0 }}
$cfa = $mp.EnableControlledFolderAccess
$netProt = $mp.EnableNetworkProtection
$wazuhSvc = (Get-Service -Name 'WazuhSvc' -EA 0).Status
$sysmonSvc = (Get-Service -Name 'Sysmon64','Sysmon' -EA 0 | Select-Object -First 1).Status
$winrmHttp = (Get-NetTCPConnection -State Listen -LocalPort 5985 -EA 0)
$psv2 = (Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -EA 0).State

Add-Check 'WIN-FW-01'   10 ($fwOk)                                  'WARNING'    'Windows Firewall chưa bật đầy đủ trên cả 3 profile (Domain/Private/Public).'
Add-Check 'WIN-DEF-01'  12 ($mpStat.RealTimeProtectionEnabled -eq $true) 'WARNING' 'Windows Defender Real-Time Protection đang TẮT!'
Add-Check 'WIN-ASR-01'  10 ($asrCount -ge 3)                        'SUGGESTION' "Số quy tắc Defender ASR đang bật: $asrCount (khuyến nghị >= 5 quy tắc Block/Audit chống Ransomware)."
Add-Check 'WIN-CFA-01'   6 ($cfa -ge 1)                             'SUGGESTION' "Controlled Folder Access đang ở mức $cfa (khuyến nghị Audit=2 hoặc Block=1)."
Add-Check 'WIN-NET-01'   6 ($netProt -ge 1)                         'SUGGESTION' "Defender Network Protection đang ở mức $netProt (khuyến nghị Audit=2 hoặc Block=1)."
Add-Check 'WIN-SMB-01'  10 ($smb1 -eq $false)                       'WARNING'    'SMBv1 vẫn đang bật — rủi ro EternalBlue / WannaCry!'
Add-Check 'WIN-SMB-02'   8 ($smbSig -eq $true)                      'WARNING'    'SMB Signing (RequireSecuritySignature) đang TẮT — rủi ro NTLM Relay.'
Add-Check 'WIN-RDP-01'   8 (($rdp -eq 1) -or ($nla -eq 1))          'WARNING'    'RDP đang mở nhưng chưa bật bắt buộc NLA (UserAuthentication=1).'
Add-Check 'WIN-LSA-01'   8 ($ppl -eq 1)                             'SUGGESTION' 'LSA Protection (RunAsPPL=1) chưa bật — nên bật để chống dump LSASS.'
Add-Check 'WIN-WDIG-01'  6 (($null -eq $wdig) -or ($wdig -eq 0))    'WARNING'    'WDigest UseLogonCredential=1 (lưu mật khẩu plaintext trong RAM).'
Add-Check 'WIN-UAC-01'   6 ($uac -eq 1)                             'WARNING'    'UAC (EnableLUA) đang bị tắt.'
Add-Check 'WIN-LOG-01'   6 ($pslog -eq 1)                           'SUGGESTION' 'PowerShell ScriptBlockLogging chưa bật (khuyến nghị = 1 để truy vết).'
Add-Check 'WIN-SOC-01'   8 (($wazuhSvc -eq 'Running') -or ($sysmonSvc -eq 'Running')) 'SUGGESTION' 'Chưa phát hiện WazuhSvc hoặc Sysmon64 chạy trên máy (nên gắn agent SIEM).'
Add-Check 'WIN-TLS-01'   6 (($tls10 -ne 1) -and ($tls11 -ne 1))     'SUGGESTION' 'TLS 1.0/1.1 Server chưa tắt tường minh trong SCHANNEL.'
Add-Check 'WIN-WRM-01'   4 (-not $winrmHttp)                        'SUGGESTION' 'Cổng WinRM HTTP (5985) đang mở — chỉ nên cho phép trong VLAN quản trị.'

$hIndex = if ($maxScore -gt 0) {{ [math]::Round(($score / $maxScore) * 100) }} else {{ 0 }}
$grade = if ($hIndex -ge 85) {{ 'XUẤT SẮC (Hardened)' }} elseif ($hIndex -ge 70) {{ 'TỐT' }} elseif ($hIndex -ge 50) {{ 'TRUNG BÌNH (Cần hardening)' }} else {{ 'RỦI RO CAO' }}

[void]$sb.AppendLine("# Báo Cáo Hiện Trạng Windows & Lynis-Style CIS/MITRE Audit ($hostName — $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))")
[void]$sb.AppendLine("`n## 0. Lynis-Style Hardening Index & Tóm Tắt Cảnh Báo (v14.0)")
[void]$sb.AppendLine("| Chỉ số | Giá trị |")
[void]$sb.AppendLine("|---|---|")
[void]$sb.AppendLine("| **Hardening Index** | **$hIndex / 100** ($grade) |")
[void]$sb.AppendLine("| **Warnings (Khẩn)** | **$($warnings.Count)** |")
[void]$sb.AppendLine("| **Suggestions (Khuyến nghị)** | **$($suggestions.Count)** |")
[void]$sb.AppendLine("| **ASR Rules / CFA / NetworkProt** | ``$asrCount rules`` · CFA=``$cfa`` · NP=``$netProt`` |")
[void]$sb.AppendLine("| **SOC Telemetry (Wazuh / Sysmon)** | Wazuh=``$wazuhSvc`` · Sysmon=``$sysmonSvc`` · CredentialGuard=``$cgOn`` |")
if ($warnings.Count -gt 0) {{
  [void]$sb.AppendLine("`n### WARNINGS (Ưu tiên xử lý)")
  foreach ($w in $warnings) {{ [void]$sb.AppendLine($w) }}
}}
if ($suggestions.Count -gt 0) {{
  [void]$sb.AppendLine("`n### SUGGESTIONS (Khuyến nghị Hardening)")
  foreach ($sg in $suggestions) {{ [void]$sb.AppendLine($sg) }}
}}

[void]$sb.AppendLine("`n### Windows Identity & SMB Hygiene (v14.0 Read-Only)")
[void]$sb.AppendLine("- Administrators: $admins")
if ($neverExp) {{ [void]$sb.AppendLine("- NEVER_EXPIRES_ADMIN (PasswordNeverExpires=True): $neverExp") }}
if ($smbSig -eq $false) {{ [void]$sb.AppendLine("- SMB_SIGNING_OFF (RequireSecuritySignature: False)") }} else {{ [void]$sb.AppendLine("- SMB Signing RequireSecuritySignature: $smbSig | EncryptData: $smbEnc") }}

[void]$sb.AppendLine("`n## 1. Hệ Điều Hành & Bản Vá (Hotfixes)")
[void]$sb.AppendLine("| Thông số | Giá trị |")
[void]$sb.AppendLine("|---|---|")
[void]$sb.AppendLine("| **Hostname** | ``$hostName`` |")
[void]$sb.AppendLine("| **OS** | $($cv.ProductName) (Build $($cv.CurrentBuild).$($cv.UBR)) |")
[void]$sb.AppendLine("`n``````text")
[void]$sb.AppendLine((Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 15 HotFixID, Description, InstalledOn | Format-Table -AutoSize | Out-String))
[void]$sb.AppendLine("``````")

[void]$sb.AppendLine("`n## 2. Windows Firewall, Defender, ASR & Exclusions (MITRE Defense Evasion)")
[void]$sb.AppendLine("``````text")
[void]$sb.AppendLine(($fwAll | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction | Format-Table -AutoSize | Out-String))
[void]$sb.AppendLine(($mpStat | Select-Object AntivirusEnabled, RealTimeProtectionEnabled, BehaviorMonitorEnabled, AntivirusSignatureLastUpdated | Format-List | Out-String))
[void]$sb.AppendLine("ASR Rules Count: $asrCount | CFA: $cfa | NetworkProtection: $netProt | PSv2: $psv2")
[void]$sb.AppendLine("Defender ExclusionPath: " + (($mp.ExclusionPath) -join ', '))
[void]$sb.AppendLine("Defender ExclusionProcess: " + (($mp.ExclusionProcess) -join ', '))
[void]$sb.AppendLine("``````")

[void]$sb.AppendLine("`n## 3. CIS Hardening (RDP / NLA / SMB / LSA / WDigest / UAC / PS Logging / TLS)")
[void]$sb.AppendLine("| Kiểm tra CIS | Giá trị thực tế | Chuẩn khuyến nghị |")
[void]$sb.AppendLine("|---|---|---|")
[void]$sb.AppendLine("| **RDP Disabled** | ``$rdp`` | 1 (hoặc bật NLA) |")
[void]$sb.AppendLine("| **RDP NLA** | ``$nla`` | 1 (Bắt buộc NLA) |")
[void]$sb.AppendLine("| **SMBv1 Enabled** | ``$smb1`` | False |")
[void]$sb.AppendLine("| **SMB Signing** | ``$smbSig`` | True |")
[void]$sb.AppendLine("| **LSA Protection (RunAsPPL)** | ``$ppl`` | 1 |")
[void]$sb.AppendLine("| **WDigest Plaintext** | ``$wdig`` | 0 hoặc trống |")
[void]$sb.AppendLine("| **UAC (EnableLUA)** | ``$uac`` | 1 |")
[void]$sb.AppendLine("| **PS ScriptBlock Logging** | ``$pslog`` | 1 |")
[void]$sb.AppendLine("| **Credential Guard** | ``$cgOn`` | True |")

[void]$sb.AppendLine("`n## 4. Cổng Mạng Đang Mở (Listening TCP Ports)")
[void]$sb.AppendLine("``````text")
[void]$sb.AppendLine((Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort | Sort-Object LocalPort -Unique | Format-Table -AutoSize | Out-String))
[void]$sb.AppendLine("``````")

[void]$sb.AppendLine("`n## 5. MITRE ATT&CK — Unquoted Service Paths, Local Admins & Scheduled Tasks")
[void]$sb.AppendLine("``````text")
[void]$sb.AppendLine("[Local Administrators]")
[void]$sb.AppendLine((Get-LocalGroupMember -Group 'Administrators' | Select-Object Name, ObjectClass | Format-Table -AutoSize | Out-String))
[void]$sb.AppendLine("[Unquoted Service Paths]")
[void]$sb.AppendLine((Get-CimInstance Win32_Service | Where-Object {{ $_.PathName -and $_.PathName -notmatch '^"' -and $_.PathName -notmatch '^C:\\Windows\\' -and $_.PathName -match ' ' }} | Select-Object Name, State, PathName | Format-Table -AutoSize | Out-String))
[void]$sb.AppendLine("[Non-Microsoft Active Scheduled Tasks (Temp/AppData/Shell)]")
Get-ScheduledTask | Where-Object {{ $_.TaskPath -notlike '\\Microsoft\\*' -and $_.State -ne 'Disabled' }} | ForEach-Object {{
  $act = ($_.Actions | ForEach-Object {{ "$($_.Execute) $($_.Arguments)" }}) -join '; '
  if ($act -match 'Temp|AppData|Users|powershell|cmd\\.exe|wscript|mshta') {{ [void]$sb.AppendLine("$($_.TaskName) -> $act") }}
}}
[void]$sb.AppendLine("``````")

[void]$sb.AppendLine("`n## 6. IIS, DB Services, SQL Server & Top 40 Phần Mềm Đã Cài")
[void]$sb.AppendLine("``````text")
Import-Module WebAdministration -EA 0
[void]$sb.AppendLine((Get-Website -EA 0 | Select-Object Name, State, PhysicalPath | Format-Table -AutoSize | Out-String))
[void]$sb.AppendLine((Get-Service | Where-Object {{ $_.Name -match 'SQL|Mongo|Postgres|MySQL|W3SVC|Docker|Redis|Wazuh|Sysmon' }} | Select-Object Name, Status, StartType | Format-Table -AutoSize | Out-String))
Get-ChildItem 'HKLM:\\SOFTWARE\\Microsoft\\Microsoft SQL Server' -EA 0 | ForEach-Object {{
  $setup = Join-Path $_.PSPath 'Setup'
  if (Test-Path $setup) {{
    $p = Get-ItemProperty $setup
    [void]$sb.AppendLine("SQL Instance=$($_.PSChildName) Edition=$($p.Edition) Version=$($p.Version) PatchLevel=$($p.PatchLevel)")
  }}
}}
[void]$sb.AppendLine((Get-ItemProperty 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' -EA 0 | Where-Object {{ $_.DisplayName }} | Select-Object -First 40 DisplayName, DisplayVersion, Publisher | Sort-Object DisplayName | Format-Table -AutoSize | Out-String))
[void]$sb.AppendLine("``````")

Set-Content -Path (Join-Path $work 'live_system_audit.md') -Value $sb.ToString() -Encoding UTF8
if (Test-Path 'C:\\Windows\\System32\\inetsrv\\config\\applicationHost.config') {{
  Copy-Item 'C:\\Windows\\System32\\inetsrv\\config\\applicationHost.config' (Join-Path $work 'applicationHost.config') -Force
}}
$zip = "$work.zip"
Compress-Archive -Path "$work\\*" -DestinationPath $zip -Force
Write-Host "[AI Security Audit v14.0] Hardening Index: $hIndex/100 ($grade) | Warnings: $($warnings.Count) | Suggestions: $($suggestions.Count)" -ForegroundColor Yellow
Write-Host "[AI Security Audit v14.0] Uploading CIS/Lynis snapshot for $hostName to {server_base}..." -ForegroundColor Cyan
$resp = Invoke-RestMethod -Uri "{server_base}/api/collector/upload?token={token}&host=$hostName&os=windows" -Method Post -InFile $zip -ContentType "application/zip" -TimeoutSec 120
Write-Host ("[AI Security Audit v14.0] DONE! Job ID: " + $resp.job_id + " | Report: " + $resp.report_tag) -ForegroundColor Green
Remove-Item $work, $zip -Recurse -Force -ErrorAction SilentlyContinue
"""
    hdrs = {"Content-Disposition": "attachment; filename=win_collector.ps1"} if dl else {}
    return PlainTextResponse(script, headers=hdrs)

@app.get("/download/linux-collector", response_class=PlainTextResponse)
def download_linux_collector(request: Request, token: str = "", dl: int = 0):
    verify_collector_token(token)
    server_base = str(request.base_url).rstrip("/")
    script = f"""#!/usr/bin/env bash
# AI Security Audit v14.0 — Linux CIS & CISOfy/Lynis-Style Hardening Collector (100% Read-Only)
set -uo pipefail
HOST=$(hostname)
NOW=$(date -Iseconds)
OS_VER=$(lsb_release -ds 2>/dev/null || grep '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"')
KERNEL=$(uname -sr)
REBOOT_FLAG="Không (NO)"
REBOOT_DAYS=0
if [ -f /var/run/reboot-required ]; then
  REBOOT_DAYS=$(( ($(date +%s) - $(stat -c %Y /var/run/reboot-required 2>/dev/null || date +%s)) / 86400 ))
  REBOOT_FLAG="CẦN REBOOT (đã chờ ${{REBOOT_DAYS}} ngày)"
fi

SCORE=0; MAX_SCORE=0
WARNINGS=""; SUGGESTIONS=""
add_chk() {{
  local id="$1" pts="$2" ok="$3" sev="$4" msg="$5"
  MAX_SCORE=$((MAX_SCORE + pts))
  if [ "$ok" = "1" ]; then
    SCORE=$((SCORE + pts))
  elif [ "$sev" = "WARNING" ]; then
    WARNINGS="${{WARNINGS}}- **[${{id}}]** ${{msg}}\n"
  else
    SUGGESTIONS="${{SUGGESTIONS}}- **[${{id}}]** ${{msg}}\n"
  fi
}}

# Collect Lynis-style signals (read-only)
SSHD_T=$(sshd -T 2>/dev/null || true)
ssh_val() {{ echo "$SSHD_T" | awk -v k="$1" '$1==k {{print $2; exit}}'; }}
SSH_ROOT=$(ssh_val permitrootlogin)
SSH_PASS=$(ssh_val passwordauthentication)
SSH_EMPTY=$(ssh_val permitemptypasswords)
SSH_TRIES=$(ssh_val maxauthtries)
SSH_X11=$(ssh_val x11forwarding)
SSH_TCPF=$(ssh_val allowtcpforwarding)
SSH_ALIVE=$(ssh_val clientaliveinterval)
SSH_LOG=$(ssh_val loglevel)

ASLR=$(sysctl -n kernel.randomize_va_space 2>/dev/null || echo 0)
KPTR=$(sysctl -n kernel.kptr_restrict 2>/dev/null || echo 0)
DMESG_R=$(sysctl -n kernel.dmesg_restrict 2>/dev/null || echo 0)
PTRACE=$(sysctl -n kernel.yama.ptrace_scope 2>/dev/null || echo 0)
SYNCOOK=$(sysctl -n net.ipv4.tcp_syncookies 2>/dev/null || echo 0)
RPFILT=$(sysctl -n net.ipv4.conf.all.rp_filter 2>/dev/null || echo 0)
ACCRED=$(sysctl -n net.ipv4.conf.all.accept_redirects 2>/dev/null || echo 1)
SENDRED=$(sysctl -n net.ipv4.conf.all.send_redirects 2>/dev/null || echo 1)
MARTIANS=$(sysctl -n net.ipv4.conf.all.log_martians 2>/dev/null || echo 0)
HLINK=$(sysctl -n fs.protected_hardlinks 2>/dev/null || echo 0)
SLINK=$(sysctl -n fs.protected_symlinks 2>/dev/null || echo 0)
SUIDDUMP=$(sysctl -n fs.suid_dumpable 2>/dev/null || echo 2)
BPFHARD=$(sysctl -n net.core.bpf_jit_harden 2>/dev/null || echo 0)

UFW_ON=$(ufw status 2>/dev/null | grep -qi 'Status: active' && echo 1 || echo 0)
AUDITD_ON=$(systemctl is-active auditd 2>/dev/null | grep -qx active && echo 1 || echo 0)
APPARMOR_ON=$(systemctl is-active apparmor 2>/dev/null | grep -qx active && echo 1 || echo 0)
WAZUH_ON=$(systemctl is-active wazuh-agent 2>/dev/null | grep -qx active && echo 1 || echo 0)
FALCO_ON=$(systemctl is-active falco-modern-bpf 2>/dev/null | grep -qx active && echo 1 || echo 0)
CS_F2B_ON=$(( $(systemctl is-active crowdsec 2>/dev/null | grep -c '^active$' || true) + $(systemctl is-active fail2ban 2>/dev/null | grep -c '^active$' || true) ))
UNATT_ON=$(systemctl is-active unattended-upgrades 2>/dev/null | grep -qx active && echo 1 || echo 0)
EMPTY_PW_CNT=$(awk -F: '($2 == "" || $2 == "::") {{c++}} END {{print c+0}}' /etc/shadow 2>/dev/null || echo 0)
UID0_CNT=$(awk -F: '$3 == 0 {{c++}} END {{print c+0}}' /etc/passwd 2>/dev/null || echo 1)
SHADOW_PERM=$(stat -c '%a' /etc/shadow 2>/dev/null || echo 640)
TMP_MOUNT=$(findmnt -no OPTIONS /tmp 2>/dev/null || echo "same-as-root")
GCC_BIN=$(command -v gcc cc 2>/dev/null | head -n 1 || true)
TLS_LOADED=$(lsmod 2>/dev/null | awk '$1=="tls"{{print 1}}')
TLS_BLK=$(grep -rls 'install tls /bin/false' /etc/modprobe.d/ 2>/dev/null | head -n 1)
DW_VULN=0
case "$KERNEL" in
  6.8.0-*)
    DW_ABI=$(echo "$KERNEL" | cut -d- -f2)
    [ "${{DW_ABI:-0}}" -lt 166 ] 2>/dev/null && DW_VULN=1
    ;;
esac

# Evaluate Lynis-inspired Hardening Index checks
add_chk "KRNL-6000" 10 "$([ "$REBOOT_DAYS" -lt 7 ] && echo 1 || echo 0)" "WARNING" "Kernel mới đã cài nhưng chờ reboot ${{REBOOT_DAYS}} ngày (nguy cơ chạy nhân cũ có CVE trong RAM)."
add_chk "KRNL-68166" 8 "$([ "$DW_VULN" = "0" ] || [ -n "$TLS_BLK" ] && echo 1 || echo 0)" "WARNING" "Dirty Wrap (CVE-2026-145930, CVSS 7.8): Kernel $KERNEL < 6.8.0-166 và chưa chặn module kTLS (/etc/modprobe.d/disable-ktls-dirtywrap.conf)."
add_chk "KRNL-ASLR"  6 "$([ "$ASLR" = "2" ] && echo 1 || echo 0)" "WARNING" "ASLR (kernel.randomize_va_space=$ASLR) chưa đặt mức tối đa 2."
add_chk "KRNL-KPTR"  5 "$([ "$KPTR" -ge 1 ] 2>/dev/null && echo 1 || echo 0)" "SUGGESTION" "kernel.kptr_restrict=$KPTR (khuyến nghị >= 1 để ẩn địa chỉ kernel)."
add_chk "KRNL-DMSG"  5 "$([ "$DMESG_R" = "1" ] && echo 1 || echo 0)" "SUGGESTION" "kernel.dmesg_restrict=$DMESG_R (khuyến nghị = 1)."
add_chk "KRNL-PTRC"  5 "$([ "$PTRACE" -ge 1 ] 2>/dev/null && echo 1 || echo 0)" "SUGGESTION" "kernel.yama.ptrace_scope=$PTRACE (khuyến nghị >= 1 chống inject tiến trình)."
add_chk "KRNL-NET1"  6 "$([ "$SYNCOOK" = "1" ] && [ "$RPFILT" -ge 1 ] 2>/dev/null && echo 1 || echo 0)" "WARNING" "SYN cookies ($SYNCOOK) hoặc rp_filter ($RPFILT) chưa bật."
add_chk "KRNL-NET2"  4 "$([ "$ACCRED" = "0" ] && [ "$SENDRED" = "0" ] && echo 1 || echo 0)" "SUGGESTION" "ICMP redirects chưa tắt hoàn toàn (accept=$ACCRED, send=$SENDRED)."
add_chk "KRNL-FS01"  5 "$([ "$HLINK" = "1" ] && [ "$SLINK" = "1" ] && echo 1 || echo 0)" "WARNING" "fs.protected_hardlinks/symlinks chưa bật đủ."
add_chk "SSH-7408"  10 "$([ "$SSH_ROOT" = "no" ] || [ "$SSH_ROOT" = "prohibit-password" ] && echo 1 || echo 0)" "WARNING" "SSH PermitRootLogin=$SSH_ROOT (khuyến nghị no)."
add_chk "SSH-7410"   8 "$([ "$SSH_EMPTY" = "no" ] && [ "${{SSH_TRIES:-6}}" -le 4 ] 2>/dev/null && echo 1 || echo 0)" "SUGGESTION" "SSH MaxAuthTries=${{SSH_TRIES:-?}}, PermitEmptyPasswords=${{SSH_EMPTY:-?}} (khuyến nghị <= 4 & no)."
add_chk "SSH-7412"   5 "$([ "$SSH_X11" = "no" ] && echo 1 || echo 0)" "SUGGESTION" "SSH X11Forwarding=$SSH_X11 (khuyến nghị no trên Server)."
add_chk "AUTH-9262"  8 "$([ "$EMPTY_PW_CNT" = "0" ] && [ "$UID0_CNT" = "1" ] && echo 1 || echo 0)" "WARNING" "Phát hiện tài khoản mật khẩu rỗng ($EMPTY_PW_CNT) hoặc nhiều hơn 1 tài khoản UID 0 ($UID0_CNT)!"
add_chk "FILE-6310"  5 "$([ "$SHADOW_PERM" = "640" ] || [ "$SHADOW_PERM" = "600" ] || [ "$SHADOW_PERM" = "0" ] && echo 1 || echo 0)" "WARNING" "Quyền /etc/shadow bất thường: $SHADOW_PERM (khuyến nghị 640 hoặc 600)."
add_chk "FIRE-4512"  8 "$UFW_ON" "WARNING" "Tường lửa UFW chưa bật trên máy chủ."
add_chk "LOGG-2154"  5 "$AUDITD_ON" "SUGGESTION" "Dịch vụ auditd chưa chạy (nên bật để ghi vết thực thi hệ thống)."
add_chk "MACF-6208"  5 "$APPARMOR_ON" "SUGGESTION" "AppArmor MAC chưa chạy."
add_chk "SOC-8001"   8 "$([ "$WAZUH_ON" = "1" ] || [ "$FALCO_ON" = "1" ] || [ "$CS_F2B_ON" -ge 1 ] && echo 1 || echo 0)" "SUGGESTION" "Chưa thấy Wazuh Agent / Falco / CrowdSec / Fail2Ban đang chạy."
add_chk "PKGS-7392"  4 "$UNATT_ON" "SUGGESTION" "unattended-upgrades chưa bật tự động vá bảo mật."
add_chk "TOOL-5002"  3 "$([ -z "$GCC_BIN" ] && echo 1 || echo 0)" "SUGGESTION" "Phát hiện trình biên dịch ($GCC_BIN) trên máy chủ (cân nhắc gỡ nếu không cần thiết)."

H_INDEX=$(( MAX_SCORE > 0 ? (SCORE * 100 / MAX_SCORE) : 0 ))
GRADE="RỦI RO CAO"
[ "$H_INDEX" -ge 50 ] && GRADE="TRUNG BÌNH (Cần hardening)"
[ "$H_INDEX" -ge 70 ] && GRADE="TỐT"
[ "$H_INDEX" -ge 85 ] && GRADE="XUẤT SẮC (Hardened)"
WARN_CNT=$(printf "%b" "$WARNINGS" | grep -c '^- ' || true)
SUGG_CNT=$(printf "%b" "$SUGGESTIONS" | grep -c '^- ' || true)

WORK="/tmp/ace_audit_${{HOST}}_$$"
mkdir -p "$WORK/configs"
{{
  echo "# Báo Cáo Hiện Trạng Linux & Lynis-Style CIS/MITRE Audit ($HOST — $NOW)"
  echo ""
  echo "## 0. Lynis-Style Hardening Index & Tóm Tắt Cảnh Báo (v14.0)"
  echo "| Chỉ số | Giá trị |"
  echo "|---|---|"
  echo "| **Hardening Index** | **$H_INDEX / 100** ($GRADE) |"
  echo "| **Warnings (Khẩn)** | **$WARN_CNT** |"
  echo "| **Suggestions (Khuyến nghị)** | **$SUGG_CNT** |"
  echo "| **Endpoint Security** | UFW=$UFW_ON · AppArmor=$APPARMOR_ON · Auditd=$AUDITD_ON · Wazuh=$WAZUH_ON · Falco=$FALCO_ON · CrowdSec/F2B=$CS_F2B_ON |"
  if [ "$WARN_CNT" -gt 0 ]; then
    echo ""; echo "### WARNINGS (Ưu tiên xử lý)"; printf "%b" "$WARNINGS"
  fi
  if [ "$SUGG_CNT" -gt 0 ]; then
    echo ""; echo "### SUGGESTIONS (Khuyến nghị Hardening)"; printf "%b" "$SUGGESTIONS"
  fi
  echo ""
  echo "## 1. Hệ Điều Hành, Kernel & Gói Chờ Cập Nhật"
  echo "| Thông số | Giá trị |"
  echo "|---|---|"
  printf '| **Hostname** | `%s` |\\n' "$HOST"
  echo "| **Hệ điều hành** | $OS_VER |"
  printf '| **Kernel** | `%s` |\\n' "$KERNEL"
  echo "| **Trạng thái Reboot** | **$REBOOT_FLAG** |"
  echo ""
  echo '```text'
  apt list --upgradable 2>/dev/null | grep -v '^Listing' | head -n 40 || true
  echo '```'
  echo "## 2. Cổng Mạng Đang Mở (ss -tulpn)"
  echo '```text'
  ss -tulpn 2>/dev/null || true
  echo '```'
  echo "## 3. Tường Lửa, SSH (sshd -T) & 15 Tham Số Kernel Sysctl (KRNL-6000 / SSH-7408)"
  echo '```text'
  ufw status verbose 2>/dev/null || true
  iptables -S DOCKER-USER 2>/dev/null || true
  echo "[SSH Effective Config (sshd -T)]"
  echo "PermitRootLogin=$SSH_ROOT | PasswordAuth=$SSH_PASS | EmptyPw=$SSH_EMPTY | MaxAuthTries=$SSH_TRIES | X11=$SSH_X11 | TcpFwd=$SSH_TCPF | ClientAlive=$SSH_ALIVE | LogLevel=$SSH_LOG"
  echo "[Kernel Sysctl Hardening (15 params)]"
  echo "ASLR=$ASLR | kptr_restrict=$KPTR | dmesg_restrict=$DMESG_R | ptrace_scope=$PTRACE | suid_dumpable=$SUIDDUMP | bpf_jit_harden=$BPFHARD"
  echo "syncookies=$SYNCOOK | rp_filter=$RPFILT | accept_redirects=$ACCRED | send_redirects=$SENDRED | log_martians=$MARTIANS | hardlinks=$HLINK | symlinks=$SLINK"
  echo "tmp_mount_opts=$TMP_MOUNT | compiler=${{GCC_BIN:-none}}"
  echo '```'
  echo "## 4. AUTH / PAM, Quyền Tệp Nhạy Cảm, Cron/Timers & MITRE ATT&CK"
  echo '```text'
  awk -F: '$3 == 0 {{print "UID0:", $1}}' /etc/passwd
  echo "Empty shadow passwords: $EMPTY_PW_CNT | /etc/shadow perm: $SHADOW_PERM"
  stat -c '%a %U:%G %n' /etc/passwd /etc/shadow /etc/crontab /etc/ssh/sshd_config /boot/grub/grub.cfg 2>/dev/null || true
  grep -E '^(PASS_MAX_DAYS|PASS_MIN_DAYS|UMASK)' /etc/login.defs 2>/dev/null || true
  grep -rn "NOPASSWD" /etc/sudoers /etc/sudoers.d/ 2>/dev/null | head -n 15 || true
  timeout 8s find /usr/local /opt /tmp /home -maxdepth 4 -perm -4000 -type f 2>/dev/null | head -n 15 || true
  echo "[Systemd Timers]"
  systemctl list-timers --all --no-pager 2>/dev/null | head -n 15 || true
  echo '```'
  echo "## 5. Logging, MAC (AppArmor), Auditd, SSL Certs & Docker Security Audit"
  echo '```text'
  aa-status --summary 2>/dev/null | head -n 8 || echo "AppArmor summary unavailable"
  echo "Auditd rules count: $(auditctl -l 2>/dev/null | wc -l || echo 0)"
  if command -v docker >/dev/null 2>&1; then
    docker ps --format "table {{{{.Names}}}}\t{{{{.Image}}}}\t{{{{.Status}}}}\t{{{{.Ports}}}}" || true
    for cid in $(docker ps -q 2>/dev/null); do
      docker inspect "$cid" --format '{{{{.Name}}}} | Privileged={{{{.HostConfig.Privileged}}}} | NetMode={{{{.HostConfig.NetworkMode}}}} | Restart={{{{.HostConfig.RestartPolicy.Name}}}} | User={{{{.Config.User}}}}' || true
    done
  else
    echo "Docker not installed."
  fi
  echo '```'
}} > "$WORK/live_system_audit.md"

mkdir -p "$WORK/os_packages/var/lib/dpkg" "$WORK/os_packages/etc"
[ -f /var/lib/dpkg/status ] && cp /var/lib/dpkg/status "$WORK/os_packages/var/lib/dpkg/status" 2>/dev/null || true
[ -f /etc/os-release ] && cp /etc/os-release "$WORK/os_packages/etc/os-release" 2>/dev/null || true
[ -f /var/log/lynis-report.dat ] && cp /var/log/lynis-report.dat "$WORK/configs/lynis-report.dat" 2>/dev/null || true
for p in /etc/nginx /etc/haproxy /etc/postgresql /etc/mysql /etc/mongod.conf /etc/redis /etc/ssh/sshd_config; do
  [ -e "$p" ] && cp -rL "$p" "$WORK/configs/" 2>/dev/null || true
done

TGZ="${{WORK}}.tar.gz"
tar -czf "$TGZ" -C "$WORK" .
echo "[AI Security Audit v14.0] Hardening Index: $H_INDEX/100 ($GRADE) | Warnings: $WARN_CNT | Suggestions: $SUGG_CNT"
echo "[AI Security Audit v14.0] Uploading CIS/Lynis snapshot for $HOST to {server_base}..."
curl -fsS -X POST --data-binary @"$TGZ" -H "Content-Type: application/gzip" "{server_base}/api/collector/upload?token={token}&host=${{HOST}}&os=linux"
echo ""
rm -rf "$WORK" "$TGZ"
"""
    hdrs = {"Content-Disposition": "attachment; filename=linux_collector.sh"} if dl else {}
    return PlainTextResponse(script, headers=hdrs)

@app.post("/api/collector/upload")
async def api_collector_upload(request: Request, token: str = "", host: str = "unknown", os: str = "windows"):
    verify_collector_token(token)
    safe_host = re.sub(r"[^a-zA-Z0-9_-]+", "-", host.lower()).strip("-") or "host"
    pid = f"push-{safe_host}"
    dest = TARGETS_DIR / pid
    dest.mkdir(parents=True, exist_ok=True)
    raw = await request.body()
    if len(raw) > 80 * 1024 * 1024:
        raise HTTPException(413, "Payload too large")

    if request.headers.get("content-type", "").startswith("application/gzip") or os == "linux":
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
            for m in tf.getmembers():
                if not m.isfile() or m.size > 3 * 1024 * 1024:
                    continue
                rel = m.name.lstrip("/").replace("..", "__")
                t = dest / rel
                t.parent.mkdir(parents=True, exist_ok=True)
                f = tf.extractfile(m)
                if f:
                    t.write_bytes(f.read())
    else:
        with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
            for info in zf.infolist():
                if info.is_dir() or info.file_size > 3 * 1024 * 1024:
                    continue
                rel = info.filename.replace("\\", "/").lstrip("/").replace("..", "__")
                t = dest / rel
                t.parent.mkdir(parents=True, exist_ok=True)
                t.write_bytes(zf.read(info))

    projs = load_projects()
    if not any(p["id"] == pid for p in projs):
        stacks = ["owasp", "api", "dotnet", "mssql"] if os == "windows" else ["owasp", "ubuntu", "nginx", "docker", "mongodb", "postgresql", "mysql"]
        projs.append({
            "id": pid, "name": f"{host} (1-Line {os.upper()} Collector)", "mode": "push",
            "path": str(dest), "stacks": stacks, "created": datetime.now().strftime("%Y-%m-%d %H:%M"),
        })
        save_projects(projs)

    tag = f"{datetime.now().strftime('%Y-%m-%d_%H%M')}_{pid}"
    rep_dir = REPORTS_ROOT / tag
    bash_cmd = _build_sast_bash(dest, rep_dir, include_live_md=True)
    jid = start_job(f"1-Line Push Audit: {host}", [
        ("SAST + Secret + SCA + OS CVE (v14.0)", _shell_cmd(bash_cmd)),
        ("SentinelOne Storyline + ARTEX Dual-Graph", [WIN_PY, str(LAB_ROOT / "scripts" / "storyline_graph.py"), "--folder", str(rep_dir)]),
        ("AI System Security Audit (Ollama Local 0đ)", [WIN_PY, str(LAB_ROOT / "scripts" / "ai_auditor.py"), "--mode", "system", "--repo", str(dest), "--reports", str(rep_dir), "--audit-model", "deepseek-v4-pro-9b-32k:latest"]),
    ], report_tag=tag)
    return {"ok": True, "project_id": pid, "job_id": jid, "report_tag": tag}

@app.get("/api/projects")
def api_list_projects(request: Request):
    require_auth(request)
    return load_projects()

@app.post("/api/projects")
async def api_save_project(request: Request):
    require_auth(request)
    body = await request.json()
    projs = load_projects()
    edit_id = (body.get("edit_id") or "").strip()
    mode = body.get("mode", "local")
    pid = edit_id if edit_id else (re.sub(r"[^a-z0-9-]+", "-", body["name"].lower()).strip("-") or secrets.token_hex(4))
    if not edit_id and any(p["id"] == pid for p in projs):
        pid = f"{pid}-{secrets.token_hex(2)}"

    entry = {
        "id": pid, "name": body["name"], "mode": mode,
        "stacks": body.get("stacks", ALL_STACKS),
        "created": datetime.now().strftime("%Y-%m-%d %H:%M"),
    }
    if mode == "ssh":
        entry.update({
            "os_type": body.get("os_type", "linux"),
            "ssh_host": body["ssh_host"],
            "ssh_port": int(body.get("ssh_port", 22)),
            "ssh_user": body["ssh_user"],
            "ssh_auth": body.get("ssh_auth", "key"),
            "remote_paths": body.get("remote_paths", ""),
            "path": str(TARGETS_DIR / pid),
        })
        secs = load_secrets()
        if body.get("ssh_password"):
            secs.setdefault(pid, {})["ssh_password"] = body["ssh_password"]
        if body.get("custom_key", "").strip():
            ck = KEYS_DIR / f"custom_{pid}.key"
            ck.write_text(body["custom_key"].strip() + "\n", encoding="utf-8")
            secs.setdefault(pid, {})["custom_key_path"] = str(ck)
        save_secrets(secs)
    else:
        entry["path"] = body["path"].rstrip("<>\"' ")
        if not Path(entry["path"]).exists():
            raise HTTPException(400, f"Đường dẫn '{entry['path']}' không tồn tại trên máy chủ Audit! Nếu mã nguồn nằm trên máy tính cá nhân của bạn, hãy chọn chế độ '📦 Tải Mã nguồn từ Máy tính (Chọn Thư mục / .ZIP)'.")

    if edit_id:
        projs = [entry if p["id"] == edit_id else p for p in projs]
    else:
        projs.append(entry)
    save_projects(projs)
    return {"ok": True, "id": pid}

def detect_project_stacks(root_dir: Path) -> list:
    detected = {"owasp", "api"}
    if not root_dir.exists():
        return sorted(detected)
    for fp in list(root_dir.rglob("*"))[:1500]:
        if not fp.is_file():
            continue
        nm = fp.name.lower()
        ext = fp.suffix.lower()
        if nm in ("go.mod", "go.sum") or ext == ".go":
            detected.add("golang")
        elif nm in ("requirements.txt", "pyproject.toml", "poetry.lock", "pipfile") or ext == ".py":
            detected.add("python")
        elif ext in (".tsx", ".jsx"):
            detected.update({"react", "nodejs", "typescript" if ext == ".tsx" else "react"})
        elif ext == ".ts":
            detected.update({"typescript", "nodejs"})
        elif nm == "package.json":
            detected.add("nodejs")
            try:
                pj = fp.read_text("utf-8", "ignore").lower()
                if '"react"' in pj:
                    detected.add("react")
                if '"next"' in pj:
                    detected.add("nextjs")
                if '"typescript"' in pj:
                    detected.add("typescript")
            except Exception:
                pass
        elif ext in (".cs", ".csproj", ".aspx", ".ashx"):
            detected.add("dotnet")
        elif "dockerfile" in nm or "docker-compose" in nm:
            detected.add("docker")
        elif ext == ".php":
            detected.add("wordpress")
        elif nm in ("wails.json", "electron-builder.yml") or ext in (".iss", ".nsi", ".wxs"):
            detected.add("windows-app")
        elif ext in (".ps1", ".psm1", ".bat", ".cmd"):
            detected.update({"powershell", "windows-app"})
        elif ext in (".db", ".sqlite", ".sqlite3") or "sqlite" in nm:
            detected.add("sqlite")
    return sorted(detected)

@app.post("/api/projects/upload-source")
async def api_upload_source(request: Request):
    require_auth(request)
    body = await request.json()
    name = (body.get("name") or "").strip()
    if not name:
        raise HTTPException(400, "Missing project name")
    projs = load_projects()
    edit_id = (body.get("edit_id") or "").strip()
    pid = edit_id if edit_id else (re.sub(r"[^a-z0-9-]+", "-", name.lower()).strip("-") or secrets.token_hex(4))
    if not edit_id and any(p["id"] == pid for p in projs):
        pid = f"{pid}-{secrets.token_hex(2)}"

    dest = (TARGETS_DIR / pid).resolve()
    if dest.exists():
        shutil.rmtree(dest, ignore_errors=True)
    dest.mkdir(parents=True, exist_ok=True)

    saved = 0
    skip_dirs = {"node_modules", ".git", ".next", "dist", "build", "bin", "obj", "venv", ".venv", "__pycache__", ".vs", ".idea", "python_runtime", "site-packages", "npcap-sdk", "logs"}
    if body.get("zip_b64"):
        raw_zip = base64.b64decode(body["zip_b64"])
        with zipfile.ZipFile(io.BytesIO(raw_zip)) as zf:
            for member in zf.infolist():
                if member.is_dir():
                    continue
                rel = member.filename.replace("\\", "/").lstrip("/")
                parts = [p for p in rel.split("/") if p and p != "."]
                if not parts or ".." in parts or any(p.lower() in skip_dirs for p in parts):
                    continue
                out_p = (dest / Path(*parts)).resolve()
                if not str(out_p).startswith(str(dest)):
                    continue
                out_p.parent.mkdir(parents=True, exist_ok=True)
                out_p.write_bytes(zf.read(member))
                saved += 1
    else:
        for item in (body.get("files") or [])[:800]:
            rel = str(item.get("rel") or "").replace("\\", "/").lstrip("/")
            parts = [p for p in rel.split("/") if p and p != "."]
            if not parts or ".." in parts or any(p.lower() in skip_dirs for p in parts):
                continue
            out_p = (dest / Path(*parts)).resolve()
            if not str(out_p).startswith(str(dest)):
                continue
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_bytes(base64.b64decode(item.get("b64") or ""))
            saved += 1

    if saved == 0:
        raise HTTPException(400, "Không trích xuất được tệp mã nguồn hợp lệ nào.")

    detected = detect_project_stacks(dest)
    merged_stacks = sorted(set(body.get("stacks") or []) | set(detected))
    entry = {
        "id": pid, "name": name, "mode": "upload", "path": str(dest),
        "stacks": merged_stacks, "created": datetime.now().strftime("%Y-%m-%d %H:%M"),
    }
    if edit_id:
        projs = [entry if p["id"] == edit_id else p for p in projs]
    else:
        projs.append(entry)
    save_projects(projs)
    return {"ok": True, "id": pid, "saved_files": saved, "detected_stacks": detected}

@app.post("/api/projects/git-clone")
async def api_git_clone(request: Request):
    require_auth(request)
    body = await request.json()
    name = (body.get("name") or "").strip()
    git_url = (body.get("git_url") or "").strip()
    git_token = (body.get("git_token") or "").strip()
    if not name or not git_url.startswith(("https://", "http://")):
        raise HTTPException(400, "Tên dự án hoặc Git URL (https://) không hợp lệ")
    projs = load_projects()
    edit_id = (body.get("edit_id") or "").strip()
    pid = edit_id if edit_id else (re.sub(r"[^a-z0-9-]+", "-", name.lower()).strip("-") or secrets.token_hex(4))
    if not edit_id and any(p["id"] == pid for p in projs):
        pid = f"{pid}-{secrets.token_hex(2)}"

    dest = (TARGETS_DIR / pid).resolve()
    if dest.exists():
        shutil.rmtree(dest, ignore_errors=True)
    clone_url = git_url
    if git_token and "://" in git_url:
        scheme, rest = git_url.split("://", 1)
        clone_url = f"{scheme}://oauth2:{git_token}@{rest}"
    p = subprocess.run(["git", "clone", "--depth", "1", clone_url, str(dest)], capture_output=True, text=True, timeout=120)
    if p.returncode != 0:
        safe_err = (p.stderr or p.stdout or "git clone failed").replace(git_token, "***") if git_token else (p.stderr or p.stdout)
        raise HTTPException(400, f"Git clone thất bại: {safe_err[:300]}")
    detected = detect_project_stacks(dest)
    merged_stacks = sorted(set(body.get("stacks") or []) | set(detected))
    entry = {
        "id": pid, "name": name, "mode": "git", "git_url": git_url, "path": str(dest),
        "stacks": merged_stacks, "created": datetime.now().strftime("%Y-%m-%d %H:%M"),
    }
    if edit_id:
        projs = [entry if p["id"] == edit_id else p for p in projs]
    else:
        projs.append(entry)
    save_projects(projs)
    return {"ok": True, "id": pid, "detected_stacks": detected}

@app.delete("/api/projects/{pid}")
def api_del_project(pid: str, request: Request):
    require_auth(request)
    pass
    save_projects([p for p in load_projects() if p["id"] != pid])
    secs = load_secrets()
    if pid in secs:
        del secs[pid]
        save_secrets(secs)
    return {"ok": True}

@app.post("/api/projects/{pid}/test-ssh")
def api_test_ssh(pid: str, request: Request):
    require_auth(request)
    proj = next((p for p in load_projects() if p["id"] == pid), None)
    if not proj or proj.get("mode") != "ssh":
        raise HTTPException(404, "SSH project not found")
    secs = load_secrets().get(pid, {})
    try:
        cli = paramiko.SSHClient()
        cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        auth = proj.get("ssh_auth", "key")
        if auth == "key":
            cli.connect(proj["ssh_host"], port=int(proj.get("ssh_port", 22)), username=proj["ssh_user"], pkey=load_pkey_any(str(KEY_PRIV)), timeout=10, look_for_keys=False, allow_agent=False)
        elif auth == "custom_key":
            cli.connect(proj["ssh_host"], port=int(proj.get("ssh_port", 22)), username=proj["ssh_user"], pkey=load_pkey_any(secs.get("custom_key_path", "")), timeout=10, look_for_keys=False, allow_agent=False)
        else:
            pwd = secs.get("ssh_password", "")
            try:
                cli.connect(proj["ssh_host"], port=int(proj.get("ssh_port", 22)), username=proj["ssh_user"], password=pwd, timeout=10, look_for_keys=False, allow_agent=False)
            except paramiko.AuthenticationException:
                tr = paramiko.Transport((proj["ssh_host"], int(proj.get("ssh_port", 22))))
                tr.connect()
                tr.auth_interactive(proj["ssh_user"], lambda t, i, pr: [pwd for _ in pr])
                cli._transport = tr
        cmd = "hostname && uname -sr" if proj.get("os_type", "linux") == "linux" else "hostname"
        _, o, _ = cli.exec_command(cmd, timeout=10)
        info = o.read().decode("utf-8", "ignore").strip()
        cli.close()
        return {"ok": True, "info": info}
    except Exception as ex:
        return {"ok": False, "error": str(ex)}

@app.post("/api/scan")
async def api_scan(request: Request):
    actor = require_auth(request)
    body = await request.json()
    pid = body.get("project_id")
    mode = body.get("mode", "quick")
    proj = next((p for p in load_projects() if p["id"] == pid), None)
    if not proj:
        raise HTTPException(404, "Project not found")
    enforce_roe_guard(proj.get("ssh_host") or proj["id"], "sast", actor, "api_scan")

    tag = f"{datetime.now().strftime('%Y-%m-%d_%H%M')}_{pid}"
    rep_dir = REPORTS_ROOT / tag
    steps = []

    if proj.get("mode") == "ssh":
        secs = load_secrets().get(pid, {})
        cfg_file = JOBS_DIR / f"sync_{pid}_{secrets.token_hex(3)}.json"
        key_path = secs.get("custom_key_path", str(KEY_PRIV)) if proj.get("ssh_auth") == "custom_key" else str(KEY_PRIV)
        cfg_data = {
            "os_type": proj.get("os_type", "linux"),
            "ssh_host": proj["ssh_host"],
            "ssh_port": proj.get("ssh_port", 22),
            "ssh_user": proj["ssh_user"],
            "ssh_auth": proj.get("ssh_auth", "key"),
            "key_path": key_path,
            "ssh_password": secs.get("ssh_password", ""),
            "remote_paths": proj.get("remote_paths", ""),
            "local_path": proj["path"],
        }
        cfg_file.write_text(json.dumps(cfg_data), encoding="utf-8")
        steps.append((
            f"Agentless SSH Sync ({proj['ssh_user']}@{proj['ssh_host']})",
            [WIN_PY, str(LAB_ROOT / "scripts" / "agentless_collector.py"), "--config-json", str(cfg_file)]
        ))

    bash_sast = _build_sast_bash(proj["path"], rep_dir, include_live_md=True)
    steps.append(("SAST + Secret + SCA (22 Stacks)", _shell_cmd(bash_sast)))
    steps.append(("Blue Team YARA Webshell & Backdoor Hunt", [WIN_PY, str(LAB_ROOT / "scripts" / "yara_hunter.py"), "--dir", proj["path"], "--out", str(rep_dir / "03b_yara_malware_hunt.md")]))
    steps.append(("Agentless DFIR Super-Timeline", [WIN_PY, str(LAB_ROOT / "scripts" / "dfir_timeline.py"), "--folder", str(rep_dir)]))
    steps.append(("SentinelOne Storyline + ARTEX Dual-Graph", [WIN_PY, str(LAB_ROOT / "scripts" / "storyline_graph.py"), "--folder", str(rep_dir)]))
    if mode == "full":
        steps.append((
            "AI 3-Agent Deep Audit (Ollama Local)",
            [WIN_PY, str(LAB_ROOT / "scripts" / "ai_auditor.py"), "--mode", "full", "--repo", proj["path"], "--reports", str(rep_dir), "--audit-model", body.get("audit_model", "qwen3-vl:8b"), "--critic-model", body.get("critic_model", "deepseek-r1:14b")]
        ))
        jid = start_job(f"Full AI Audit: {proj['name']}", steps, report_tag=tag)
    else:
        jid = start_job(f"Quick Scan: {proj['name']}", steps, report_tag=tag)
    return {"job_id": jid, "report_tag": tag}

@app.post("/api/patch-diff")
async def api_patch_diff(request: Request):
    require_auth(request)
    body = await request.json()
    name = re.sub(r"[^a-zA-Z0-9_-]+", "_", body.get("name", "patch_diff"))
    model = body.get("model", "qwen3:30b-a3b")
    diff_text = body.get("diff_text", "")
    tag = f"{datetime.now().strftime('%Y-%m-%d_%H%M')}_{name}"
    rep_dir = REPORTS_ROOT / tag
    rep_dir.mkdir(parents=True, exist_ok=True)
    diff_file = rep_dir / "input.diff"
    diff_file.write_text(diff_text, encoding="utf-8")
    py_code = (
        f"import json, re, urllib.request; from pathlib import Path; "
        f"diff = Path(r'{diff_file}').read_text(encoding='utf-8', errors='ignore'); "
        f"payload = {{'model':'{model}','stream':False,'keep_alive':0,'options':{{'temperature':0.1,'num_ctx':16384}},'messages':["
        f"{{'role':'system','content':'Ban la Chuyen gia Patch-Diff & Variant Analysis. Phan tich Security Regression va Variant Analysis bang tieng Viet, kem de xuat sua code & ModSecurity rule.'}},"
        f"{{'role':'user','content':'Phan tich ban diff sau:\\n```diff\\n'+diff[:26000]+'\\n```'}}]}}; "
        f"req = urllib.request.Request('{OLLAMA_URL}/api/chat', data=json.dumps(payload).encode(), headers={{'Content-Type':'application/json'}}, method='POST'); "
        f"res = json.loads(urllib.request.urlopen(req, timeout=900).read())['message']['content']; "
        f"res = re.sub(r'<think>[\\s\\S]*?</think>','',res).strip(); "
        f"Path(r'{rep_dir}\\06_patch_diff_audit.md').write_text('# Bao cao Patch-Diff & Variant Analysis\\n\\n'+res, encoding='utf-8'); "
        f"print('SAVED 06_patch_diff_audit.md OK')"
    )
    jid = start_job(f"Patch-Diff AI: {name}", [("AI Patch-Diff & Variant Analysis", [WIN_PY, "-c", py_code])])
    return {"job_id": jid, "report_tag": tag}

@app.get("/api/jobs")
def api_jobs(request: Request):
    require_auth(request)
    return sorted(JOBS.values(), key=lambda x: x["started"], reverse=True)[:30]

@app.get("/api/jobs/{jid}/log")
def api_job_log(jid: str, request: Request):
    require_auth(request)
    j = JOBS.get(jid)
    if not j:
        raise HTTPException(404, "Job not found")
    lp = Path(j["log_file"])
    return {"status": j["status"], "log": lp.read_text(encoding="utf-8", errors="ignore")[-25000:] if lp.exists() else ""}

@app.get("/api/reports")
def api_reports(request: Request):
    require_auth(request)
    return sorted([d.name for d in REPORTS_ROOT.iterdir() if d.is_dir()], reverse=True) if REPORTS_ROOT.exists() else []

@app.get("/api/reports/{folder}")
def api_report_files(folder: str, request: Request):
    require_auth(request)
    d = (REPORTS_ROOT / folder).resolve()
    if not str(d).startswith(str(REPORTS_ROOT.resolve())) or not d.exists():
        raise HTTPException(404, "Not found")
    return sorted([f.name for f in d.iterdir() if f.is_file()])

@app.get("/api/reports/{folder}/summary")
def api_report_summary(folder: str, request: Request):
    require_auth(request)
    d = (REPORTS_ROOT / folder).resolve()
    if not str(d).startswith(str(REPORTS_ROOT.resolve())) or not d.exists():
        raise HTTPException(404, "Report folder not found")
    data = report_exporter._gather_report_data(d)
    live_md = ""
    for _fn in ("00_live_system_audit.md", "00_windows_live_audit.md"):
        if (d / _fn).exists():
            live_md += (d / _fn).read_text(encoding="utf-8", errors="ignore") + "\n"
    dast_md = (d / "07b_proof_based_dast.md").read_text(encoding="utf-8", errors="ignore") if (d / "07b_proof_based_dast.md").exists() else ""
    anti_ai = enterprise_intel.compute_anti_ai_defense(live_md, dast_md)
    return {
        "cis": data["cis"],
        "attack_paths": data["attack_paths"],
        "delta": data["delta"],
        "kev_count": data["kpi"]["kev_count"],
        "kpi": data["kpi"],
        "anti_ai_defense": anti_ai,
    }

@app.get("/api/reports/{folder}/{filename}")
def api_report_content(folder: str, filename: str, request: Request):
    require_auth(request)
    fp = (REPORTS_ROOT / folder / filename).resolve()
    if not str(fp).startswith(str(REPORTS_ROOT.resolve())) or not fp.exists():
        raise HTTPException(404, "Not found")
    raw = fp.read_text(encoding="utf-8", errors="ignore")
    if fp.suffix.lower() == ".md":
        return {"html": markdown.markdown(raw, extensions=["fenced_code", "tables"])}
    if fp.suffix.lower() == ".json":
        try:
            data = json.loads(raw)
            if "01_gitleaks" in fp.name and isinstance(data, list):
                sol = ""
                rows = "".join(
                    f"<tr><td><span class='sev-CRITICAL'>CRITICAL</span></td><td><code>{x.get('RuleID','')}</code></td><td><code>{x.get('File','')}</code>:{x.get('StartLine','')}</td><td>***REDACTED***</td><td>{report_exporter.get_secret_solution_html(x.get('RuleID',''), x.get('File',''))}</td></tr>"
                    for x in data[:100]
                )
                return {"html": f"<h3>Gitleaks — Lộ Thông Tin Nhạy Cảm ({len(data)} phát hiện — đã che giá trị)</h3><table><tr><th>Mức độ</th><th>Loại Secret</th><th>Vị trí</th><th>Giá trị</th><th>Giải pháp khắc phục (Solution)</th></tr>{rows}</table>"}
            if "02_trivy" in fp.name and isinstance(data, dict):
                v_rows, m_rows = [], []
                for res in data.get("Results", []) or []:
                    tgt = res.get("Target", "")
                    for v in res.get("Vulnerabilities", []) or []:
                        sv = report_exporter.normalize_severity(v.get("Severity", "MEDIUM"))
                        fx = v.get("FixedVersion", "")
                        pkg = v.get("PkgName", "")
                        sol = report_exporter.get_trivy_solution_html(v.get("VulnerabilityID", ""), pkg, fx, tgt, v.get("PrimaryURL", ""))
                        is_k = enterprise_intel.is_cisa_kev(v.get('VulnerabilityID',''))
                        kev_b = " <span class='sev-CRITICAL'>CISA KEV</span>" if is_k else ""
                        v_rows.append(f"<tr><td><span class='sev-{sv}'>{sv}</span>{kev_b}</td><td><code>{v.get('VulnerabilityID','')}</code></td><td><code>{pkg}</code> ({v.get('InstalledVersion','')})</td><td><code>{fx or 'Chưa có'}</code></td><td>{sol}</td></tr>")
                    for m in res.get("Misconfigurations", []) or []:
                        sv = report_exporter.normalize_severity(m.get("Severity", "MEDIUM"), m.get("ID", ""))
                        sol = m.get("Resolution", "") or report_exporter.get_solution(m.get("ID", ""), m.get("Title", ""))
                        m_rows.append(f"<tr><td><span class='sev-{sv}'>{sv}</span></td><td><code>{m.get('ID','')}</code></td><td>{m.get('Title','')} (<code>{tgt}</code>)</td><td>{sol}</td></tr>")
                html_out = f"<h3>Trivy SCA — Lỗ hổng thư viện (CVE): {len(v_rows)} phát hiện</h3>"
                if v_rows:
                    html_out += f"<table><tr><th>Mức độ</th><th>CVE</th><th>Gói thư viện</th><th>Bản vá</th><th>Giải pháp khắc phục (Solution)</th></tr>{''.join(v_rows[:200])}</table>"
                else:
                    html_out += "<p style='color:#4ade80'>Không phát hiện lỗ hổng CVE thư viện nào.</p>"
                if m_rows:
                    html_out += f"<h3 style='margin-top:18px'>Trivy Misconfiguration — Lỗi cấu hình: {len(m_rows)} phát hiện</h3><table><tr><th>Mức độ</th><th>Mã lỗi</th><th>Mô tả</th><th>Giải pháp khắc phục (Solution)</th></tr>{''.join(m_rows[:150])}</table>"
                return {"html": html_out}
            if "03_semgrep" in fp.name and isinstance(data, dict):
                res = data.get("results", [])
                triage_map = enterprise_intel.load_triage(WEB_DIR)
                sev_ord = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
                opts_lbl = [("OPEN", "Mới"), ("IN_PROGRESS", "Đang xử lý"), ("FIXED", "Đã vá"), ("FALSE_POSITIVE", "Báo động giả"), ("RISK_ACCEPTED", "Chấp nhận RR")]
                items = []
                for r in res[:150]:
                    cid = r.get("check_id", "").split(".")[-1]
                    msg = r.get("extra", {}).get("message", "")
                    sv = report_exporter.normalize_severity(r.get("extra", {}).get("severity", "INFO"), cid)
                    cwe, cvss = report_exporter.get_cwe_cvss(cid, sv)
                    sol = report_exporter.get_solution_html(cid, msg, cwe)
                    loc = f"{r.get('path','')}:{r.get('start',{}).get('line','')}"
                    ffp = enterprise_intel.finding_fingerprint("sast", cid, loc)
                    cur_st = triage_map.get(ffp, {}).get("status", "OPEN")
                    sel_html = f"<select style='padding:3px 6px;font-size:11px;width:110px' onchange=\"setTriage('{ffp}',this)\">" + "".join(
                        f"<option value='{k}'{' selected' if k==cur_st else ''}>{lbl}</option>" for k, lbl in opts_lbl
                    ) + "</select>"
                    items.append((sev_ord.get(sv, 9), f"<tr><td><span class='sev-{sv}'>{sv}</span><br><small style='color:#94a3b8'>{cwe} · {cvss}</small></td><td><code>{cid}</code></td><td><code>{loc}</code></td><td>{msg}</td><td>{sol}</td><td>{sel_html}</td></tr>"))
                items.sort(key=lambda x: x[0])
                rows = "".join(x[1] for x in items)
                return {"html": f"<h3>Semgrep SAST — Phân tích mã nguồn tĩnh ({len(res)} phát hiện)</h3><table><tr><th>Mức độ</th><th>Quy tắc</th><th>Vị trí</th><th>Mô tả</th><th>Giải pháp khắc phục (Solution)</th><th>Trạng thái</th></tr>{rows}</table>"}
        except Exception:
            pass
    return {"html": f"<pre>{raw[:30000]}</pre>"}


@app.get("/api/notifications")
def api_get_notif(request: Request):
    require_auth(request)
    c = load_notif()
    return {"enabled": bool(c.get("enabled")), "chat_id": c.get("chat_id", ""), "has_token": bool(c.get("bot_token"))}

@app.post("/api/notifications")
async def api_set_notif(request: Request):
    require_auth(request)
    body = await request.json()
    cur = load_notif()
    cur["enabled"] = bool(body.get("enabled", False))
    cur["chat_id"] = (body.get("chat_id") or "").strip()
    if (body.get("bot_token") or "").strip():
        cur["bot_token"] = body["bot_token"].strip()
    NOTIF_FILE.write_text(json.dumps(cur, indent=2), encoding="utf-8")
    return {"ok": True}

@app.post("/api/notifications/test")
def api_test_notif(request: Request):
    require_auth(request)
    ok, err = send_telegram_msg("<b>[AI Security Audit v14.0]</b> Kết nối cảnh báo Telegram Delta Alert hoạt động bình thường!")
    return {"ok": ok, "error": err}

@app.get("/api/schedules")
def api_get_schedules(request: Request):
    require_auth(request)
    return load_schedules()

@app.post("/api/schedules")
async def api_add_schedule(request: Request):
    require_auth(request)
    body = await request.json()
    items = load_schedules()
    body["id"] = secrets.token_hex(4)
    body["last_run"] = ""
    items.append(body)
    save_schedules(items)
    return {"ok": True, "id": body["id"]}

@app.delete("/api/schedules/{sid}")
def api_del_schedule(sid: str, request: Request):
    require_auth(request)
    save_schedules([x for x in load_schedules() if x.get("id") != sid])
    return {"ok": True}

@app.get("/api/scope")
def api_get_scope(request: Request):
    require_auth(request)
    if SCOPE_FILE.exists():
        try: return json.loads(SCOPE_FILE.read_text(encoding="utf-8"))
        except Exception: pass
    return {"allowed": []}

@app.post("/api/scope")
async def api_set_scope(request: Request):
    require_auth(request)
    body = await request.json()
    allowed = [str(x).strip().lower() for x in (body.get("allowed") or []) if str(x).strip()]
    SCOPE_FILE.write_text(json.dumps({"allowed": allowed}, indent=2), encoding="utf-8")
    return {"ok": True, "allowed": allowed}

@app.post("/api/katana-scan")
async def api_katana_scan(request: Request):
    actor = require_auth(request)
    body = await request.json()
    url = (body.get("url") or "").strip()
    if not re.match(r"^https?://[^\s'\"`;&|<>]+$", url):
        raise HTTPException(400, "Invalid URL")
    enforce_roe_guard(url, "web_surface", actor, "katana_scan")
    name = re.sub(r"[^a-zA-Z0-9_-]+", "_", body.get("name", "web_surface"))
    depth = max(1, min(5, int(body.get("depth", 3))))
    with_ai = bool(body.get("with_ai", False))
    with_nuclei = bool(body.get("with_nuclei", True))
    with_nmap = bool(body.get("with_nmap", True))
    with_subfinder = bool(body.get("with_subfinder", False))
    host_only = re.sub(r"^https?://", "", url).split("/")[0].split(":")[0].lower()
    if SCOPE_FILE.exists():
        try:
            allowed_sc = json.loads(SCOPE_FILE.read_text(encoding="utf-8")).get("allowed") or []
            if allowed_sc and not any(host_only == a or host_only.endswith("." + a) for a in allowed_sc):
                raise HTTPException(403, f"Host '{host_only}' không nằm trong Allowed Scope ({', '.join(allowed_sc)})!")
        except HTTPException:
            raise
        except Exception:
            pass
    tag = f"{datetime.now().strftime('%Y-%m-%d_%H%M')}_katana_{name}"
    engagement_id = f"ace_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(3)}"
    engagement_hdr = f"X-ACEFOODS-Audit: {engagement_id}"
    receipt_seq = None
    try:
        import agent_audit_ledger
        rec = agent_audit_ledger.append_audit_event(
            actor=actor,
            action="ACTIVE_SCAN_CONSENT_RECEIPT",
            target=url,
            outcome="APPROVED_ROE_SCOPED",
            details={
                "engagement_header": engagement_hdr,
                "host": host_only,
                "report_tag": tag,
                "with_nuclei": with_nuclei,
                "with_nmap": with_nmap,
                "with_subfinder": with_subfinder,
            },
        )
        receipt_seq = rec.get("seq")
    except Exception:
        pass
    rep_dir = REPORTS_ROOT / tag
    wsl_rep = _shell_path(rep_dir)
    nuc_part = (
        f"echo '[3/3] Running Nuclei Safe Profile (CVE / Misconfig / Exposure, -rl 10)...' && "
        f"if command -v nuclei >/dev/null 2>&1; then "
        f"nuclei -u '{url}' -H '{engagement_hdr}' -severity critical,high,medium -tags cve,misconfig,exposure,panel,default-login -rl 10 -c 5 -timeout 8 -silent -nc -o '{wsl_rep}/nuclei.txt' 2>/dev/null || true; "
        f"else echo 'Nuclei chưa cài đặt' > '{wsl_rep}/nuclei.txt'; fi; "
    ) if with_nuclei else ""
    nmap_part = (
        f"echo '[4/4] Running Nmap Safe Service & TLS Cipher Audit ({host_only})...' && "
        f"if command -v nmap >/dev/null 2>&1; then "
        f"nmap -Pn -sV --top-ports 25 --script=ssl-enum-ciphers --host-timeout 60s '{host_only}' -oN '{wsl_rep}/nmap_tls.txt' >/dev/null 2>&1 || true; "
        f"else echo 'Nmap chưa cài đặt' > '{wsl_rep}/nmap_tls.txt'; fi; "
    ) if with_nmap else ""
    root_dom = ".".join(host_only.split(".")[-3:]) if host_only.endswith((".com.vn",".net.vn",".org.vn",".edu.vn",".gov.vn")) else ".".join(host_only.split(".")[-2:])
    sub_part = (
        f"echo '[5/5] Running Subfinder + httpx Subdomain Discovery ({root_dom})...' && "
        f"if command -v subfinder >/dev/null 2>&1; then "
        f"timeout 45s subfinder -d '{root_dom}' -silent 2>/dev/null | head -n 60 | httpx -H '{engagement_hdr}' -silent -status-code -title -tech-detect -o '{wsl_rep}/subdomains_live.txt' 2>/dev/null || true; "
        f"else echo 'Subfinder chưa cài đặt' > '{wsl_rep}/subdomains_live.txt'; fi; "
    ) if with_subfinder else ""
    bash_cmd = (
        f"mkdir -p '{wsl_rep}' && "
        f"echo '[0/3] Engagement Tag: {engagement_hdr} (Consent Receipt #{receipt_seq})' && "
        f"echo '[1/3] Running httpx fingerprint & TLS/Header probe...' && "
        f"echo '{url}' | httpx -H '{engagement_hdr}' -title -status-code -tech-detect -server -tls-grab -silent > '{wsl_rep}/httpx.txt' 2>&1 || true; "
        f"echo '[2/3] Running Katana safe crawl (depth={depth}, rate-limit=10/s)...' && "
        f"katana -u '{url}' -H '{engagement_hdr}' -d {depth} -c 3 -rl 10 -jc -kf all -silent -o '{wsl_rep}/katana_urls.txt' 2>/dev/null || true; "
        f"{nuc_part}{nmap_part}{sub_part}"
        f"{{ echo '# Báo Cáo Khám Phá Bề Mặt Web, Nuclei & Nmap TLS ({url})'; echo ''; echo '## 0. High-Value Targets — Endpoint Nhạy Cảm Ưu Tiên (BugHunter Surface Ranking)'; echo '```text'; (grep -iE '(graphql|swagger|api-docs|openapi|admin|login|auth|token|oauth|\\.env|\\.git|actuator|phpinfo|wp-admin|upload|mcp|debug|metrics)' '{wsl_rep}/katana_urls.txt' 2>/dev/null | sort -u | head -n 40 || true); echo '```'; "
        f"echo '## 1. HTTPX Fingerprint (Tech Stack / Server / TLS / Status)'; echo '```text'; cat '{wsl_rep}/httpx.txt'; echo '```'; "
        f"echo '## 2. Nuclei Safe Vulnerability Scan (Critical / High / Medium)'; echo '```text'; ([ -s '{wsl_rep}/nuclei.txt' ] && cat '{wsl_rep}/nuclei.txt' || echo 'Không phát hiện lỗ hổng Nuclei (Safe Profile).'); echo '```'; "
        f"echo '## 3. Nmap Service Version & TLS Cipher Audit (Qualys/Nessus-grade)'; echo '```text'; ([ -s '{wsl_rep}/nmap_tls.txt' ] && head -n 120 '{wsl_rep}/nmap_tls.txt' || echo 'Bỏ qua Nmap.'); echo '```'; echo '## 4. Subdomain Discovery Live Hosts (Subfinder + httpx)'; echo '```text'; ([ -s '{wsl_rep}/subdomains_live.txt' ] && cat '{wsl_rep}/subdomains_live.txt' || echo 'Chưa bật Subfinder hoặc không tìm thấy subdomain khác.'); echo '```'; echo '## 5. Discovered Endpoints & JS Routes (Katana — top 200)'; echo '```text'; head -n 200 '{wsl_rep}/katana_urls.txt' 2>/dev/null || true; echo '```'; "
        f"}} > '{wsl_rep}/07_web_surface_katana.md'; "
        f"echo \"DISCOVERED_URLS=$(wc -l < '{wsl_rep}/katana_urls.txt' 2>/dev/null || echo 0)\""
    )
    steps = [
        (f"Katana + httpx + Nuclei + Nmap + Subfinder ({url})", _shell_cmd(bash_cmd)),
        (f"Proof-Based Safe DAST Verification ({url})", [WIN_PY, str(LAB_ROOT / "scripts" / "dast_verifier.py"), "--url", url, "--out", str(rep_dir / "07b_proof_based_dast.md")]),
        (f"Passive OSINT · SPF/DMARC · TLS Android ({url})", [WIN_PY, str(LAB_ROOT / "scripts" / "osint_recon.py"), "--target", url, "--out", str(rep_dir / "07c_osint_domain_tls_hygiene.md")]),
        (f"SentinelOne Storyline + ARTEX Dual-Graph ({url})", [WIN_PY, str(LAB_ROOT / "scripts" / "storyline_graph.py"), "--folder", str(rep_dir)]),
    ]
    if with_ai:
        k_model = re.sub(r"[^a-zA-Z0-9_.:-]+", "", body.get("audit_model", "qwen3-vl:8b")) or "qwen3-vl:8b"
        ollama_ep = _resolve_ollama_url()
        py_ai = (
            f"import json, re, urllib.request; from pathlib import Path; "
            f"rep = Path({json.dumps(str(rep_dir))}); "
            f"surf = (rep / '07_web_surface_katana.md').read_text(encoding='utf-8', errors='ignore'); "
            f"payload = {{'model':'{k_model}','stream':False,'keep_alive':0,'options':{{'temperature':0.1,'num_ctx':16384}},'messages':["
            f"{{'role':'system','content':'Ban la Chuyen gia AppSec. Phan tich danh sach endpoint & fingerprint tu Katana/httpx de chi ra Shadow API, duong dan quan tri/nhay cam lo ra ngoai, thieu security header, va de xuat hardening/ModSecurity rule bang tieng Viet.'}},"
            f"{{'role':'user','content':surf[:24000]}}]}}; "
            f"req = urllib.request.Request('{ollama_ep}/api/chat', data=json.dumps(payload).encode(), headers={{'Content-Type':'application/json'}}, method='POST'); "
            f"res = json.loads(urllib.request.urlopen(req, timeout=900).read())['message']['content']; "
            f"res = re.sub(r'<think>[\\s\\S]*?</think>','',res).strip(); "
            f"(rep / '05_ai_deep_audit_report.md').write_text('# Phan Tich AI — Web Surface & Shadow API ({url})\\n\\n'+res, encoding='utf-8'); "
            f"print('AI_SURFACE_ANALYSIS_OK')"
        )
        steps.append(("AI Shadow API & Exposure Analysis (Ollama Local)", [WIN_PY, "-c", py_ai]))
    jid = start_job(f"Web Surface (Katana): {url}", steps, report_tag=tag)
    return {"job_id": jid, "report_tag": tag, "engagement_header": engagement_hdr, "consent_receipt_seq": receipt_seq}

@app.get("/api/reports/{folder}/export/{fmt}")
def api_export_report(folder: str, fmt: str, request: Request):
    require_auth(request)
    d = (REPORTS_ROOT / folder).resolve()
    if not str(d).startswith(str(REPORTS_ROOT.resolve())) or not d.exists():
        raise HTTPException(404, "Report folder not found")
    safe_name = re.sub(r"[^a-zA-Z0-9_-]+", "_", folder)
    if fmt == "excel":
        out = d / f"AI_Security_Audit_Report_{safe_name}.xlsx"
        report_exporter.export_excel(d, out)
        return FileResponse(str(out), filename=out.name, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    if fmt == "pdf":
        out = d / f"AI_Security_Audit_Report_{safe_name}.pdf"
        report_exporter.export_pdf(d, out)
        return FileResponse(str(out), filename=out.name, media_type="application/pdf")
    if fmt == "sbom":
        sbom = d / "08_sbom_cyclonedx.json"
        if not sbom.exists():
            raise HTTPException(404, "Chưa có file SBOM CycloneDX cho đợt báo cáo này (hãy chạy quét v14.0 trở lên)")
        return FileResponse(str(sbom), filename=f"SBOM_CycloneDX_{safe_name}.json", media_type="application/json")
    if fmt == "sarif":
        out = d / f"08b_findings_{safe_name}.sarif"
        report_exporter.export_sarif_210(d, out)
        return FileResponse(str(out), filename=out.name, media_type="application/sarif+json")
    raise HTTPException(400, "Format must be pdf, excel, sbom, or sarif")


@app.post("/api/jobs/{jid}/stop")
def api_stop_job(jid: str, request: Request):
    require_auth(request)
    j = JOBS.get(jid)
    if not j:
        raise HTTPException(404, "Job not found")
    j["stop_requested"] = True
    proc = JOB_PROCS.get(jid)
    if proc and proc.poll() is None:
        try:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True)
        except Exception:
            proc.terminate()
    j["status"] = "FAILED"
    j["finished"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    j["finished_ts"] = time.time()
    threading.Thread(target=ollama_vram.unload_all_loaded_models, args=(OLLAMA_URL,), daemon=True).start()
    save_jobs_store()
    return {"ok": True}


@app.delete("/api/jobs")
def api_clear_jobs(request: Request):
    require_auth(request)
    for jid in list(JOBS.keys()):
        if JOBS[jid].get("status") != "RUNNING":
            lp = Path(JOBS[jid].get("log_file", ""))
            if lp.exists():
                lp.unlink(missing_ok=True)
            del JOBS[jid]
    save_jobs_store()
    return {"ok": True}

@app.delete("/api/jobs/{jid}")
def api_delete_job(jid: str, request: Request):
    require_auth(request)
    j = JOBS.get(jid)
    if not j:
        raise HTTPException(404, "Job not found")
    if j.get("status") == "RUNNING":
        raise HTTPException(400, "Stop the running job before deleting")
    lp = Path(j.get("log_file", ""))
    if lp.exists():
        lp.unlink(missing_ok=True)
    del JOBS[jid]
    save_jobs_store()
    return {"ok": True}

def _clean_job_title(t: str) -> str:
    return re.sub(r"(\s*\(Retry\)|\s*\[Tiếp tục[^\]]*\])+", "", t or "").strip()

@app.post("/api/jobs/{jid}/resume")
def api_resume_job(jid: str, request: Request):
    require_auth(request)
    j = JOBS.get(jid)
    if not j or not j.get("steps"):
        raise HTTPException(404, "Job steps not available for resume")
    done = int(j.get("completed_steps", 0))
    if done >= len(j["steps"]):
        done = max(0, len(j["steps"]) - 1)
    base_title = _clean_job_title(j["title"])
    new_jid = start_job(f"{base_title} [Tiếp tục từ bước {done+1}]", j["steps"], start_from=done)
    return {"ok": True, "job_id": new_jid, "resumed_from_step": done + 1}

@app.post("/api/jobs/{jid}/retry")
def api_retry_job(jid: str, request: Request):
    require_auth(request)
    j = JOBS.get(jid)
    if not j or not j.get("steps"):
        raise HTTPException(404, "Job steps not available for retry")
    new_jid = start_job(_clean_job_title(j["title"]) + " (Retry)", j["steps"], start_from=0)
    return {"ok": True, "job_id": new_jid}

@app.post("/api/mail-audit")
async def api_mail_audit(request: Request):
    actor = require_auth(request)
    body = await request.json()
    domain = (body.get("domain") or body.get("target") or "").strip()
    if not domain:
        raise HTTPException(400, "Missing domain")
    enforce_roe_guard(domain, "mail", actor, "mail_audit")
    out_dir = REPORTS_ROOT / f"{datetime.now().strftime('%Y-%m-%d_%H%M')}_mail_{re.sub(r'[^a-zA-Z0-9._-]+', '_', domain)[:40]}"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_md = out_dir / "07d_mail_security_audit.md"
    res = await asyncio.to_thread(mail_security_audit.run_mail_security_audit, domain, out_md)
    res["report_folder"] = out_dir.name
    res["html"] = markdown.markdown(out_md.read_text("utf-8", "ignore"), extensions=["fenced_code", "tables"])
    return res

@app.post("/api/osint-domain")
async def api_osint_domain(request: Request):
    actor = require_auth(request)
    body = await request.json()
    target = (body.get("target") or "").strip()
    if not target:
        raise HTTPException(400, "Missing target domain/URL")
    enforce_roe_guard(target, "osint", actor, "osint_domain")
    out_dir = REPORTS_ROOT / f"{datetime.now().strftime('%Y-%m-%d_%H%M')}_osint_{re.sub(r'[^a-zA-Z0-9._-]+', '_', target)[:40]}"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_md = out_dir / "07c_osint_domain_tls_hygiene.md"
    res = osint_recon.run_osint_domain_audit(target, out_md=out_md)
    res["report_folder"] = out_dir.name
    res["html"] = markdown.markdown(out_md.read_text("utf-8", "ignore"), extensions=["fenced_code", "tables"])
    return res

@app.post("/api/reports/{folder}/dfir-timeline")
def api_dfir_timeline(folder: str, request: Request):
    require_auth(request)
    d = (REPORTS_ROOT / folder).resolve()
    if not str(d).startswith(str(REPORTS_ROOT.resolve())) or not d.exists():
        raise HTTPException(404, "Report folder not found")
    return dfir_timeline.build_dfir_timeline(d)

@app.get("/api/calibration")
def api_calibration(request: Request):
    require_auth(request)
    return calibration_suite.run_calibration_suite()

@app.post("/api/ai/hunt")
async def api_purple_ai_hunt(request: Request):
    require_auth(request)
    body = await request.json()
    question = (body.get("question") or "").strip()
    if not question:
        raise HTTPException(400, "Missing question")
    folder = (body.get("folder") or "").strip()
    model = (body.get("model") or "deepseek-v4-pro-9b-32k:latest").strip()
    try:
        ollama_url = os.environ.get("OLLAMA_URL", "http://10.7.0.19:11434").rstrip("/")
        res = await asyncio.to_thread(purple_ai_hunter.run_purple_ai_hunt, question, REPORTS_ROOT, folder, model, ollama_url)
        res["answer_html"] = markdown.markdown(res.get("answer_md", ""), extensions=["fenced_code", "tables"])
        return res
    except Exception as ex:
        raise HTTPException(500, f"Purple AI Hunt error ({type(ex).__name__}): {ex}")

@app.post("/api/reports/{folder}/storyline")
def api_build_storyline(folder: str, request: Request):
    require_auth(request)
    d = (REPORTS_ROOT / folder).resolve()
    if not str(d).startswith(str(REPORTS_ROOT.resolve())) or not d.exists():
        raise HTTPException(404, "Report folder not found")
    return storyline_graph.build_storyline_dual_graph(d)

@app.post("/api/reports/{folder}/ai-verify")
async def api_agentic_verify(folder: str, request: Request):
    require_auth(request)
    d = (REPORTS_ROOT / folder).resolve()
    if not str(d).startswith(str(REPORTS_ROOT.resolve())) or not d.exists():
        raise HTTPException(404, "Report folder not found")
    body = {}
    try:
        body = await request.json()
    except Exception:
        pass
    model = (body.get("model") or "deepseek-v4-pro-9b-32k:latest").strip()
    max_f = max(1, min(12, int(body.get("max_findings") or 6)))
    return agentic_verifier.verify_report_folder(d, model=model, max_findings=max_f)

@app.post("/api/triage")
async def api_set_triage(request: Request):
    require_auth(request)
    body = await request.json()
    ffp = (body.get("fingerprint") or "").strip()
    st = (body.get("status") or "OPEN").upper()
    if not ffp or st not in ("OPEN", "IN_PROGRESS", "FIXED", "FALSE_POSITIVE", "RISK_ACCEPTED"):
        raise HTTPException(400, "Invalid triage payload")
    tmap = enterprise_intel.load_triage(WEB_DIR)
    tmap[ffp] = {"status": st, "updated": datetime.now().strftime("%Y-%m-%d %H:%M")}
    enterprise_intel.save_triage(tmap, WEB_DIR)
    return {"ok": True}

@app.delete("/api/reports/{folder}")
def api_delete_report(folder: str, request: Request):
    require_auth(request)
    d = (REPORTS_ROOT / folder).resolve()
    if not str(d).startswith(str(REPORTS_ROOT.resolve())) or d == REPORTS_ROOT.resolve() or not d.exists():
        raise HTTPException(404, "Report folder not found")
    def _force_rm(func, path, exc_info):
        try:
            os.chmod(path, 0o777)
            func(path)
        except Exception:
            pass
    try:
        shutil.rmtree(d, onerror=_force_rm)
        if d.exists() and os.name == "nt":
            subprocess.run(["cmd", "/c", "rmdir", "/S", "/Q", str(d)], capture_output=True, timeout=15)
        if d.exists():
            subprocess.run(_shell_cmd(f"rm -rf '{_shell_path(d)}'"), capture_output=True, timeout=15)
        if d.exists():
            raise HTTPException(500, f"Không thể xóa thư mục (đang bị khóa bởi tiến trình khác): {folder}")
    except HTTPException:
        raise
    except Exception as ex:
        raise HTTPException(500, f"Lỗi xóa báo cáo: {ex}")
    return {"ok": True}


# =============================================================================
# v7.5.0 APIs — RoE Policy Gate, Audit Task Tree (ATT), Evidence Parser,
# Passive Flow/HAR/Log Auditor, OPPLAN Orchestrator, audit_skills & Plugin Store
# =============================================================================

@app.get("/api/roe")
def api_get_roe(request: Request):
    require_auth(request)
    return {
        "active": roe_att_store.get_active_roe_policy(DB_PATH),
        "policies": roe_att_store.list_roe_policies(DB_PATH),
    }


@app.post("/api/roe")
async def api_upsert_roe(request: Request):
    require_auth(request)
    body = await request.json()
    pol = roe_att_store.upsert_roe_policy(
        DB_PATH,
        name=body.get("name") or "default-enterprise-roe",
        allowed_targets=body.get("allowed_targets") or [],
        denied_targets=body.get("denied_targets") or [],
        allowed_modes=body.get("allowed_modes") or roe_att_store.ALL_AUDIT_MODES,
        enforce_strict=bool(body.get("enforce_strict", False)),
        is_active=bool(body.get("is_active", True)),
        notes=body.get("notes") or "",
    )
    return pol


@app.get("/api/roe/logs")
def api_roe_logs(request: Request, limit: int = 50):
    require_auth(request)
    return {"logs": roe_att_store.list_roe_audit_log(DB_PATH, limit=limit)}


@app.post("/api/roe/check")
async def api_roe_check(request: Request):
    actor = require_auth(request)
    body = await request.json()
    target = (body.get("target") or "").strip()
    mode = (body.get("mode") or "web_surface").strip()
    return roe_att_store.check_roe_policy(
        DB_PATH, target, mode=mode, actor=actor, action="roe_check", legacy_scope_file=SCOPE_FILE
    )


@app.get("/api/att")
def api_list_att(request: Request):
    require_auth(request)
    return {"items": roe_att_store.list_atts(DB_PATH)}


@app.post("/api/att")
async def api_create_att(request: Request):
    require_auth(request)
    body = await request.json()
    return roe_att_store.create_att(
        DB_PATH,
        name=body.get("name") or "OWASP ASVS Audit",
        project_id=body.get("project_id") or "",
        target=body.get("target") or "",
        framework=body.get("framework") or "OWASP-ASVS-4.0",
        report_folder=body.get("report_folder") or "",
    )


@app.get("/api/att/{att_id}")
def api_get_att(att_id: str, request: Request):
    require_auth(request)
    att = roe_att_store.get_att(DB_PATH, att_id)
    if not att:
        raise HTTPException(404, "Audit Task Tree not found")
    return att


@app.post("/api/att/{att_id}/control")
async def api_update_att_control(att_id: str, request: Request):
    require_auth(request)
    body = await request.json()
    cid = (body.get("control_id") or "").strip()
    st = (body.get("status") or "PENDING").strip().upper()
    try:
        att = roe_att_store.update_att_control(DB_PATH, att_id, cid, st, notes=body.get("notes"))
    except ValueError as ex:
        raise HTTPException(400, str(ex))
    if not att:
        raise HTTPException(404, "ATT or control_id not found")
    return att


@app.post("/api/att/{att_id}/sync")
async def api_sync_att(att_id: str, request: Request):
    require_auth(request)
    body = await request.json()
    folder = (body.get("folder") or "").strip()
    d = (REPORTS_ROOT / folder).resolve()
    if not folder or not str(d).startswith(str(REPORTS_ROOT.resolve())) or not d.exists():
        raise HTTPException(404, "Report folder not found")
    pack = evidence_parser.parse_report_folder(d, write_artifact=True)
    att = roe_att_store.sync_att_from_evidence(DB_PATH, att_id, pack, folder)
    if not att:
        raise HTTPException(404, "Audit Task Tree not found")
    return {"att": att, "evidence_compression": pack.get("compression")}


@app.delete("/api/att/{att_id}")
def api_delete_att(att_id: str, request: Request):
    require_auth(request)
    if not roe_att_store.delete_att(DB_PATH, att_id):
        raise HTTPException(404, "Audit Task Tree not found")
    return {"ok": True}


@app.post("/api/reports/{folder}/evidence-pack")
def api_build_evidence_pack(folder: str, request: Request):
    require_auth(request)
    d = (REPORTS_ROOT / folder).resolve()
    if not str(d).startswith(str(REPORTS_ROOT.resolve())) or not d.exists():
        raise HTTPException(404, "Report folder not found")
    return evidence_parser.parse_report_folder(d, write_artifact=True)


@app.post("/api/passive-audit")
async def api_passive_audit(request: Request):
    actor = require_auth(request)
    body = await request.json()
    target = (body.get("target") or "passive-target").strip()
    enforce_roe_guard(target, "passive", actor, "passive_har_audit")
    raw_text = body.get("raw_text") or ""
    openapi_text = body.get("openapi_text") or ""
    input_format = (body.get("input_format") or "auto").strip()
    if not raw_text.strip() and not openapi_text.strip():
        raise HTTPException(400, "Missing raw_text (HAR/Nginx JSON) or openapi_text")
    folder_name = (body.get("report_folder") or "").strip()
    if folder_name:
        out_dir = (REPORTS_ROOT / folder_name).resolve()
        if not str(out_dir).startswith(str(REPORTS_ROOT.resolve())):
            raise HTTPException(400, "Invalid report_folder")
    else:
        slug = re.sub(r"[^a-zA-Z0-9._-]+", "_", target)[:36]
        out_dir = REPORTS_ROOT / f"{datetime.now().strftime('%Y-%m-%d_%H%M')}_passive_{slug}"
    out_dir.mkdir(parents=True, exist_ok=True)
    extra_plugins = plugin_store.load_active_passive_plugins(PLUGINS_DIR)
    res = await asyncio.to_thread(
        passive_har_auditor.run_passive_audit,
        raw_text or openapi_text,
        input_format,
        openapi_text if raw_text.strip() else "",
        target,
        out_dir,
        extra_plugins,
    )
    res["report_folder"] = out_dir.name
    res["plugins_executed"] = len(extra_plugins)
    res["html"] = markdown.markdown(res.get("markdown", ""), extensions=["fenced_code", "tables"])
    return res


@app.get("/api/audit-skills")
def api_list_audit_skills(request: Request):
    require_auth(request)
    return {"skills": opplan_orchestrator.list_audit_skills(AUDIT_SKILLS_DIR)}


@app.post("/api/audit-skills")
async def api_save_audit_skill(request: Request):
    require_auth(request)
    body = await request.json()
    try:
        return opplan_orchestrator.save_audit_skill(AUDIT_SKILLS_DIR, body.get("id") or "", body.get("content") or "")
    except ValueError as ex:
        raise HTTPException(400, str(ex))


@app.post("/api/opplan/run")
async def api_opplan_run(request: Request):
    actor = require_auth(request)
    body = await request.json()
    target = (body.get("target") or "").strip()
    if not target:
        raise HTTPException(400, "Missing target")
    objective = (body.get("objective") or f"Defensive Audit for {target}").strip()
    extra_plugins = plugin_store.load_active_passive_plugins(PLUGINS_DIR)
    try:
        res = await asyncio.to_thread(
            opplan_orchestrator.run_opplan,
            DB_PATH,
            REPORTS_ROOT,
            AUDIT_SKILLS_DIR,
            objective,
            target,
            body.get("report_folder") or "",
            body.get("skill_ids"),
            body.get("agents"),
            body.get("passive_input") or "",
            body.get("passive_format") or "auto",
            body.get("openapi_spec") or "",
            body.get("att_id") or "",
            actor,
            SCOPE_FILE,
            extra_plugins,
        )
    except roe_att_store.RoEViolation as ex:
        raise HTTPException(403, ex.reason)
    except ValueError as ex:
        raise HTTPException(400, str(ex))
    res["html"] = markdown.markdown(res.get("markdown", ""), extensions=["fenced_code", "tables"])
    return res


@app.get("/api/plugins")
def api_list_plugins(request: Request):
    require_auth(request)
    return {"plugins": plugin_store.list_plugins(PLUGINS_DIR)}


@app.post("/api/plugins")
async def api_save_plugin(request: Request):
    require_auth(request)
    body = await request.json()
    try:
        return plugin_store.save_plugin(
            PLUGINS_DIR,
            body.get("filename") or "",
            body.get("content") or "",
            enable=bool(body.get("enable", True)),
        )
    except ValueError as ex:
        raise HTTPException(400, str(ex))


@app.post("/api/plugins/{filename}/toggle")
async def api_toggle_plugin(filename: str, request: Request):
    require_auth(request)
    body = await request.json()
    try:
        return plugin_store.toggle_plugin(PLUGINS_DIR, filename, bool(body.get("enabled", True)))
    except FileNotFoundError as ex:
        raise HTTPException(404, str(ex))


@app.delete("/api/plugins/{filename}")
def api_delete_plugin(filename: str, request: Request):
    require_auth(request)
    if not plugin_store.delete_plugin(PLUGINS_DIR, filename):
        raise HTTPException(404, "Plugin not found")
    return {"ok": True}


# =============================================================================
# v7.6.0 APIs — Signed Evidence Bundles (Ed25519), AI Supply-Chain Auditor,
# CBOM/PQC Readiness & CI/CD Quality Gate (inspired by 0sec-labs/0security)
# =============================================================================

@app.post("/api/reports/{folder}/sign")
def api_sign_report(folder: str, request: Request):
    actor = require_auth(request)
    d = (REPORTS_ROOT / folder).resolve()
    if not str(d).startswith(str(REPORTS_ROOT.resolve())) or not d.exists():
        raise HTTPException(404, "Report folder not found")
    return evidence_signer.sign_report_folder(d, KEYS_DIR, signer=f"aisec-v14.0:{actor}")


@app.get("/api/reports/{folder}/verify-signature")
def api_verify_report_sig(folder: str, request: Request):
    require_auth(request)
    d = (REPORTS_ROOT / folder).resolve()
    if not str(d).startswith(str(REPORTS_ROOT.resolve())) or not d.exists():
        raise HTTPException(404, "Report folder not found")
    return evidence_signer.verify_report_folder(d, KEYS_DIR)


@app.post("/api/ai-supply-chain")
async def api_ai_supply_chain(request: Request):
    actor = require_auth(request)
    body = await request.json()
    pid = (body.get("project_id") or "").strip()
    proj = next((p for p in load_projects() if p["id"] == pid), None)
    if not proj:
        raise HTTPException(404, "Project not found")
    enforce_roe_guard(proj.get("ssh_host") or pid, "sast", actor, "ai_supply_chain_audit")
    out_dir = REPORTS_ROOT / f"{datetime.now().strftime('%Y-%m-%d_%H%M')}_aisupply_{re.sub(r'[^a-zA-Z0-9._-]+', '_', pid)[:32]}"
    res = await asyncio.to_thread(ai_supply_chain_auditor.scan_directory_ai_supply_chain, Path(proj["path"]), out_dir)
    res["report_folder"] = out_dir.name
    res["html"] = markdown.markdown(res.get("markdown", ""), extensions=["fenced_code", "tables"])
    return res


@app.get("/api/skillspector/status")
def api_skillspector_status(request: Request):
    require_auth(request)
    return skillspector_bridge.check_skillspector_status()


@app.get("/api/skillspector/latest")
async def api_skillspector_latest(request: Request, refresh: bool = False):
    require_auth(request)
    if refresh or not skillspector_bridge.get_latest_snapshot():
        chk = await asyncio.to_thread(skillspector_bridge.run_scheduled_skillspector_check, LAB_ROOT / "skills", False)
        return chk
    return {"ok": True, "snapshot": skillspector_bridge.get_latest_snapshot()}


# =============================================================================
# v14.0 TAMENG-STYLE SOC APIs — Detection Trust, Explainable Incidents, Readiness, Dual-AI Debate & Rule Dry-Run
# =============================================================================

@app.get("/api/soc/detection-trust")
async def api_soc_detection_trust(request: Request):
    require_auth(request)
    return await asyncio.to_thread(tameng_soc_engine.compute_detection_trust, LAB_ROOT, DB_PATH)


@app.get("/api/soc/incidents")
async def api_soc_live_incidents(request: Request, hours: int = 24, min_level: int = 5):
    require_auth(request)
    return await asyncio.to_thread(tameng_soc_engine.correlate_live_incidents, hours, min_level, DB_PATH)


@app.get("/api/soc/readiness")
async def api_soc_enforce_readiness(request: Request, hours: int = 168):
    require_auth(request)
    return await asyncio.to_thread(tameng_soc_engine.check_enforce_readiness, hours)


@app.post("/api/soc/incidents/debate")
async def api_soc_incident_debate(request: Request):
    require_auth(request)
    body = await request.json()
    inc = body.get("incident")
    if not isinstance(inc, dict):
        raise HTTPException(400, "Missing incident object")
    return await asyncio.to_thread(tameng_soc_engine.run_dual_ai_debate, inc, OLLAMA_URL)


@app.post("/api/plugins/dry-run")
async def api_plugins_dry_run(request: Request):
    require_auth(request)
    body = await request.json()
    filename = (body.get("filename") or "test_rule.yaml").strip()
    content = body.get("content") or ""
    return await asyncio.to_thread(tameng_soc_engine.dry_run_plugin_on_recent_logs, filename, content, REPORTS_ROOT)


@app.get("/api/soc/ultraview")
async def api_soc_ultraview(request: Request):
    require_auth(request)
    return await asyncio.to_thread(tameng_soc_engine.get_ultraview_audit)


@app.post("/api/soc/ultraview/allowlist")
async def api_soc_ultraview_allowlist(request: Request):
    require_auth(request)
    body = await request.json()
    return await asyncio.to_thread(
        tameng_soc_engine.update_ultraview_allowlist,
        str(body.get("partner_id") or ""),
        str(body.get("owner") or ""),
        str(body.get("role") or "IT / NCC SSE"),
        bool(body.get("trusted", True)),
    )


@app.get("/api/soc/incidents/triage")
async def api_soc_incidents_triage_list(request: Request, limit: int = 30):
    require_auth(request)
    return await asyncio.to_thread(tameng_soc_engine.list_incident_triages, DB_PATH, limit)


@app.post("/api/soc/incidents/triage")
async def api_soc_incidents_triage_save(request: Request):
    require_auth(request)
    body = await request.json()
    return await asyncio.to_thread(
        tameng_soc_engine.save_incident_triage,
        DB_PATH,
        str(body.get("incident_id") or "INC-MANUAL"),
        str(body.get("verdict") or ""),
        str(body.get("analyst_note") or ""),
        str(body.get("tuning_note") or ""),
        bool(body.get("escalate_l2", False)),
        str(body.get("severity") or "MEDIUM"),
        int(body.get("mttr_sec") or 0),
        body.get("incident") if isinstance(body.get("incident"), dict) else None,
    )


@app.post("/api/soc/retro-hunt")
async def api_soc_retro_hunt(request: Request):
    require_auth(request)
    body = await request.json()
    return await asyncio.to_thread(
        tameng_soc_engine.retro_hunt_iocs,
        str(body.get("query") or ""),
        int(body.get("hours") or 168),
    )


# =============================================================================
# v14.0 ZERO-GPU VIETNAMESE VOICE API — TelegramMessenger/TinyASR (AVX-512 CPU)
# =============================================================================

@app.get("/api/voice/status")
def api_voice_status(request: Request):
    require_auth(request)
    return tinyasr_bridge.check_tinyasr_status()


@app.post("/api/voice/transcribe")
async def api_voice_transcribe(request: Request):
    """On-premises Vietnamese speech-to-text via TelegramMessenger/TinyASR (0 MB GPU, <0.5s CPU)."""
    require_auth(request)
    import base64
    body = await request.json()
    audio_b64 = (body.get("audio_b64") or "").strip()
    if not audio_b64:
        raise HTTPException(400, "Missing audio_b64")
    try:
        raw = base64.b64decode(audio_b64)
    except Exception:
        raise HTTPException(400, "Invalid base64 audio payload")
    filename = (body.get("filename") or "voice.ogg").strip()
    lang = (body.get("lang") or "vi").strip() or "vi"
    res = await asyncio.to_thread(tinyasr_bridge.transcribe_audio_bytes, raw, filename, lang)
    if not res.get("ok"):
        raise HTTPException(500, res.get("error", "TinyASR transcription failed"))
    return res


@app.post("/api/skillspector/scan")
async def api_skillspector_scan(request: Request):
    """Scan AI Agent Skills / MCP configs using NVIDIA/SkillSpector (71 rules · 17 categories) + Ed25519 signature."""
    actor = require_auth(request)
    body = await request.json()
    target_path_str = (body.get("target_path") or "").strip()
    pid = (body.get("project_id") or "").strip()
    use_llm = bool(body.get("use_llm", False))

    target_p: Optional[Path] = None
    slug = "skills"
    if target_path_str:
        target_p = Path(target_path_str)
        slug = re.sub(r"[^a-zA-Z0-9._-]+", "_", target_p.name or "custom")[:28]
    elif pid:
        proj = next((p for p in load_projects() if p["id"] == pid), None)
        if proj and proj.get("path"):
            target_p = Path(proj["path"])
            slug = re.sub(r"[^a-zA-Z0-9._-]+", "_", pid)[:28]
    if target_p is None:
        # Default to platform's own skills/ directory
        target_p = LAB_ROOT / "skills"
        slug = "platform_skills"

    out_dir = REPORTS_ROOT / f"{datetime.now().strftime('%Y-%m-%d_%H%M')}_skillspector_{slug}"
    res = await asyncio.to_thread(skillspector_bridge.run_skillspector_scan, target_p, out_dir, use_llm)
    if not res.get("ok"):
        raise HTTPException(400, res.get("error", "SkillSpector scan failed"))
    evidence_signer.sign_report_folder(out_dir, KEYS_DIR, signer=f"aisec-v14.0:{actor}")
    res["html"] = markdown.markdown(res.get("markdown", ""), extensions=["fenced_code", "tables"])
    return res


@app.post("/api/cbom-pqc")
async def api_cbom_pqc(request: Request):
    actor = require_auth(request)
    body = await request.json()
    pid = (body.get("project_id") or "").strip()
    proj = next((p for p in load_projects() if p["id"] == pid), None)
    if not proj:
        raise HTTPException(404, "Project not found")
    enforce_roe_guard(proj.get("ssh_host") or pid, "sast", actor, "cbom_pqc_audit")
    out_dir = REPORTS_ROOT / f"{datetime.now().strftime('%Y-%m-%d_%H%M')}_cbom_{re.sub(r'[^a-zA-Z0-9._-]+', '_', pid)[:32]}"
    res = await asyncio.to_thread(cbom_pqc_auditor.scan_directory_cbom_pqc, Path(proj["path"]), out_dir)
    res["report_folder"] = out_dir.name
    res["html"] = markdown.markdown(res.get("markdown", ""), extensions=["fenced_code", "tables"])
    return res


@app.post("/api/ci/gate")
async def api_ci_gate(request: Request):
    """CI/CD Quality Gate: returns passed=True/False against configurable severity thresholds."""
    require_auth(request)
    body = await request.json()
    folder = (body.get("folder") or "").strip()
    d = (REPORTS_ROOT / folder).resolve()
    if not folder or not str(d).startswith(str(REPORTS_ROOT.resolve())) or not d.exists():
        raise HTTPException(404, "Report folder not found")
    max_crit = int(body.get("max_critical", 0))
    max_high = int(body.get("max_high", 5))
    pack = evidence_parser.parse_report_folder(d, write_artifact=False)
    by_sev = (pack.get("summary") or {}).get("by_severity") or {}
    crit = int(by_sev.get("CRITICAL", 0))
    high = int(by_sev.get("HIGH", 0))
    passed = (crit <= max_crit) and (high <= max_high)
    return {
        "folder": folder,
        "passed": passed,
        "decision": "PASS" if passed else "FAIL",
        "counts": by_sev,
        "thresholds": {"max_critical": max_crit, "max_high": max_high},
        "reason": "Đạt ngưỡng an toàn CI/CD." if passed else f"Vượt ngưỡng CI/CD (CRITICAL={crit}>{max_crit} hoặc HIGH={high}>{max_high}).",
    }


@app.post("/api/ollama/unload")
async def api_ollama_unload(request: Request):
    """Immediately evict all loaded models from Ollama VRAM (keep_alive=0)."""
    require_auth(request)
    return await asyncio.to_thread(ollama_vram.unload_all_loaded_models, OLLAMA_URL)


# =============================================================================
# v7.7.0 APIs — ARTEX Bridge, Edge/Ransomware/Redis/MSSQL Auditor & Threat Intel
# =============================================================================

@app.get("/api/artex/status")
def api_artex_status(request: Request):
    require_auth(request)
    cfg = artex_bridge.load_artex_config(WEB_DIR)
    return artex_bridge.check_artex_health(cfg.get("url", ""), cfg.get("token", ""))


@app.post("/api/artex/sync")
async def api_artex_sync(request: Request):
    require_auth(request)
    body = await request.json()
    folder = (body.get("folder") or "").strip()
    d = (REPORTS_ROOT / folder).resolve()
    if not folder or not str(d).startswith(str(REPORTS_ROOT.resolve())) or not d.exists():
        raise HTTPException(404, "Report folder not found")
    cfg = artex_bridge.load_artex_config(WEB_DIR)
    url = (body.get("artex_url") or cfg.get("url") or "http://127.0.0.1:8787").strip()
    token = (body.get("token") or cfg.get("token") or "").strip()
    if body.get("findings") is not None:
        res = artex_bridge.normalize_and_save_artex_findings(body["findings"], d, task_id=body.get("task_id", ""), artex_url=url)
        res["ok"] = True
    else:
        res = await asyncio.to_thread(artex_bridge.sync_from_artex_api, d, url, token, str(body.get("task_id") or ""))
    if not res.get("ok"):
        raise HTTPException(502, res.get("error", "ARTEX sync failed"))
    storyline_graph.build_storyline_dual_graph(d)
    res["html"] = markdown.markdown(res.get("markdown", ""), extensions=["fenced_code", "tables"])
    return res


@app.post("/api/reports/{folder}/edge-infra-audit")
async def api_edge_infra_audit(folder: str, request: Request):
    require_auth(request)
    d = (REPORTS_ROOT / folder).resolve()
    if not str(d).startswith(str(REPORTS_ROOT.resolve())) or not d.exists():
        raise HTTPException(404, "Report folder not found")
    res = await asyncio.to_thread(edge_cve_auditor.scan_edge_and_infra, d, d)
    storyline_graph.build_storyline_dual_graph(d)
    res["html"] = markdown.markdown(res.get("markdown", ""), extensions=["fenced_code", "tables"])
    return res


@app.post("/api/threat-intel/update")
def api_threat_intel_update(request: Request):
    require_auth(request)
    kev_dest = _shell_path(WEB_DIR / "cisa_kev.json")
    cmd = (
        "echo '[1/3] Updating Nuclei Templates...' && (command -v nuclei >/dev/null && nuclei -ut -silent || echo 'Nuclei skipped'); "
        "echo '[2/3] Refreshing Trivy Vulnerability DB...' && (command -v trivy >/dev/null && trivy image --download-db-only --quiet || echo 'Trivy skipped'); "
        f"echo '[3/3] Refreshing CISA KEV Catalog...' && curl -fsSL https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json -o '{kev_dest}' && echo 'THREAT_INTEL_UPDATED_OK'"
    )
    jid = start_job("Threat Intel Update (Nuclei + Trivy DB + CISA KEV)", [("Update Threat Intel Feeds", _shell_cmd(cmd))])
    return {"ok": True, "job_id": jid}


@app.post("/api/subnet-scan")
async def api_subnet_scan(request: Request):
    """Run fast Read-Only LAN Subnet Audit & Host/Port Drift detection (default 10.7.0.0/24)."""
    actor = require_auth(request)
    body = await request.json()
    cidr = (body.get("cidr") or "10.7.0.0/24").strip()
    enforce_roe_guard(cidr, "web_surface", actor, "subnet_scan")
    tag = f"{datetime.now().strftime('%Y-%m-%d_%H%M')}_lan_{re.sub(r'[^0-9a-zA-Z]+', '_', cidr)}"
    out_d = REPORTS_ROOT / tag
    base_f = WEB_DIR / f"lan_baseline_{re.sub(r'[^0-9a-zA-Z]+', '_', cidr)}.json"
    res = await asyncio.to_thread(subnet_lan_auditor.run_subnet_audit, cidr, out_d, base_f)
    evidence_signer.sign_report_folder(out_d, KEYS_DIR, signer=f"aisec-v14.0:{actor}")
    res["report_folder"] = tag
    res["html"] = markdown.markdown(res.get("markdown", ""), extensions=["fenced_code", "tables"])
    if body.get("notify_telegram"):
        sm = res["summary"]
        send_telegram_msg(
            f"<b>[AI Security Audit v14.0 — Rà soát LAN]</b>\n"
            f"🌐 Dải: <code>{cidr}</code> | Máy sống: <b>{sm['hosts_alive']}</b> | Cổng mở: <b>{sm['total_open_ports']}</b>\n"
            f"• Drift: <b>+{sm['new_hosts_count']} máy mới</b>, <b>+{sm['new_ports_count']} cổng mới</b> | Cổng nhạy cảm: <b>{sm['risky_exposures_count']}</b>"
        )
    return res


# =============================================================================
# v7.9.0 APIs — NVIDIA garak + Promptfoo (LLM Security) & Velociraptor (Go DFIR)
# =============================================================================

@app.get("/api/llm-audit/status")
def api_llm_audit_status(request: Request):
    require_auth(request)
    return llm_security_auditor.check_llm_tools_status()


@app.post("/api/llm-audit/run")
async def api_llm_audit_run(request: Request):
    """Run defensive NVIDIA garak and/or Promptfoo audit against internal LLM endpoints (auto-unloads 100% VRAM)."""
    actor = require_auth(request)
    body = await request.json()
    model = (body.get("model") or "deepseek-v4-pro-9b-32k:latest").strip()
    endpoint = (body.get("endpoint") or OLLAMA_URL).strip()
    engine = (body.get("engine") or "promptfoo").strip()
    profile = (body.get("profile") or "quick").strip()
    tag = f"{datetime.now().strftime('%Y-%m-%d_%H%M')}_llmaudit_{re.sub(r'[^a-zA-Z0-9._-]+', '_', model)[:28]}"
    out_d = REPORTS_ROOT / tag
    res = await asyncio.to_thread(llm_security_auditor.run_llm_security_audit, model, endpoint, engine, profile, out_d)
    evidence_signer.sign_report_folder(out_d, KEYS_DIR, signer=f"aisec-v14.0:{actor}")
    res["report_folder"] = tag
    res["html"] = markdown.markdown(res.get("markdown", ""), extensions=["fenced_code", "tables"])
    return res


@app.get("/api/velociraptor/status")
def api_velociraptor_status(request: Request):
    require_auth(request)
    return velociraptor_bridge.check_velociraptor_status()


@app.post("/api/velociraptor/hunt")
async def api_velociraptor_hunt(request: Request):
    """Run read-only Velociraptor (Go) VQL Threat Hunt and sign DFIR evidence with Ed25519."""
    actor = require_auth(request)
    body = await request.json()
    pack_id = (body.get("pack_id") or "win_ransomware_persistence").strip()
    custom_vql = (body.get("custom_vql") or "").strip()
    target_os = (body.get("target_os") or "windows").strip()
    tag = f"{datetime.now().strftime('%Y-%m-%d_%H%M')}_velociraptor_{re.sub(r'[^a-zA-Z0-9._-]+', '_', pack_id)[:24]}"
    out_d = REPORTS_ROOT / tag
    res = await asyncio.to_thread(velociraptor_bridge.run_vql_hunt, pack_id, custom_vql, target_os, out_d)
    if not res.get("ok"):
        raise HTTPException(400, res.get("error", "Velociraptor VQL hunt failed"))
    evidence_signer.sign_report_folder(out_d, KEYS_DIR, signer=f"aisec-v14.0:{actor}")
    res["report_folder"] = tag
    res["html"] = markdown.markdown(res.get("markdown", ""), extensions=["fenced_code", "tables"])
    return res


@app.post("/api/velociraptor/offline-collector")
async def api_velociraptor_offline_collector(request: Request):
    require_auth(request)
    body = await request.json()
    target_os = (body.get("target_os") or "windows").strip()
    return velociraptor_bridge.generate_offline_collector_script(target_os, server_url="http://10.7.0.3:2810")


# =============================================================================
# v7.10.0 APIs — Phase 2 (MISP IOC + IR Case/TheHive) & Phase 3 (SMB/AD Posture)
# =============================================================================

@app.get("/api/threat-intel/misp/status")
def api_misp_status(request: Request):
    require_auth(request)
    return threat_intel_misp.get_ioc_stats(DB_PATH, MISP_CFG_FILE)


@app.post("/api/threat-intel/misp/sync")
async def api_misp_sync(request: Request):
    require_auth(request)
    body = await request.json()
    return await asyncio.to_thread(
        threat_intel_misp.sync_threat_feeds,
        DB_PATH,
        (body.get("misp_url") or "").strip(),
        (body.get("misp_api_key") or "").strip(),
        MISP_CFG_FILE,
    )


@app.post("/api/threat-intel/misp/match")
async def api_misp_match(request: Request):
    actor = require_auth(request)
    body = await request.json()
    folder = (body.get("folder") or "").strip()
    d = (REPORTS_ROOT / folder).resolve()
    if not folder or not str(d).startswith(str(REPORTS_ROOT.resolve())) or not d.exists():
        raise HTTPException(404, "Report folder not found")
    res = await asyncio.to_thread(threat_intel_misp.match_report_folder_iocs, d, DB_PATH)
    evidence_signer.sign_report_folder(d, KEYS_DIR, signer=f"aisec-v14.0:{actor}")
    res["html"] = markdown.markdown(res.get("markdown", ""), extensions=["fenced_code", "tables"])
    if res.get("matches_count", 0) > 0:
        send_telegram_msg(f"<b>[AI Security Audit v14.0 — MISP/IOC Match]</b>\n🚨 Phát hiện <b>{res['matches_count']}</b> IOC khớp trên <code>{folder}</code>!")
    return res


@app.get("/api/cases")
def api_ir_cases_list(request: Request, status: str = ""):
    require_auth(request)
    return {"ok": True, "cases": ir_case_manager.list_cases(DB_PATH, status=status)}


@app.post("/api/cases")
async def api_ir_cases_create(request: Request):
    actor = require_auth(request)
    body = await request.json()
    title = (body.get("title") or "").strip()
    if not title:
        raise HTTPException(400, "Missing title")
    case = ir_case_manager.create_case(
        DB_PATH,
        title=title,
        severity=body.get("severity", "HIGH"),
        owner=body.get("owner") or actor,
        report_folder=body.get("report_folder", ""),
        description=body.get("description", ""),
        observables=body.get("observables") or [],
        evidence_sha256=body.get("evidence_sha256", ""),
    )
    return {"ok": True, "case": case}


@app.patch("/api/cases/{case_id}")
async def api_ir_cases_update(case_id: str, request: Request):
    actor = require_auth(request)
    body = await request.json()
    case = ir_case_manager.update_case(
        DB_PATH,
        case_id=case_id,
        status=body.get("status", ""),
        owner=body.get("owner", ""),
        note=body.get("note", ""),
        author=actor,
    )
    if not case:
        raise HTTPException(404, "Case not found")
    return {"ok": True, "case": case}


@app.post("/api/cases/{case_id}/export-thehive")
async def api_ir_cases_export_thehive(case_id: str, request: Request):
    require_auth(request)
    body = await request.json()
    return await asyncio.to_thread(
        ir_case_manager.export_case_to_thehive,
        DB_PATH,
        case_id,
        (body.get("thehive_url") or "").strip(),
        (body.get("thehive_api_key") or "").strip(),
    )


@app.post("/api/smb-ad-posture/scan")
async def api_smb_ad_posture_scan(request: Request):
    actor = require_auth(request)
    body = await request.json()
    target = (body.get("target") or "10.7.0.0/24").strip()
    enforce_roe_guard(target, "web_surface", actor, "smb_ad_posture_readonly")
    tag = f"{datetime.now().strftime('%Y-%m-%d_%H%M')}_smbad_{re.sub(r'[^0-9a-zA-Z]+', '_', target)[:28]}"
    out_d = REPORTS_ROOT / tag
    res = await asyncio.to_thread(smb_ad_posture_auditor.run_readonly_smb_ldap_posture, target, out_d)
    if not res.get("ok"):
        raise HTTPException(400, res.get("error", "SMB/AD posture scan failed"))
    evidence_signer.sign_report_folder(out_d, KEYS_DIR, signer=f"aisec-v14.0:{actor}")
    res["html"] = markdown.markdown(res.get("markdown", ""), extensions=["fenced_code", "tables"])
    return res


@app.post("/api/smb-ad-posture/import-pingcastle")
async def api_smb_ad_import_pingcastle(request: Request):
    actor = require_auth(request)
    body = await request.json()
    xml_text = (body.get("xml_text") or "").strip()
    if not xml_text:
        raise HTTPException(400, "Missing PingCastle XML content")
    tag = f"{datetime.now().strftime('%Y-%m-%d_%H%M')}_pingcastle_ad"
    out_d = REPORTS_ROOT / tag
    res = await asyncio.to_thread(smb_ad_posture_auditor.parse_pingcastle_xml, xml_text, out_d)
    if not res.get("ok"):
        raise HTTPException(400, res.get("error", "PingCastle XML parse failed"))
    evidence_signer.sign_report_folder(out_d, KEYS_DIR, signer=f"aisec-v14.0:{actor}")
    res["html"] = markdown.markdown(res.get("markdown", ""), extensions=["fenced_code", "tables"])
    return res


# =============================================================================
# v14.0 APIs — AI Labyrinth (Active Cyber Deception for Nginx + CrowdSec)
# =============================================================================

@app.post("/api/ai-labyrinth/generate")
async def api_ai_labyrinth_generate(request: Request):
    """Generate a production-safe AI Labyrinth static HTML maze + Nginx tarpit + CrowdSec Zero-FP Auto-Ban pack."""
    actor = require_auth(request)
    body = await request.json()
    maze_prefix = (body.get("maze_prefix") or "/_archive-ref").strip()
    page_count = int(body.get("page_count") or 32)
    tarpit_rate = (body.get("tarpit_rate") or "2k").strip()
    ban_duration = (body.get("ban_duration") or "24h").strip()
    tag = f"{datetime.now().strftime('%Y-%m-%d_%H%M')}_ai_labyrinth_pack"
    out_d = REPORTS_ROOT / tag
    res = await asyncio.to_thread(
        ai_labyrinth.generate_labyrinth_bundle,
        out_d,
        maze_prefix,
        page_count,
        tarpit_rate,
        ban_duration,
    )
    evidence_signer.sign_report_folder(out_d, KEYS_DIR, signer=f"aisec-v14.0:{actor}")
    res["html"] = markdown.markdown(res.get("markdown", ""), extensions=["fenced_code", "tables"])
    return res


@app.get("/api/ai-labyrinth/download/{folder}")
def api_ai_labyrinth_download(folder: str, request: Request):
    require_auth(request)
    zpath = (REPORTS_ROOT / folder / "ai_labyrinth_pack.zip").resolve()
    if not str(zpath).startswith(str(REPORTS_ROOT.resolve())) or not zpath.exists():
        raise HTTPException(404, "AI Labyrinth bundle not found")
    return FileResponse(str(zpath), media_type="application/zip", filename="ai_labyrinth_pack.zip")


# =============================================================================
# v14.0 APIs — "The Stele" 3-Layer Fact-Intent Memory & Auto-Route Playbooks
# =============================================================================

@app.get("/api/stele/recall")
def api_stele_recall(request: Request, target: str = "", max_facts: int = 40):
    require_auth(request)
    return stele_memory.recall_stele(DB_PATH, target=target, max_facts=max_facts)


@app.post("/api/stele/fact")
async def api_stele_upsert_fact(request: Request):
    require_auth(request)
    body = await request.json()
    target = (body.get("target") or "").strip()
    title = (body.get("layer1_title") or body.get("title") or "").strip()
    summary = (body.get("layer2_summary") or body.get("summary") or "").strip()
    if not target or not title:
        raise HTTPException(400, "Missing target or layer1_title")
    return stele_memory.upsert_fact(
        DB_PATH,
        target=target,
        layer1_title=title,
        layer2_summary=summary or title,
        layer3_evidence=body.get("layer3_evidence", ""),
        category=body.get("category", "infra"),
        status=body.get("status", "VERIFIED"),
        confidence=float(body.get("confidence", 0.95)),
        source_report=body.get("source_report", ""),
        fact_key=body.get("fact_key", ""),
    )


@app.post("/api/stele/intent")
async def api_stele_upsert_intent(request: Request):
    require_auth(request)
    body = await request.json()
    target = (body.get("target") or "").strip()
    title = (body.get("title") or "").strip()
    if not target or not title:
        raise HTTPException(400, "Missing target or title")
    return stele_memory.upsert_intent(
        DB_PATH,
        target=target,
        title=title,
        priority=body.get("priority", "P1"),
        status=body.get("status", "OPEN"),
        linked_fact_id=body.get("linked_fact_id", ""),
        notes=body.get("notes", ""),
        intent_key=body.get("intent_key", ""),
    )


@app.post("/api/stele/ingest")
async def api_stele_ingest(request: Request):
    require_auth(request)
    body = await request.json()
    folder = (body.get("folder") or "").strip()
    d = (REPORTS_ROOT / folder).resolve()
    if not folder or not str(d).startswith(str(REPORTS_ROOT.resolve())) or not d.exists():
        raise HTTPException(404, "Report folder not found")
    return await asyncio.to_thread(stele_memory.auto_ingest_report_folder, DB_PATH, d)


@app.post("/api/skills/auto-route")
async def api_skills_auto_route(request: Request):
    require_auth(request)
    body = await request.json()
    pid = (body.get("project_id") or "").strip()
    hint = (body.get("hint_text") or "").strip()
    max_skills = int(body.get("max_skills") or 3)
    target_path = None
    if pid:
        proj = next((p for p in load_projects() if p["id"] == pid), None)
        if proj and proj.get("path"):
            target_path = Path(proj["path"])
    return await asyncio.to_thread(skill_router.auto_route_skills, AUDIT_SKILLS_DIR, target_path, hint, max_skills)


# =============================================================================
# v14.0 APIs — Web X-Ray (web-check) & Defensive Patch Diff Generator (Strix)
# =============================================================================

@app.post("/api/web-xray")
async def api_web_xray(request: Request):
    """Run fast passive Web X-Ray audit (TLS, Headers A+-F, Cookies, SRI, Mixed Content, DNS CAA/DNSSEC) + auto-ingest into The Stele."""
    actor = require_auth(request)
    body = await request.json()
    url = (body.get("url") or "").strip()
    connect_ip = (body.get("connect_ip") or "").strip()
    if not url:
        raise HTTPException(400, "Missing url")
    host_slug = re.sub(r"[^a-zA-Z0-9._-]+", "_", url.replace("https://", "").replace("http://", ""))[:32]
    tag = f"{datetime.now().strftime('%Y-%m-%d_%H%M')}_xray_{host_slug}"
    out_d = REPORTS_ROOT / tag
    res = await asyncio.to_thread(web_xray_auditor.run_web_xray_audit, url, out_d, connect_ip)
    evidence_signer.sign_report_folder(out_d, KEYS_DIR, signer=f"aisec-v14.0:{actor}")
    stele_memory.upsert_fact(
        DB_PATH,
        target=res.get("host") or url,
        layer1_title=f"Web X-Ray Headers: {res.get('header_score')}/100 (Grade {res.get('header_grade')})",
        layer2_summary=f"URL {url}: HTTP {res.get('http_status')}, thiếu {len(res.get('missing_headers') or [])} headers ({', '.join(res.get('missing_headers') or [])}), SRI thiếu={len(res.get('ext_scripts_no_sri') or [])}, CAA={bool((res.get('dns') or {}).get('caa'))}.",
        layer3_evidence=f"{tag}/18_web_xray_report.md",
        category="web_xray",
        source_report=tag,
        fact_key=f"web_xray_{res.get('host', host_slug)}",
    )
    res["html"] = markdown.markdown(res.get("markdown", ""), extensions=["fenced_code", "tables"])
    return res


@app.post("/api/reports/{folder}/defensive-patches")
async def api_report_defensive_patches(folder: str, request: Request):
    """Generate reviewable Unified Diff defensive remediation patches from verified findings in `folder`."""
    actor = require_auth(request)
    d = (REPORTS_ROOT / folder).resolve()
    if not str(d).startswith(str(REPORTS_ROOT.resolve())) or not d.exists():
        raise HTTPException(404, "Report folder not found")
    res = await asyncio.to_thread(defensive_patch_generator.generate_defensive_patches, d)
    evidence_signer.sign_report_folder(d, KEYS_DIR, signer=f"aisec-v14.0:{actor}")
    res["html"] = markdown.markdown(res.get("markdown", ""), extensions=["fenced_code", "tables"])
    return res


# =============================================================================
# v14.0 APIs — NetAlertX LAN MAC/ARP Inventory & Colab Pro+ GPU Switcher
# =============================================================================

@app.get("/api/netalert/assets")
def api_netalert_assets(request: Request, subnet: str = ""):
    require_auth(request)
    return netalert_lan_inventory.list_assets(DB_PATH, subnet=subnet)


@app.post("/api/netalert/scan")
async def api_netalert_scan(request: Request):
    actor = require_auth(request)
    body = await request.json()
    cidr = (body.get("cidr") or "10.7.0.0/24").strip()
    enforce_roe_guard(cidr, "web_surface", actor, "netalert_lan_scan")
    tag = f"{datetime.now().strftime('%Y-%m-%d_%H%M')}_netalert_{re.sub(r'[^0-9a-zA-Z]+', '_', cidr)}"
    out_d = REPORTS_ROOT / tag
    res = await asyncio.to_thread(netalert_lan_inventory.scan_subnet_inventory, DB_PATH, cidr, out_d)
    if not res.get("ok"):
        raise HTTPException(400, res.get("error", "NetAlert scan failed"))
    evidence_signer.sign_report_folder(out_d, KEYS_DIR, signer=f"aisec-v14.0:{actor}")
    res["html"] = markdown.markdown(res.get("markdown", ""), extensions=["fenced_code", "tables"])
    if body.get("notify_telegram") and res.get("alerts"):
        lines = [f"<b>[AI Security Audit v14.0 — NetAlertX LAN Alert]</b>", f"📡 Dải: <code>{cidr}</code>"]
        for al in res["alerts"][:5]:
            lines.append(f"• <b>[{al['severity']}]</b> {al['detail']}")
        send_telegram_msg("\n".join(lines))
    return res


@app.patch("/api/netalert/assets")
async def api_netalert_update_asset(request: Request):
    require_auth(request)
    body = await request.json()
    mac = (body.get("mac") or "").strip()
    if not mac:
        raise HTTPException(400, "Missing mac")
    return netalert_lan_inventory.update_asset_policy(
        DB_PATH,
        mac=mac,
        trust_status=body.get("trust_status", ""),
        is_critical=body.get("is_critical"),
        label=body.get("label", ""),
    )


@app.get("/api/gpu-provider/status")
async def api_gpu_provider_status(request: Request):
    require_auth(request)
    return await asyncio.to_thread(remote_gpu_switcher.resolve_effective_gpu, GPU_CFG_FILE)


@app.post("/api/gpu-provider/config")
async def api_gpu_provider_config(request: Request):
    require_auth(request)
    body = await request.json()
    remote_gpu_switcher.save_gpu_config(GPU_CFG_FILE, body)
    return await asyncio.to_thread(remote_gpu_switcher.resolve_effective_gpu, GPU_CFG_FILE)


# =============================================================================
# v8.0 PURPLE EDITION — NOC MONITOR 24/7 + HYBRID GPU + PURPLE ORCHESTRATOR
# =============================================================================
_v8_bg_started = False

async def _v8_background_worker():
    last_purple_day = ""
    last_digest_day = ""
    last_skillspector_ts = 0.0
    last_trust_ts = 0.0
    last_blind_ids: set = set()
    while True:
        try:
            await noc_monitor_v8.run_monitor_cycle()
        except Exception:
            pass
        try:
            pcfg = purple_orchestrator.load_purple_config()
            now = datetime.now()
            day_key = now.strftime("%Y-%m-%d")
            if pcfg.get("enabled") and now.hour == int(pcfg.get("schedule_hour", 1)) and int(pcfg.get("schedule_minute", 45)) <= now.minute < int(pcfg.get("schedule_minute", 45)) + 5 and last_purple_day != day_key:
                last_purple_day = day_key
                await purple_orchestrator.run_purple_cycle(REPORTS_ROOT, scope_note="Scheduled 01:45 AM (+07:00) Nightly Purple Exercise (Pre-TrueNAS Pull)", notify_telegram=True)
            if pcfg.get("send_telegram_morning_brief", True) and now.hour == 7 and 30 <= now.minute < 35 and last_digest_day != day_key:
                last_digest_day = day_key
                await asyncio.to_thread(purple_orchestrator.send_latest_morning_digest)
            # Layer 2 (Every 6 hours): NVIDIA SkillSpector delta check — alert-only Telegram push (0% spam)
            if (time.monotonic() - last_skillspector_ts) >= 21600:
                last_skillspector_ts = time.monotonic()
                sp_chk = await asyncio.to_thread(skillspector_bridge.run_scheduled_skillspector_check, LAB_ROOT / "skills", False)
                if sp_chk.get("ok") and sp_chk.get("should_alert") and sp_chk.get("telegram_html"):
                    await asyncio.to_thread(purple_orchestrator._send_telegram, sp_chk["telegram_html"])
            # Tameng Blind-Spot Watchdog (Every 15 min): Edge-triggered alert ONLY when a source turns BLIND or recovers
            if (time.monotonic() - last_trust_ts) >= 900:
                last_trust_ts = time.monotonic()
                tr = await asyncio.to_thread(tameng_soc_engine.compute_detection_trust, LAB_ROOT, DB_PATH)
                cur_blinds = {p["id"]: p for p in (tr.get("pipelines") or []) if p.get("status") == "BLIND"}
                cur_ids = set(cur_blinds.keys())
                new_blinds = cur_ids - last_blind_ids
                recovered = last_blind_ids - cur_ids
                if new_blinds:
                    lines_b = [
                        "🚨 <b>[AI Security Audit v14.0 — CẢNH BÁO MÙ GIÁM SÁT (BLIND-SPOT)]</b>",
                        f"🕒 <code>{tr.get('checked_at','')}</code> | Trust: <b>{tr.get('trust_score',0)}%</b> ({tr.get('trusted_count',0)}/{tr.get('total_pipelines',6)} tươi)",
                    ]
                    for bid in sorted(new_blinds):
                        bp = cur_blinds[bid]
                        lines_b.append(f"• 🔴 <b>{bp.get('name')}</b>: {bp.get('detail')}")
                    lines_b.append("💬 Gõ <code>/trust</code> hoặc mở Tab 11: http://10.7.0.3:2810")
                    await asyncio.to_thread(purple_orchestrator._send_telegram, "\n".join(lines_b))
                elif recovered and not cur_ids:
                    await asyncio.to_thread(
                        purple_orchestrator._send_telegram,
                        f"✅ <b>[Detection Trust PHỤC HỒI — 100% TRUSTED]</b>\n• Các ống log đã hoạt động lại bình thường: <code>{', '.join(sorted(recovered))}</code> ({tr.get('trusted_count',6)}/{tr.get('total_pipelines',6)} tươi).",
                    )
                last_blind_ids = cur_ids
        except Exception:
            pass
        await asyncio.sleep(60)

@app.on_event("startup")
async def _v8_startup():
    global _v8_bg_started
    if not _v8_bg_started:
        _v8_bg_started = True
        asyncio.create_task(_v8_background_worker())

@app.get("/api/health")
async def v8_api_health():
    mon = noc_monitor_v8.get_cached_monitor()
    gpu = await gpu_router_v8.get_gpu_status()
    return {
        "ok": True,
        "version": "14.0.0-purple",
        "tabs": 12,
        "monitor_summary": mon.get("summary", {}),
        "active_gpu": gpu.get("active_provider"),
    }


_ALLOWED_DIAGRAMS = {
    "05_ACEFOODS_AI_Agent_Flow_v14.png": ("images", "image/png"),
    "05_ACEFOODS_AI_Agent_Flow_v14.drawio": ("diagrams", "application/xml"),
    "06_ACEFOODS_AI_Agent_Mindmap_v14.png": ("images", "image/png"),
    "06_ACEFOODS_AI_Agent_Mindmap_v14.drawio": ("diagrams", "application/xml"),
    "07_ACEFOODS_Network_Mindmap_v14.png": ("images", "image/png"),
    "07_ACEFOODS_Network_Mindmap_v14.drawio": ("diagrams", "application/xml"),
    "08_ACEFOODS_7Layer_Security_Mindmap_v14.png": ("images", "image/png"),
    "08_ACEFOODS_7Layer_Security_Mindmap_v14.drawio": ("diagrams", "application/xml"),
    "09_ACEFOODS_AI_Security_Audit_Mindmap_v14.png": ("images", "image/png"),
    "09_ACEFOODS_AI_Security_Audit_Mindmap_v14.drawio": ("diagrams", "application/xml"),
}


@app.get("/api/diagrams/{filename}")
def api_get_diagram(filename: str):
    """Serve whitelisted v14.0 HD PNG and Draw.io diagrams for Tab 10 Hướng dẫn."""
    spec = _ALLOWED_DIAGRAMS.get(filename)
    if not spec:
        raise HTTPException(status_code=404, detail="Diagram not found")
    sub, media = spec
    fpath = Path(LAB_ROOT) / "docs" / sub / filename
    if not fpath.is_file():
        raise HTTPException(status_code=404, detail="Diagram file missing on server")
    return FileResponse(str(fpath), media_type=media, filename=filename)

@app.get("/api/graph/summary")
def api_dual_graph_summary(request: Request):
    """ARTEX-inspired Dual Graph Memory summary (Asset Graph + Exploration Graph)."""
    import dual_graph_memory
    return dual_graph_memory.get_graph_summary()


@app.get("/api/graph/plan")
def api_planner_cycle(request: Request):
    """Read-only v14 Zero-Intent Planner (runs on siemace 10.7.0.3, holds no exec tools)."""
    import planner_v14
    return planner_v14.run_planner_cycle(record_to_graph=False)


@app.get("/api/aivss/fixtures")
def api_aivss_fixtures():
    """Run all 13 OWASP AIVSS v1.0 Table 15 conformance fixtures."""
    import aivss_scorer
    return aivss_scorer.run_conformance_tests()


@app.get("/api/wazuh/agents")
def api_wazuh_agents():
    """Read-only Wazuh v5.0.0 agent inventory (wazuh:read scope only)."""
    import wazuh_v5_bridge
    return wazuh_v5_bridge.get_wazuh_agents()


@app.get("/api/wazuh/alerts")
def api_wazuh_alerts(hours: int = 24, min_level: int = 7, limit: int = 30):
    """Read-only Wazuh v5.0.0 alert query filtered by hours and rule level."""
    import wazuh_v5_bridge
    return wazuh_v5_bridge.get_wazuh_alerts(hours=hours, min_level=min_level, limit=limit)


@app.get("/api/wazuh/vulnerabilities")
def api_wazuh_vulnerabilities(severity: str = "Critical,High", limit: int = 30):
    """Read-only Wazuh v5.0.0 vulnerability detector summary."""
    import wazuh_v5_bridge
    return wazuh_v5_bridge.get_wazuh_vulnerabilities(severity=severity, limit=limit)


@app.get("/api/wazuh/fim")
def api_wazuh_fim(hours: int = 24, limit: int = 30):
    """Read-only Wazuh v5.0.0 File Integrity Monitoring (syscheck) events."""
    import wazuh_v5_bridge
    return wazuh_v5_bridge.get_wazuh_fim_events(hours=hours, limit=limit)


@app.post("/api/cve/triage")
async def api_cve_triage(request: Request):
    """Zero-Key multi-source CVE triage (NVD + EPSS + CISA KEV Hard Override + SSVC v2 + optional AIVSS v1.0)."""
    import cve_triage_engine
    body = await request.json()
    try:
        res = await asyncio.to_thread(
            cve_triage_engine.triage_cve,
            str(body.get("cve_id") or ""),
            str(body.get("agentic_vector") or ""),
        )
        if res.get("in_cisa_kev") and bool(body.get("queue_reaction", False)):
            try:
                import jobs_state_store
                jobs_state_store.add_reaction(
                    kind="CISA_KEV_CVE",
                    severity="CRITICAL",
                    title=f"CISA KEV Hard Override: {res['cve_id']} (Score {res['composite_risk_score']}/100, SSVC={res['ssvc_v2_decision']})",
                    target=res["cve_id"],
                    details={"epss": res.get("epss"), "cvss": res.get("cvss_score"), "sla": res.get("suggested_bod2604_tier")},
                )
            except Exception:
                pass
        return res
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/cve/prioritize")
async def api_cve_prioritize(request: Request):
    """Batch-prioritize up to 25 CVEs by CISA KEV -> Composite Risk -> EPSS -> CVSS."""
    import cve_triage_engine
    body = await request.json()
    ids = body.get("cve_ids") or []
    if not isinstance(ids, list):
        raise HTTPException(status_code=400, detail="cve_ids must be a list of CVE strings")
    return await asyncio.to_thread(cve_triage_engine.batch_prioritize_cves, ids)


@app.get("/api/orchestrator/state")
def api_orchestrator_state():
    """Return SQLite WAL job state and pending Human-Input reactions (agent-orchestrator inspired)."""
    import jobs_state_store
    return jobs_state_store.get_orchestrator_state()


@app.post("/api/orchestrator/reap")
def api_orchestrator_reap(max_age_sec: int = 3600):
    """Reap orphaned RUNNING jobs older than max_age_sec without an active subprocess."""
    import jobs_state_store
    active = {jid for jid, p in JOB_PROCS.items() if p and p.poll() is None}
    reaped = jobs_state_store.reap_stale_running_jobs(max_age_sec=max_age_sec, active_pids=active)
    return {"ok": True, "reaped_count": reaped, "active_procs": len(active)}


@app.post("/api/orchestrator/reactions")
async def api_orchestrator_reactions(request: Request):
    """Create or acknowledge/resolve a structured human SecOps reaction item."""
    import jobs_state_store
    body = await request.json()
    action = str(body.get("action") or "resolve").lower()
    if action == "add":
        return jobs_state_store.add_reaction(
            kind=str(body.get("kind") or "MANUAL_REVIEW"),
            severity=str(body.get("severity") or "HIGH"),
            title=str(body.get("title") or "Pending SecOps Review"),
            target=str(body.get("target") or ""),
            details=body.get("details") if isinstance(body.get("details"), dict) else {},
        )
    rid = int(body.get("reaction_id") or 0)
    if rid <= 0:
        raise HTTPException(status_code=400, detail="Valid reaction_id required")
    return jobs_state_store.resolve_reaction(rid, actor=str(body.get("actor") or "admin"), status=str(body.get("status") or "ACKNOWLEDGED"))


@app.post("/api/aivss/score")
async def api_aivss_score(request: Request):
    """Score a vulnerability using OWASP AIVSS v1.0 lookup tables (no arithmetic on ordinal labels)."""
    import aivss_scorer
    body = await request.json()
    try:
        return aivss_scorer.score_aivss(
            cvss_score=float(body["cvss_score"]),
            metrics=body.get("metrics"),
            vector=body.get("vector"),
            base_bod_tier=body.get("base_bod_tier"),
            reassess_by=body.get("reassess_by"),
            finding_id=body.get("finding_id"),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/aidr/inventory")
def api_aidr_inventory(request: Request):
    """Lightweight read-only AIDR-Lite v2 AI-BOM (Skills, Plugins, Models, MCP Policy, Supply-Chain)."""
    import aidr_lite
    return aidr_lite.build_ai_asset_inventory(Path(LAB_ROOT))


@app.post("/api/aidr/inspect")
async def api_aidr_inspect(request: Request):
    """AIDR-Lite v2 Prompt Gateway returning ALLOW / REDACT / BLOCK verdict."""
    import aidr_lite
    body = await request.json()
    return aidr_lite.inspect_prompt_gateway(
        text=str(body.get("text") or ""),
        destination=str(body.get("destination") or "external_colab"),
        use_llm=bool(body.get("use_llm", False)),
    )


@app.get("/api/monitor")
async def v8_api_monitor(refresh: bool = False):
    if refresh or not noc_monitor_v8.get_cached_monitor().get("updated_at"):
        return await noc_monitor_v8.run_monitor_cycle()
    return noc_monitor_v8.get_cached_monitor()

@app.get("/api/gpu/status")
async def v8_api_gpu_status():
    return await gpu_router_v8.get_gpu_status()

@app.post("/api/gpu/config")
async def v8_api_gpu_config(request: Request):
    body = await request.json()
    tok = body.get("colab_token", "")
    if tok == "" or "..." in str(tok) or tok == "***":
        body.pop("colab_token", None)
    gpu_router_v8.save_gpu_config(body)
    return await gpu_router_v8.get_gpu_status()

@app.post("/api/gpu/test")
async def v8_api_gpu_test():
    reply, meta = await gpu_router_v8.generate_ai(
        "Xin chào, hãy trả lời ngắn gọn 1 câu tiếng Việt xác nhận bạn đang sẵn sàng hỗ trợ SOC & Purple Team ACEFOODS.",
        prefer_colab=True,
    )
    return {"reply": reply, "meta": meta}

@app.post("/api/agents/soc-triage")
async def v8_api_soc_triage(request: Request):
    body = await request.json()
    return await secops_agents_v8.run_soc_triage(int(body.get("hours", 24)), str(body.get("extra_logs", "")))

@app.post("/api/agents/dfir-hunt")
async def v8_api_dfir_hunt(request: Request):
    body = await request.json()
    return await secops_agents_v8.run_dfir_hunt(str(body.get("scope", "10.7.0.0/24")), str(body.get("indicators", "")))

@app.get("/api/purple/config")
async def v8_purple_get_cfg():
    return purple_orchestrator.load_purple_config()

@app.post("/api/purple/config")
async def v8_purple_set_cfg(request: Request):
    body = await request.json()
    return purple_orchestrator.save_purple_config(body)

@app.post("/api/purple/run")
async def v8_purple_run(request: Request):
    body = await request.json()
    return await purple_orchestrator.run_purple_cycle(REPORTS_ROOT, scope_note=str(body.get("scope_note", "Manual Purple Exercise")))

@app.get("/api/purple/runs")
async def v8_purple_runs():
    return {"runs": purple_orchestrator.list_purple_runs(30)}

@app.get("/api/purple/runs/{run_id}")
async def v8_purple_run_detail(run_id: str):
    rep = purple_orchestrator.get_purple_run(run_id)
    if not rep:
        raise HTTPException(status_code=404, detail="Not found")
    return rep


@app.get("/api/ledger/verify")
async def v10_ledger_verify():
    import agent_audit_ledger
    return agent_audit_ledger.verify_ledger(limit_recent=20)


@app.get("/api/easm/latest")
async def v11_easm_latest():
    import easm_oasm_scanner
    return easm_oasm_scanner.get_latest_easm()


@app.post("/api/easm/run")
async def v11_easm_run(request: Request):
    import easm_oasm_scanner
    body = {}
    try:
        body = await request.json()
    except Exception:
        pass
    return await easm_oasm_scanner.run_easm_pipeline(
        root_domain=str(body.get("root_domain", "acefoods.vn")),
        run_nuclei=bool(body.get("run_nuclei", True)),
        crawl_demo=bool(body.get("crawl_demo", True)),
    )

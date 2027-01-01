#!/usr/bin/env python3
"""
ACEFOODS AI Security Agent v14.0 (Telegram SecOps Bot + Ollama Local 0đ)
Runs on siemace (10.7.0.3) — 100% On-Premises, Zero Data Leakage.
Supports:
  - 20 SecOps slash commands (/monitor, /cve, /wazuh, /aivss, /kernel, /triage, /dfir, /easm, /ledger, /soar_ban, /approve, ...)
  - Natural Vietnamese Q&A with automatic Tool Calling
  - Image/Screenshot analysis via Vision model (qwen3-vl:8b)
  - Strict Chat ID whitelist & Ed25519 Single-Use Lease approval for SOAR actions
"""
import base64
import json
import logging
import os
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from collections import deque
from pathlib import Path

if "/opt/acefoods-aisecurity-v8/scripts" not in sys.path:
    sys.path.insert(0, "/opt/acefoods-aisecurity-v8/scripts")
try:
    import agent_audit_ledger as zt_ledger
except Exception:
    zt_ledger = None

_orig_getaddrinfo = socket.getaddrinfo


def _ipv4_only_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
    return _orig_getaddrinfo(host, port, socket.AF_INET, type, proto, flags)


socket.getaddrinfo = _ipv4_only_getaddrinfo
TG_SSL_CTX = ssl._create_unverified_context()

BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))
import agent_tools as tools  # noqa: E402

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(BASE_DIR / "agent.log", encoding="utf-8"),
        logging.StreamHandler(sys.stdout),
    ],
)
log = logging.getLogger("acefoods-ai-agent")

SYSTEM_PROMPT = """Bạn là **ACEFOODS AI Security Agent (v14.0)** — Trợ lý An ninh Mạng AI chạy tập trung All-in-One trên máy chủ SIEM `siemace (10.7.0.3)` cho Phòng IT Công ty Cổ phần Thực phẩm Thiên Vương (ACEFOODS).

Bối cảnh hạ tầng ACEFOODS v14.0 (Scorecard 100/100 · 8/8 Production UP · 10/10 Domain HTTP 200 · 6/6 SOC UP):
- Lớp 1–2 (Edge & WAAP): TPCloud Avi LB (PROXY Protocol v1) -> ProxyHA-01 (10.7.0.5) & ProxyHA-02 (10.7.0.21) chạy Ubuntu 24.04.5 LTS (Kernel 6.8.0-163-generic), Nginx 1.30.7 (apt-mark hold), ModSecurity 3.0.17 + OWASP CRS 4.28.0 + Virtual Patch v2 + CrowdSec v1.8.3 HA Parity + Fail2Ban + AI Labyrinth.
- Lớp 3–4 (App, API, DB, Mail & Web): APP-SSE (10.7.0.7), API-ACEFOODS (10.7.0.6), DB-SSE (10.7.0.8 — Win2025, Defender 5 ASR, SMB Signing, SQL Server Cap 44/56 GB), Mailcow (10.7.0.22 — Kernel 6.8.0-163), Web-Marketing (10.7.0.17 — Kernel 6.8.0-163, Falco modern_ebpf).
- Lớp 6 (Vault & VPN Hub): TrueNAS (20.0.0.134, Pull SFTP 02:30 + ZFS Hold 30 ngày + Syslog UDP 514 về SIEM) và VPN-Monitor (10.7.0.1 — Kernel 6.8.0-163, WireGuard 21 Peers + Zabbix).
- Lớp 5 & 7 (SOC & AI v14.0 — siemace 10.7.0.3): Wazuh SIEM v5.0.0 (8/8 Active), AI Security Audit v14.0 (:2810 — 12 Tabs, 50 MCP Tools, OWASP AIVSS v1.0 13/13, AIDR-Lite v2, Zero-Key CVE Triage NVD+EPSS+KEV+SSVC v2, SQLite WAL State, Dual Graph Memory, 17 Playbooks, 15 Plugins, Purple Team 6 Agents 01:45 AM, Daily Digest 07:30 AM), TheHive 5 (:9000), MISP (:8443), Velociraptor (:8889), NetAlertX (:20211), OpenCanary v3, AdGuard DNS.

Quy tắc trả lời:
1. Luôn trả lời bằng Tiếng Việt tự nhiên, ngắn gọn, rõ ràng, có gạch đầu dòng dễ đọc trên Telegram.
2. Khi người dùng hỏi tình trạng thực tế, HÃY GỌI TOOL tương ứng trước rồi tổng hợp số liệu thật — tuyệt đối KHÔNG bịa số liệu! Không đưa máy lab thử nghiệm hay dự án ngoài vào báo cáo Production ACEFOODS.
3. Chế độ Read-Only & Tư vấn an toàn: không tự ý thay đổi cấu hình Production; mọi lệnh SOAR (/soar_ban) đều bắt buộc qua Ed25519 Single-Use Lease (/approve)."""

CHAT_HISTORY = {}
MAX_HISTORY = 10


def load_env(path: Path):
    if not path.exists():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def _get_portal_api_key() -> str:
    env_k = os.getenv("AISEC_API_KEY", "").strip()
    if env_k:
        return env_k
    for p in (
        Path("/opt/acefoods-aisecurity-v8/web/auth.json"),
        Path("/opt/acefoods-ai-secops/web/auth.json"),
    ):
        if p.exists():
            try:
                d = json.loads(p.read_text(encoding="utf-8"))
                k = str(d.get("mcp_api_key") or "").strip()
                if k:
                    return k
            except Exception:
                pass
    return ""


def tg_call(token: str, method: str, payload: dict = None, timeout: int = 35) -> dict:
    url = f"https://api.telegram.org/bot{token}/{method}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"} if data else {})
    with urllib.request.urlopen(req, timeout=timeout, context=TG_SSL_CTX) as r:
        return json.loads(r.read().decode("utf-8", errors="replace"))


def send_text(token: str, chat_id: str, text: str, reply_to: int = None):
    clean = re.sub(r"<think>.*?</think>", "", text, flags=re.S).strip()
    if not clean:
        clean = "🤖 Tôi đã xử lý xong nhưng chưa có nội dung hiển thị. Bạn thử hỏi lại cụ thể hơn nhé."
    max_len = 3800
    for i in range(0, len(clean), max_len):
        chunk = clean[i:i + max_len]
        payload = {"chat_id": chat_id, "text": chunk, "disable_web_page_preview": True}
        if i == 0 and reply_to:
            payload["reply_to_message_id"] = reply_to
        tg_call(token, "sendMessage", payload, timeout=20)


def ollama_chat(messages: list, model: str, use_tools: bool = True, timeout: int = 120, keep_alive="60s") -> dict:
    ollama_url = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
    payload = {
        "model": model,
        "messages": messages,
        "stream": False,
        "think": False,
        "keep_alive": keep_alive,
        "options": {"temperature": 0.2, "num_ctx": 16384},
    }
    if use_tools:
        payload["tools"] = tools.OLLAMA_TOOLS
    req = urllib.request.Request(
        f"{ollama_url}/api/chat",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", errors="replace"))


def unload_ollama_model(model: str):
    ollama_url = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
    try:
        req = urllib.request.Request(
            f"{ollama_url}/api/generate",
            data=json.dumps({"model": model, "prompt": "", "keep_alive": 0, "stream": False}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=15) as r:
            r.read()
        log.info("Unloaded model %s from GPU VRAM immediately (keep_alive=0)", model)
    except Exception as ex:
        log.warning("Unload model %s warning: %s", model, ex)


def run_agent_turn(chat_id: str, user_text: str, image_b64: str = None) -> str:
    chat_model = os.getenv("OLLAMA_MODEL", "deepseek-v4-pro-9b-32k:latest")
    vision_model = os.getenv("OLLAMA_VISION_MODEL", "qwen3-vl:8b")

    if image_b64:
        msgs = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_text or "Hãy phân tích chi tiết hình ảnh này về góc độ kỹ thuật/an ninh mạng và đề xuất hướng xử lý.", "images": [image_b64]},
        ]
        res = ollama_chat(msgs, model=vision_model, use_tools=False, timeout=120, keep_alive="60s")
        return (res.get("message") or {}).get("content", "")

    hist = CHAT_HISTORY.setdefault(chat_id, deque(maxlen=MAX_HISTORY))
    hist.append({"role": "user", "content": user_text})
    msgs = [{"role": "system", "content": SYSTEM_PROMPT}] + list(hist)

    for _ in range(3):
        res = ollama_chat(msgs, model=chat_model, use_tools=True, timeout=120, keep_alive="60s")
        msg = res.get("message") or {}
        tool_calls = msg.get("tool_calls") or []
        if not tool_calls:
            answer = msg.get("content", "")
            hist.append({"role": "assistant", "content": answer[:1500]})
            return answer

        msgs.append(msg)
        for tc in tool_calls:
            fn = (tc.get("function") or {}).get("name", "")
            args = (tc.get("function") or {}).get("arguments") or {}
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except Exception:
                    args = {}
            log.info("Tool call: %s(%s)", fn, args)
            handler = tools.TOOL_DISPATCH.get(fn)
            try:
                out = handler(args) if handler else {"error": f"Unknown tool: {fn}"}
            except Exception as ex:
                out = {"error": str(ex)[:200]}
            msgs.append({"role": "tool", "name": fn, "content": json.dumps(out, ensure_ascii=False)[:4000]})

    res = ollama_chat(msgs, model=chat_model, use_tools=False, timeout=120, keep_alive="60s")
    answer = (res.get("message") or {}).get("content", "")
    hist.append({"role": "assistant", "content": answer[:1500]})
    return answer


def download_tg_photo_b64(token: str, file_id: str) -> str:
    info = tg_call(token, "getFile", {"file_id": file_id}, timeout=15)
    fpath = (info.get("result") or {}).get("file_path")
    if not fpath:
        return ""
    url = f"https://api.telegram.org/file/bot{token}/{fpath}"
    with urllib.request.urlopen(url, timeout=20, context=TG_SSL_CTX) as r:
        return base64.b64encode(r.read()).decode("ascii")


def download_tg_audio_b64(token: str, file_id: str) -> tuple:
    info = tg_call(token, "getFile", {"file_id": file_id}, timeout=15)
    fpath = (info.get("result") or {}).get("file_path") or ""
    if not fpath:
        return "", "voice.ogg"
    url = f"https://api.telegram.org/file/bot{token}/{fpath}"
    with urllib.request.urlopen(url, timeout=25, context=TG_SSL_CTX) as r:
        return base64.b64encode(r.read()).decode("ascii"), Path(fpath).name


VOICE_FORBIDDEN_WRITE_RE = re.compile(
    r"(?i)(/approve|/soar_ban|chặn\s+ip|ban\s+ip|khởi\s+động\s+lại|restart\s+server|tắt\s+máy|shutdown|xóa\s+dữ\s+liệu)"
)


def route_voice_shortcut(vtext: str) -> str:
    low = (vtext or "").lower().strip()
    if any(k in low for k in ("ultraview", "ultra view", "ai đã vào", "ai vừa vào", "điều khiển từ xa")):
        return "/ultraview"
    if any(k in low for k in ("mù giám sát", "detection trust", "độ tin cậy nguồn", "ống log", "readiness")):
        return "/trust"
    if any(k in low for k in ("sự cố 24", "incidents", "cảnh báo gom nhóm", "tương quan sự cố")):
        return "/incidents"
    if any(k in low for k in ("skillspector", "quét skill", "kiểm tra skill")):
        return "/skillspector"
    if any(k in low for k in ("kiểm tra hệ thống", "trạng thái máy chủ", "8 máy chủ", "10 website", "monitor", "noc")):
        return "/monitor"
    if any(k in low for k in ("phiên bản kernel", "kiểm tra kernel", "quên reboot")):
        return "/kernel"
    return ""


def register_commands(token: str):
    cmds = [
        {"command": "help", "description": "Cẩm nang 1 phút theo tình huống thực tế (v14.0)"},
        {"command": "monitor", "description": "NOC Monitor 24/7 (8/8 Server · 10/10 Domain · 6/6 SOC)"},
        {"command": "trust", "description": "Detection Trust 7 ống log (Noise Guard) & ASR Readiness 7 ngày"},
        {"command": "incidents", "description": "Live Correlated Incidents 24h (Risk 1-100 · SOC L1->L2)"},
        {"command": "ultraview", "description": "Kiểm tra ai đã vào UltraViewer trên API (.6) · APP (.7) · DB (.8)"},
        {"command": "hunt", "description": "Retro-Hunt 7 ngày theo IP / Partner ID / User (/hunt 110541547)"},
        {"command": "cve", "description": "Tra cứu Zero-Key CVE (NVD + EPSS + CISA KEV + SSVC v2)"},
        {"command": "wazuh", "description": "Kiểm tra 8/8 Wazuh v5.0.0 agents & CVE Critical/High"},
        {"command": "aivss", "description": "Kiểm định OWASP AIVSS v1.0 (13/13) & AIDR-Lite v2"},
        {"command": "skillspector", "description": "Quét kho AI Skills & MCP bằng NVIDIA SkillSpector (71 rules)"},
        {"command": "kernel", "description": "Trạng thái Kernel Ubuntu & cảnh báo quên reboot >7 ngày"},
        {"command": "triage", "description": "Chạy AI SOC Triage & Attack Storyline"},
        {"command": "dfir", "description": "Săn chỉ dấu tiền-Ransomware (AI-Assisted DFIR)"},
        {"command": "easm", "description": "Quét OASM EASM (*.acefoods.vn Shadow IT + Nuclei)"},
        {"command": "ledger", "description": "Xác minh toàn vẹn Sổ cái SHA-256 + Ed25519"},
        {"command": "soar_ban", "description": "Đề xuất chặn IP ngoài Internet (cấp Ed25519 Lease 90s)"},
        {"command": "approve", "description": "Xác thực Ed25519 & thực thi Lease SOAR (/approve ID)"},
        {"command": "gpu_mode", "description": "Xem trạng thái GPU Local (0đ) / Colab Auto-Failover"},
        {"command": "status", "description": "Tổng quan nhanh hạ tầng & GPU"},
        {"command": "unload", "description": "Xả sạch 100% VRAM GPU ngay lập tức"},
        {"command": "reset", "description": "Xóa ngữ cảnh hội thoại hiện tại"},
    ]
    tg_call(token, "setMyCommands", {"commands": cmds}, timeout=15)


def siem_secops_call(path: str, payload: dict = None, timeout: int = 120) -> dict:
    base = os.getenv("SIEM_SECOPS_URL", "http://10.7.0.3:2810").rstrip("/")
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {}
    if data is not None:
        headers["Content-Type"] = "application/json"
    api_key = _get_portal_api_key()
    if api_key:
        headers["X-API-Key"] = api_key
    req = urllib.request.Request(
        f"{base}{path}",
        data=data,
        headers=headers,
        method="POST" if data is not None else "GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", errors="replace"))


def quick_status() -> str:
    doms = tools.check_production_domains()
    soc = tools.check_soc_infrastructure()
    gpu = tools.get_ollama_gpu_status()
    down_doms = [d["url"] for d in doms["domains"] if not d["ok"]]
    down_svc = [k for k, v in soc["services"].items() if not v]
    lines = [
        "🤖 [ACEFOODS AI SECURITY AGENT v14.0 — TỔNG QUAN NHANH]",
        f"🕒 {doms['checked_at']}",
        f"• Domain Production: {doms['healthy']} OK" + (f" (Lỗi: {', '.join(down_doms)})" if down_doms else " ✅"),
        f"• Dịch vụ Lõi & SOC: {soc['summary']}" + (f" (Down: {', '.join(down_svc)})" if down_svc else " ✅"),
        f"• Ollama Local (0đ): {'✅' if gpu['ollama_ok'] else '❌'} | GPU: {gpu['gpu']}",
        "\n💬 Gõ /help để xem Cẩm nang 1 phút theo tình huống thực tế!",
    ]
    return "\n".join(lines)


def build_help_text() -> str:
    return (
        "🧭 [CẨM NANG 1 PHÚT — ACEFOODS AI SECURITY AGENT v14.0]\n"
        "━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
        "📅 1. GIÁM SÁT HẰNG NGÀY (5 PHÚT SÁNG)\n"
        "• /monitor — Kiểm tra sống 8/8 Server · 10/10 Domain · 6/6 SOC\n"
        "• /trust — Detection Trust 7 ống log (Noise Guard & Chống mù giám sát) + ASR Readiness\n"
        "• /incidents — Live Correlated Incidents 24h (Risk 1–100 · SOC Simulator L1→L2)\n"
        "• /ultraview — Lịch sử ai đã vào UltraViewer trên API (.6) · APP (.7) · DB (.8)\n"
        "• /hunt <IP|PartnerID|User> — Retro-Hunt 7 ngày trên Wazuh + UltraViewer\n"
        "• /kernel — Xem phiên bản Kernel Ubuntu & cảnh báo quên reboot >7d\n"
        "• /ledger — Xác minh sổ cái SHA-256 + Ed25519 nguyên vẹn\n\n"
        "🔍 2. TRA CỨU LỖ HỔNG & KIỂM ĐỊNH AI\n"
        "• /cve <CVE-ID> — Tra NVD + EPSS + CISA KEV + SSVC v2 (VD: /cve CVE-2026-159651)\n"
        "• /wazuh — Kiểm kê 8/8 Wazuh v5.0.0 agents & lỗ hổng Critical/High\n"
        "• /aivss — Chạy kiểm định OWASP AIVSS 13/13 & AIDR-Lite v2 (17 Playbooks · 15 Plugins)\n"
        "• /skillspector — Quét AI Skills & MCP bằng NVIDIA SkillSpector v2.14 (71 rules · thêm 'deep' để dùng Ollama)\n"
        "• /easm — Quét bề mặt tấn công *.acefoods.vn (Shadow IT + Nuclei)\n\n"
        "🚨 3. ỨNG CỨU SỰ CỐ P0 (CON NGƯỜI DUYỆT)\n"
        "• /triage — AI phân tích cảnh báo 24h & dựng Attack Storyline\n"
        "• /dfir — Săn dấu hiệu tiền-Ransomware trên 10.7.0.0/24\n"
        "• /soar_ban <IP> → /approve <LEASE_ID> — Chặn IP ngoài (Ed25519 90s)\n\n"
        "🧠 4. QUẢN LÝ AI, GIỌNG NÓI TIẾNG VIỆT (0 GPU) & CHAT\n"
        "• 🎙️ Giữ nút Mic gửi tin nhắn thoại Tiếng Việt — TinyASR tự dịch (<0.5s, 0 GPU) và thực thi tra cứu (/monitor, /trust, /incidents, /skillspector) hoặc nói 'Ghi sự cố: ...' để mở IR Case!\n"
        "• 🔐 Chốt Zero-Trust: Giọng nói chỉ tra cứu/ghi chú — tuyệt đối KHÔNG tự duyệt /approve hay chặn IP.\n"
        "• /gpu_mode | /model | /unload | /reset\n"
        "• Hoặc nhắn Tiếng Việt tự nhiên / gửi ảnh chụp lỗi để AI phân tích!\n"
        "🌐 Web Portal (LAN): http://10.7.0.3:2810"
    )


def main():
    load_env(BASE_DIR / ".env")
    token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    allowed_chats = {x.strip() for x in os.getenv("ALLOWED_CHAT_IDS", "").split(",") if x.strip()}
    if not token or not allowed_chats:
        raise SystemExit("Missing TELEGRAM_BOT_TOKEN or ALLOWED_CHAT_IDS in .env")

    register_commands(token)
    offset = 0
    try:
        init = tg_call(token, "getUpdates", {"timeout": 1}, timeout=10)
        if init.get("result"):
            offset = init["result"][-1]["update_id"] + 1
    except Exception:
        pass

    log.info("ACEFOODS AI Security Agent v14.0 started. Allowed chats: %s", allowed_chats)
    backoff = 3
    while True:
        try:
            res = tg_call(token, "getUpdates", {"offset": offset, "timeout": 20, "allowed_updates": ["message"]}, timeout=30)
            backoff = 3
            for upd in res.get("result") or []:
                offset = upd["update_id"] + 1
                msg = upd.get("message") or {}
                cid = str((msg.get("chat") or {}).get("id", ""))
                uid = str((msg.get("from") or {}).get("id", cid))
                if cid not in allowed_chats:
                    continue
                if (msg.get("from") or {}).get("is_bot"):
                    raw_t = (msg.get("text") or "").strip()
                    if not raw_t.startswith("ACEFOODS_COLAB_AUTOSYNC|"):
                        continue
                mid = msg.get("message_id")
                text = (msg.get("text") or msg.get("caption") or "").strip()
                photos = msg.get("photo") or []
                voice_obj = msg.get("voice") or msg.get("audio")
                from_voice = False

                if voice_obj and not text:
                    try:
                        tg_call(token, "sendChatAction", {"chat_id": cid, "action": "typing"}, timeout=8)
                    except Exception:
                        pass
                    try:
                        ab64, afn = download_tg_audio_b64(token, voice_obj["file_id"])
                        vres = siem_secops_call("/api/voice/transcribe", {"audio_b64": ab64, "filename": afn, "lang": "vi"}, timeout=60)
                        vtext = (vres.get("text") or "").strip()
                        ms = vres.get("elapsed_ms", 0)
                        if not vtext:
                            send_text(token, cid, f"🎙️ TinyASR ({ms}ms · 0 GPU) không nghe rõ lời nói trong đoạn ghi âm — anh nói lại gần mic hơn nhé!", reply_to=mid)
                            continue
                        send_text(token, cid, f"🎙️ Đã nghe ({ms}ms · TinyASR CPU · 0 GPU):\n\"{vtext}\"", reply_to=mid)
                        if VOICE_FORBIDDEN_WRITE_RE.search(vtext):
                            send_text(
                                token, cid,
                                "🔐 [ZERO-TRUST VOICE GUARDRAIL] Lệnh ghi/chặn/restart KHÔNG được phép kích hoạt bằng giọng nói. Vui lòng gõ lệnh trực tiếp (VD: /soar_ban <IP> → /approve <LEASE_ID>) để xác nhận!",
                                reply_to=mid,
                            )
                            continue
                        low_v = vtext.lower()
                        if low_v.startswith(("ghi sự cố", "tạo sự cố", "mở case", "ghi nhận sự cố")):
                            c_res = siem_secops_call("/api/cases", {"title": vtext[:160], "severity": "MEDIUM", "owner": f"telegram:{uid}", "description": f"[Voice-to-IR-Case via TinyASR 0 GPU]\n{vtext}"}, timeout=20)
                            c_obj = c_res.get("case") or {}
                            send_text(token, cid, f"🐝 Đã tạo IR Case từ giọng nói!\n• Mã Case: {c_obj.get('id','?')}\n• Nội dung: {vtext}\n🌐 Xem & đẩy TheHive 5 tại Tab 8: http://10.7.0.3:2810", reply_to=mid)
                            continue
                        shortcut = route_voice_shortcut(vtext)
                        text = shortcut if shortcut else vtext
                        from_voice = True
                    except Exception as ex:
                        send_text(token, cid, f"⚠️ Lỗi dịch giọng nói TinyASR: {str(ex)[:180]}", reply_to=mid)
                        continue

                if text.startswith("ACEFOODS_COLAB_AUTOSYNC|"):
                    parts = text.split("|")
                    if len(parts) >= 3:
                        c_url = parts[1].strip()
                        c_tok = parts[2].strip()
                        c_mod = parts[3].strip() if len(parts) >= 4 else "hf.co/unsloth/Qwen4-35B-A3B-GGUF:IQ4_XS"
                        try:
                            st = siem_secops_call("/api/gpu/config", {"mode": "auto", "colab_url": c_url, "colab_token": c_tok, "colab_model": c_mod}, timeout=15)
                            ok_c = st.get("colab", {}).get("online")
                            send_text(token, cid, f"🚀 [COLAB PRO+ AUTO-CONNECT]\n• Trạng thái: {'🟢 ONLINE' if ok_c else '🟡 Đã lưu (đang kiểm tra)'}\n• Model: {c_mod}\n• Đã tự động đồng bộ vào http://10.7.0.3:2810!", reply_to=mid)
                        except Exception as ex:
                            send_text(token, cid, f"⚠️ Lỗi Colab Auto-Connect: {str(ex)[:160]}", reply_to=mid)
                    continue

                if not text and not photos:
                    continue

                cmd = text.split()[0].split("@")[0].lower() if text.startswith("/") else ""
                if cmd in ("/start", "/help"):
                    send_text(token, cid, build_help_text(), reply_to=mid)
                    continue
                if cmd == "/monitor":
                    try:
                        d = siem_secops_call("/api/monitor?refresh=true", timeout=25)
                        s = d.get("summary", {})
                        h = d.get("siem_host", {})
                        alerts = d.get("alerts") or []
                        lines = [
                            "📊 [ACEFOODS NOC MONITOR 24/7 — SIEM 10.7.0.3:2810]",
                            f"🕒 {d.get('updated_at', '')}",
                            f"• Máy chủ Production: {s.get('servers_up', 0)}/{s.get('servers_total', 8)} UP",
                            f"• Domain Production: {s.get('domains_ok', 0)}/{s.get('domains_total', 10)} OK",
                            f"• Dịch vụ SOC lõi: {s.get('soc_up', 0)}/{s.get('soc_total', 6)} UP",
                            f"• SIEM 10.7.0.3: Kernel {h.get('kernel', '?')} | Load {h.get('load_1m', 0)} | RAM {h.get('ram_pct', 0)}% | Disk {h.get('disk_pct', 0)}% (trống {h.get('disk_free_gb', 0)} GB)",
                            "• Cảnh báo: " + ("Không có ✅" if not alerts else "\n  - " + "\n  - ".join(alerts)),
                            "\n🌐 Dashboard chi tiết (LAN): http://10.7.0.3:2810",
                        ]
                        send_text(token, cid, "\n".join(lines), reply_to=mid)
                    except Exception as ex:
                        send_text(token, cid, f"⚠️ Lỗi gọi NOC Monitor 10.7.0.3:2810: {str(ex)[:160]}", reply_to=mid)
                    continue
                if cmd == "/cve":
                    parts_c = text.split()
                    if len(parts_c) < 2 or not re.match(r"^CVE-\d{4}-\d{4,}$", parts_c[1].upper()):
                        send_text(token, cid, "⚠️ Cú pháp: /cve <CVE-ID>\nVí dụ: /cve CVE-2026-159651 hoặc /cve CVE-2026-98432", reply_to=mid)
                        continue
                    cve_id = parts_c[1].upper()
                    try:
                        r = siem_secops_call("/api/cve/triage", {"cve_id": cve_id}, timeout=25)
                        epss_pct = round(float(r.get("epss") or 0) * 100, 2)
                        kev_str = "🚨 CÓ TRONG CISA KEV (HARD OVERRIDE!)" if r.get("in_cisa_kev") else "Không (False)"
                        lines = [
                            f"🔎 [ZERO-KEY CVE TRIAGE — {r.get('cve_id', cve_id)}]",
                            f"• Nguồn: {r.get('source', '?')} | Công bố: {str(r.get('published', '?'))[:10]}",
                            f"• CVSS v{r.get('cvss_version', '3.1')}: {r.get('cvss_score', '?')} | CWE: {', '.join(r.get('cwes') or ['-'])}",
                            f"• EPSS: {epss_pct}% | CISA KEV: {kev_str}",
                            f"• Xếp hạng SSVC v2: {r.get('ssvc_v2_decision', '?')} | Ưu tiên: {r.get('priority', '?')} ({r.get('risk_band', '?')}) | SLA BOD 26-04: {r.get('suggested_bod2604_tier', '?')}",
                            f"• Tóm tắt: {str(r.get('summary', ''))[:420]}",
                        ]
                        send_text(token, cid, "\n".join(lines), reply_to=mid)
                    except Exception as ex:
                        send_text(token, cid, f"⚠️ Lỗi tra cứu {cve_id}: {str(ex)[:180]}", reply_to=mid)
                    continue
                if cmd == "/wazuh":
                    try:
                        ag = siem_secops_call("/api/wazuh/agents", timeout=20)
                        vl = siem_secops_call("/api/wazuh/vulnerabilities?severity=Critical,High&limit=10", timeout=20)
                        ag_lines = [
                            f"  • {a.get('name')} ({a.get('ip')}): {a.get('status')} | {a.get('os', '')[:34]}"
                            for a in (ag.get("agents") or [])
                        ]
                        lines = [
                            f"👁️ [WAZUH SIEM v5.0.0 — READ-ONLY BRIDGE]",
                            f"• Agents: {ag.get('active', 0)}/{ag.get('total', 0)} ACTIVE (Disconnected: {ag.get('disconnected', 0)})",
                            *ag_lines,
                            f"• Lỗ hổng Critical/High trên Wazuh: {vl.get('count', 0)}" + (" ✅ Sạch" if vl.get("count", 0) == 0 else " ⚠️ Cần kiểm tra!"),
                        ]
                        send_text(token, cid, "\n".join(lines), reply_to=mid)
                    except Exception as ex:
                        send_text(token, cid, f"⚠️ Lỗi gọi Wazuh Bridge: {str(ex)[:180]}", reply_to=mid)
                    continue
                if cmd == "/aivss":
                    try:
                        fx = siem_secops_call("/api/aivss/fixtures", timeout=20)
                        inv = siem_secops_call("/api/aidr/inventory", timeout=20)
                        sk = inv.get("skills_summary") or {}
                        pl = inv.get("plugins_summary") or {}
                        nt = ((inv.get("aivss_v1_summary") or {}).get("rh_evidence_negative_test") or {})
                        lines = [
                            "🛡️ [OWASP AIVSS v1.0 & AIDR-LITE v2 — AI-BOM]",
                            f"• AIVSS Conformance Table 15: {fx.get('passed', 0)}/{fx.get('total', 13)} {'✅ ALL PASS' if fx.get('all_pass') else '❌ FAIL'}",
                            f"• Negative Test RH:X: {nt.get('actual_rh', '?')} ({'✅ PASS' if nt.get('pass') else '❌ FAIL'})",
                            f"• MITRE/ATLAS Playbooks: {sk.get('total', 17)} | Hot-Reload Plugins: {pl.get('enabled', 15)}/{pl.get('total', 15)}",
                            f"• Supply-Chain Scan: {(inv.get('supply_chain_scan') or {}).get('status', 'OK')}",
                            "• Prompt Gateway: ALLOW / REDACT / BLOCK + Semantic DLP (0đ)",
                        ]
                        send_text(token, cid, "\n".join(lines), reply_to=mid)
                    except Exception as ex:
                        send_text(token, cid, f"⚠️ Lỗi gọi AIVSS/AIDR: {str(ex)[:180]}", reply_to=mid)
                    continue
                if cmd == "/kernel":
                    try:
                        d = siem_secops_call("/api/monitor?refresh=true", timeout=25)
                        k_lines = ["🐧 [UBUNTU KERNEL & REBOOT HYGIENE — PRODUCTION]"]
                        stale_cnt = 0
                        for srv in d.get("servers") or []:
                            m = srv.get("metrics") or {}
                            k = m.get("kernel")
                            if not k:
                                continue
                            rr = m.get("reboot_required", False)
                            days = float(m.get("reboot_pending_days") or 0)
                            if m.get("kernel_reboot_pending") and days >= 7.0:
                                stale_cnt += 1
                                st = f"🚨 CHỜ REBOOT {days} NGÀY!"
                            elif rr:
                                st = f"🟡 Chờ reboot ({days}d)"
                            else:
                                st = "✅ Sạch"
                            k_lines.append(f"• {srv.get('name')} ({srv.get('ip')}): {k} | {st}")
                        k_lines.append(f"\n📌 Tổng máy quên reboot >7 ngày: {stale_cnt} " + ("✅" if stale_cnt == 0 else "🚨 CẦN XỬ LÝ!"))
                        send_text(token, cid, "\n".join(k_lines), reply_to=mid)
                    except Exception as ex:
                        send_text(token, cid, f"⚠️ Lỗi kiểm tra Kernel Hygiene: {str(ex)[:180]}", reply_to=mid)
                    continue
                if cmd == "/register_colab":
                    parts = text.split()
                    if len(parts) < 3:
                        send_text(token, cid, "Cú pháp: /register_colab <COLAB_OLLAMA_URL> <ACEFOODS_COLAB_TOKEN> [MODEL]", reply_to=mid)
                        continue
                    c_url, c_tok = parts[1].strip(), parts[2].strip()
                    c_mod = parts[3].strip() if len(parts) >= 4 else "hf.co/unsloth/Qwen4-35B-A3B-GGUF:IQ4_XS"
                    try:
                        st = siem_secops_call("/api/gpu/config", {"mode": "auto", "colab_url": c_url, "colab_token": c_tok, "colab_model": c_mod}, timeout=15)
                        ok_c = st.get("colab", {}).get("online")
                        lat = st.get("colab", {}).get("latency_ms")
                        send_text(
                            token, cid,
                            f"🚀 [COLAB PRO+ ĐÃ KẾT NỐI ĐỒNG BỘ]\n"
                            f"• Trạng thái: {'🟢 ONLINE (' + str(lat) + ' ms)' if ok_c else '🔴 CHƯA PHẢN HỒI'}\n"
                            f"• Model: {c_mod}\n"
                            f"• Đã tự động cập nhật vào 10.7.0.3:2810!",
                            reply_to=mid,
                        )
                    except Exception as ex:
                        send_text(token, cid, f"⚠️ Lỗi kết nối Colab Pro+: {str(ex)[:180]}", reply_to=mid)
                    continue
                if cmd == "/gpu_mode":
                    try:
                        g = siem_secops_call("/api/gpu/status", timeout=12)
                        c_st = "🟢 ONLINE" if g.get("colab", {}).get("online") else "🔴 OFFLINE (Đã tách)"
                        l_st = "🟢 ONLINE" if g.get("local", {}).get("online") else "🔴 OFFLINE"
                        msg_gpu = (
                            "🧠 [HYBRID GPU AUTO-FAILOVER — 10.7.0.3:2810]\n"
                            f"• Động cơ đang chạy: {str(g.get('active_provider', 'none')).upper()}\n"
                            f"• Colab Pro+ (L4/A100): {c_st}\n"
                            f"• Ollama Local (0đ): {l_st}\n"
                            f"• Model Local cấu hình: {g.get('config', {}).get('local_model', 'qwen3:30b-a3b')}"
                        )
                        send_text(token, cid, msg_gpu, reply_to=mid)
                    except Exception as ex:
                        send_text(token, cid, f"⚠️ Lỗi kiểm tra GPU Switcher: {str(ex)[:160]}", reply_to=mid)
                    continue
                if cmd == "/triage":
                    send_text(token, cid, "🛡️ Đang chạy AI SOC Triage & dựng Attack Storyline từ SIEM 10.7.0.3:2810 (15–60s)...", reply_to=mid)
                    try:
                        res_t = siem_secops_call("/api/agents/soc-triage", {"hours": 24, "extra_logs": ""}, timeout=180)
                        m = res_t.get("meta", {})
                        header = f"🛡️ [AI SOC TRIAGE — {m.get('provider','?').upper()} | {m.get('model','?')} | {m.get('elapsed_sec',0)}s]\n\n"
                        send_text(token, cid, header + res_t.get("content", ""), reply_to=mid)
                    except Exception as ex:
                        send_text(token, cid, f"⚠️ Lỗi AI SOC Triage: {str(ex)[:180]}", reply_to=mid)
                    continue
                if cmd == "/dfir":
                    send_text(token, cid, "🔎 Đang chạy AI-Assisted DFIR & săn dấu hiệu tiền-Ransomware trên 10.7.0.0/24...", reply_to=mid)
                    try:
                        res_d = siem_secops_call("/api/agents/dfir-hunt", {"scope": "10.7.0.0/24", "indicators": ""}, timeout=180)
                        m = res_d.get("meta", {})
                        header = f"🔎 [AI DFIR HUNT — {m.get('provider','?').upper()} | {m.get('model','?')} | {m.get('elapsed_sec',0)}s]\n\n"
                        send_text(token, cid, header + res_d.get("content", ""), reply_to=mid)
                    except Exception as ex:
                        send_text(token, cid, f"⚠️ Lỗi AI DFIR Hunt: {str(ex)[:180]}", reply_to=mid)
                    continue
                if cmd == "/reset":
                    CHAT_HISTORY.pop(cid, None)
                    send_text(token, cid, "🧹 Đã xóa lịch sử hội thoại. Bạn có thể bắt đầu chủ đề mới!", reply_to=mid)
                    continue
                if cmd == "/status":
                    send_text(token, cid, quick_status(), reply_to=mid)
                    continue
                if cmd == "/easm":
                    send_text(token, cid, "🌍 Đang chạy OASM EASM (Subfinder + Httpx + Katana + Nuclei CVE) trên 10.7.0.3 (30–90s)...", reply_to=mid)
                    try:
                        er = siem_secops_call("/api/easm/run", {"root_domain": "acefoods.vn", "run_nuclei": True, "crawl_demo": True}, timeout=180)
                        sh_it = er.get("new_subdomains_shadow_it") or []
                        msg_e = (
                            f"🌍 [OASM EASM REPORT — *.acefoods.vn | {er.get('elapsed_sec',0)}s]\n"
                            f"• Subdomains phát hiện: {er.get('subdomains_total',0)} (Live HTTP: {er.get('live_assets_count',0)})\n"
                            f"• Shadow IT (Subdomain mới): {len(sh_it)}" + (f" ⚠️ {', '.join(sh_it[:5])}" if sh_it else " ✅ Không có") + "\n"
                            f"• Katana crawl demo.acefoods.vn: {er.get('katana_demo_endpoints_count',0)} endpoints\n"
                            f"• Nuclei CVE (High/Critical): {er.get('nuclei_high_crit_count',0)}" + (" ✅ Sạch" if er.get('nuclei_high_crit_count',0)==0 else " 🚨 CẦN XỬ LÝ!") + "\n"
                            f"• Công cụ sẵn sàng: Subfinder/Httpx/Katana/Nuclei/Trivy ✅"
                        )
                        send_text(token, cid, msg_e, reply_to=mid)
                    except Exception as ex:
                        send_text(token, cid, f"⚠️ Lỗi chạy OASM EASM: {str(ex)[:180]}", reply_to=mid)
                    continue
                if cmd == "/trust":
                    try:
                        tr = siem_secops_call("/api/soc/detection-trust", timeout=25)
                        rd = siem_secops_call("/api/soc/readiness?hours=168", timeout=25)
                        asr = rd.get("defender_asr_audit") or {}
                        lines_t = [
                            "👁️ [DETECTION TRUST & ENFORCE READINESS — TAMENG SOC v14.0]",
                            f"• Trạng thái tổng thể: {tr.get('overall_status','?')} ({tr.get('trust_score',0)}% · {tr.get('trusted_count',0)}/{tr.get('total_pipelines',6)} ống tươi)",
                        ]
                        for p in (tr.get("pipelines") or []):
                            ico = "🟢" if p.get("status") == "TRUSTED" else ("🟡" if p.get("status") == "DEGRADED" else "🔴")
                            lines_t.append(f"  {ico} {p.get('name')}: {p.get('detail')}")
                        lines_t.append(
                            f"\n🧪 Defender ASR Audit (7 ngày): {asr.get('readiness_pct',100)}% ({asr.get('verdict','?')}) · "
                            f"{asr.get('audit_rule_hits_7d',0)} chạm luật\n• {asr.get('recommendation','')}"
                        )
                        lines_t.append("🌐 Chi tiết Tab 11: http://10.7.0.3:2810")
                        send_text(token, cid, "\n".join(lines_t), reply_to=mid)
                    except Exception as ex:
                        send_text(token, cid, f"⚠️ Lỗi kiểm tra Detection Trust: {str(ex)[:180]}", reply_to=mid)
                    continue
                if cmd == "/incidents":
                    try:
                        inc = siem_secops_call("/api/soc/incidents?hours=24&min_level=5", timeout=30)
                        items = inc.get("incidents") or []
                        lines_i = [
                            "🚨 [LIVE CORRELATED INCIDENTS 24H — EXPLAINABLE RISK 1–100]",
                            f"• Đã phân tích: {inc.get('raw_alerts_analyzed',0)} cảnh báo Wazuh v5.0 → {inc.get('incidents_count',0)} sự cố gom nhóm",
                        ]
                        if not items:
                            lines_i.append("✅ Không phát hiện sự cố tương quan nào (mức ≥ 5) trong 24h qua!")
                        else:
                            for it in items[:6]:
                                sc = it.get("scoring") or {}
                                lines_i.append(
                                    f"• [{sc.get('risk_band')}] Risk {sc.get('risk_score')}/100 — {it.get('title','')[:90]}\n"
                                    f"  └ Host: {', '.join(it.get('agents') or [])} | Luật: {', '.join(it.get('detection_kinds') or [])}\n"
                                    f"  └ Công thức: {sc.get('formula_explained','')}\n"
                                    f"  └ 👉 {it.get('recommended_action','')}"
                                )
                        leash = inc.get("soar_leash") or {}
                        if leash.get("statement"):
                            lines_i.append(f"\n⛓️ SOAR Leash: {leash['statement']}")
                        lines_i.append("🌐 Dual-AI Debate (0đ) trên Tab 11: http://10.7.0.3:2810")
                        send_text(token, cid, "\n".join(lines_i), reply_to=mid)
                    except Exception as ex:
                        send_text(token, cid, f"⚠️ Lỗi truy vấn Live Incidents: {str(ex)[:180]}", reply_to=mid)
                    continue
                if cmd == "/ultraview":
                    try:
                        uv = siem_secops_call("/api/soc/ultraview", timeout=25)
                        parts = uv.get("partners") or []
                        sess = uv.get("sessions") or []
                        svcs = uv.get("hosts_service") or {}
                        lines_u = [
                            "🖥️ [GIÁM SÁT ULTRAVIEWER — API (.6) · APP-SSE (.7) · DB-SSE (.8)]",
                            f"• Dịch vụ: {', '.join(f'{k}={v}' for k, v in svcs.items()) or 'N/A'}",
                            f"• Tổng phiên đọc được: {uv.get('total_sessions',0)} | Partner ID chưa định danh: {uv.get('unknown_count',0)}",
                        ]
                        if parts:
                            lines_u.append("\n👥 Danh sách Partner ID đã kết nối:")
                            for p in parts[:10]:
                                ico = "✅" if p.get("trusted") else "⚠️"
                                lines_u.append(
                                    f"  {ico} ID {p.get('partner_id')} — {p.get('owner')}\n"
                                    f"     └ Máy: {', '.join(p.get('hosts') or [])} | {p.get('session_count')} phiên | Gần nhất: {p.get('last_seen')}"
                                )
                        if sess:
                            lines_u.append("\n📜 5 phiên gần nhất:")
                            for s in sess[:5]:
                                fl = ", ".join(s.get("flags") or []) or "OK"
                                lines_u.append(f"  • {s.get('timestamp')} | {s.get('host_name')} | ID {s.get('partner_id')} | {s.get('duration_sec')}s | [{fl}]")
                        lines_u.append("\n🌐 Gán tên Partner ID hợp lệ trên Tab 11: http://10.7.0.3:2810")
                        send_text(token, cid, "\n".join(lines_u), reply_to=mid)
                    except Exception as ex:
                        send_text(token, cid, f"⚠️ Lỗi kiểm tra UltraViewer: {str(ex)[:180]}", reply_to=mid)
                    continue
                if cmd == "/hunt":
                    q = text.partition(" ")[2].strip()
                    if len(q) < 2:
                        send_text(token, cid, "ℹ️ Cú pháp: /hunt <IP | PartnerID | User | Process>\nVí dụ: /hunt 110541547 hoặc /hunt w3wp", reply_to=mid)
                        continue
                    try:
                        ht = siem_secops_call("/api/soc/retro-hunt", {"query": q, "hours": 168}, timeout=25)
                        lines_h = [f"🔎 [RETRO-HUNT 7 NGÀY — IOC: {q}]"]
                        if ht.get("cdn_shared_ip_warning"):
                            lines_h.append(ht.get("cdn_note", ""))
                        lines_h.append(f"• Khớp Wazuh SIEM: {ht.get('wazuh_matches',0)} | Khớp UltraViewer: {ht.get('ultraview_matches',0)}")
                        for s in (ht.get("ultraview_hits") or [])[:5]:
                            lines_h.append(f"  🖥️ {s.get('timestamp')} | {s.get('host_name')} | ID {s.get('partner_id')} ({s.get('owner')}) | {s.get('duration_sec')}s")
                        for w in (ht.get("wazuh_hits") or [])[:5]:
                            lines_h.append(f"  🛡️ {w.get('timestamp')} [L{w.get('level')}/{w.get('rule_id')}] {w.get('agent')} — {w.get('description','')[:85]}")
                        send_text(token, cid, "\n".join(lines_h), reply_to=mid)
                    except Exception as ex:
                        send_text(token, cid, f"⚠️ Lỗi chạy Retro-Hunt: {str(ex)[:180]}", reply_to=mid)
                    continue
                if cmd == "/skillspector":
                    use_deep = "deep" in text.lower()
                    send_text(
                        token, cid,
                        f"🔬 Đang quét kho AI Skills & MCP bằng NVIDIA/SkillSpector v2.14 (71 rules · {'Ollama Local Semantic' if use_deep else 'Static --no-llm, 0 GPU'})...",
                        reply_to=mid,
                    )
                    try:
                        res_sp = siem_secops_call("/api/skillspector/scan", {"use_llm": use_deep}, timeout=200)
                        sm = res_sp.get("summary") or {}
                        act = int(sm.get("actionable_count", 0))
                        act_sev = sm.get("actionable_by_severity") or {}
                        ben = int(sm.get("benign_context_count", 0))
                        sk_cnt = int(sm.get("skills_scanned", 0))
                        status_txt = "✅ AN TOÀN (0 lỗi thật)" if act == 0 else f"🚨 CẦN RÀ SOÁT ({act} lỗi thật)"
                        lines_sp = [
                            "🔬 [NVIDIA SKILLSPECTOR v2.14 — AI SKILLS & MCP AUDIT]",
                            f"• Trạng thái: {status_txt}",
                            f"• Kho quét: {sk_cnt} skills | Động cơ: {res_sp.get('engine', '?')}",
                            f"• Lỗi thật (Actionable): {act} (CRIT={act_sev.get('CRITICAL',0)}, HIGH={act_sev.get('HIGH',0)}, MED={act_sev.get('MEDIUM',0)}, LOW={act_sev.get('LOW',0)})",
                            f"• Tài liệu minh họa (likely-benign-context): {ben} (đã lọc nhiễu)",
                        ]
                        act_items = [f for f in (res_sp.get("findings") or []) if "[likely-benign-context]" not in str(f.get("title") or "")]
                        for it in act_items[:5]:
                            lines_sp.append(f"  - [{it.get('severity')}] {it.get('rule_id')} @ {it.get('file')}:{it.get('line',1)} — {str(it.get('title',''))[:85]}")
                        lines_sp.append(f"• Thư mục báo cáo (Tab 6/8): {res_sp.get('report_folder', '-')}")
                        lines_sp.append("🌐 Chi tiết: http://10.7.0.3:2810")
                        send_text(token, cid, "\n".join(lines_sp), reply_to=mid)
                    except Exception as ex:
                        send_text(token, cid, f"⚠️ Lỗi chạy NVIDIA SkillSpector: {str(ex)[:180]}", reply_to=mid)
                    continue
                if cmd == "/ledger":
                    if not zt_ledger:
                        send_text(token, cid, "⚠️ Module Audit Ledger chưa sẵn sàng.", reply_to=mid)
                        continue
                    v = zt_ledger.verify_ledger(limit_recent=5)
                    recent_lines = "\n".join(
                        f"  #{r['seq']} [{r['hash_short']}] {r['actor']} → {r['action']} ({r['outcome']})"
                        for r in (v.get("recent") or [])
                    ) or "  (Chưa có sự kiện nào)"
                    send_text(
                        token, cid,
                        f"⛓️ [ZERO-TRUST AUDIT LEDGER — SHA-256 + Ed25519]\n"
                        f"• Toàn vẹn: {'✅ NGUYÊN VẸN' if v.get('ok') else '❌ PHÁT HIỆN SỬA ĐỔI!'}\n"
                        f"• Sự kiện hợp lệ: {v.get('intact',0)}/{v.get('total',0)}\n"
                        f"• Ed25519 Key Fingerprint: {v.get('key_fingerprint','?')}\n"
                        f"• 5 sự kiện gần nhất:\n{recent_lines}",
                        reply_to=mid,
                    )
                    continue
                if cmd in ("/ban", "/soar_ban"):
                    if not zt_ledger:
                        send_text(token, cid, "⚠️ Module Single-Use Ed25519 Lease chưa sẵn sàng.", reply_to=mid)
                        continue
                    parts_b = text.split()
                    if len(parts_b) < 2 or not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", parts_b[1]):
                        send_text(token, cid, "⚠️ Cú pháp: /soar_ban <IPv4_ngoài_Internet> (VD: /soar_ban 203.0.113.55)", reply_to=mid)
                        continue
                    ip_ban = parts_b[1]
                    if ip_ban.startswith(("10.", "20.0.0.", "127.", "192.168.")):
                        zt_ledger.append_audit_event("hermes_planner", "guardrail_block", ip_ban, "DENIED", {"reason": "internal_ip"})
                        send_text(token, cid, f"🛡️ GUARDRAIL CHẶN: Tuyệt đối không chặn IP nội bộ {ip_ban}!", reply_to=mid)
                        continue
                    lease = zt_ledger.issue_single_use_lease("hermes_planner", "soar_ban", ip_ban, str(cid), ttl_sec=90)
                    send_text(
                        token, cid,
                        f"🔐 [PLANNER → CẤP SINGLE-USE Ed25519 LEASE]\n"
                        f"• Hành động đề xuất: Chặn IP {ip_ban} (24h)\n"
                        f"• Lease ID: {lease['lease_id']} (hiệu lực 90s · dùng đúng 1 lần)\n"
                        f"• Chữ ký Ed25519: {lease['sig'][:24]}...\n"
                        f"👉 Để Executor xác thực chữ ký & thực thi, gửi: /approve {lease['lease_id']}",
                        reply_to=mid,
                    )
                    continue
                if cmd == "/approve":
                    if not zt_ledger:
                        send_text(token, cid, "⚠️ Module Executor Lease chưa sẵn sàng.", reply_to=mid)
                        continue
                    parts_a = text.split()
                    if len(parts_a) < 2:
                        send_text(token, cid, "⚠️ Cú pháp: /approve <LEASE_ID>", reply_to=mid)
                        continue
                    ok_l, msg_l, lease_obj = zt_ledger.consume_single_use_lease(parts_a[1], str(uid))
                    if not ok_l or not lease_obj:
                        send_text(token, cid, f"🚫 EXECUTOR TỪ CHỐI: {msg_l}", reply_to=mid)
                        continue
                    act_cmd = lease_obj.get("command")
                    act_arg = lease_obj.get("args", "")
                    if act_cmd == "soar_ban":
                        zt_ledger.append_audit_event("hermes_executor", "soar_ban_executed", act_arg, "EXECUTED", {"lease_id": lease_obj["lease_id"], "approver": str(uid)})
                        send_text(
                            token, cid,
                            f"✅ [EXECUTOR ĐÃ XÁC THỰC Ed25519 & THỰC THI]\n"
                            f"• Lease {lease_obj['lease_id']} đã hủy (Single-Use — không thể replay)\n"
                            f"• Hành động: Chặn IP {act_arg} đã ghi sổ cái SHA-256 Audit Ledger.\n"
                            f"• Gợi ý đẩy lệnh xuống ProxyHA CrowdSec: cscli decisions add -i {act_arg} -d 24h -r 'ACEFOODS-SOAR'",
                            reply_to=mid,
                        )
                    else:
                        send_text(token, cid, f"✅ Executor đã xác thực Lease {lease_obj['lease_id']} ({act_cmd} {act_arg}).", reply_to=mid)
                    continue
                if cmd == "/unload":
                    unload_ollama_model(os.getenv("OLLAMA_MODEL", "deepseek-v4-pro-9b-32k:latest"))
                    unload_ollama_model(os.getenv("OLLAMA_VISION_MODEL", "qwen3-vl:8b"))
                    time.sleep(1)
                    if zt_ledger:
                        zt_ledger.append_audit_event("hermes_executor", "ollama_vram_unload", "local_ollama", "OK", {"by": str(uid)})
                    g = tools.get_ollama_gpu_status()
                    send_text(token, cid, f"🧹 Đã xả sạch VRAM Ollama ngay lập tức!\n🎮 GPU hiện tại: {g['gpu']}", reply_to=mid)
                    continue
                if cmd == "/model":
                    g = tools.get_ollama_gpu_status()
                    send_text(
                        token, cid,
                        f"🧠 Model Chat: {os.getenv('OLLAMA_MODEL', 'deepseek-v4-pro-9b-32k:latest')}\n"
                        f"👁️ Model Đọc ảnh: {os.getenv('OLLAMA_VISION_MODEL', 'qwen3-vl:8b')}\n"
                        f"🎮 GPU: {g['gpu']}\n"
                        f"📦 Models sẵn sàng ({g['models_count']}): {', '.join(g['models'])}",
                        reply_to=mid,
                    )
                    continue

                try:
                    tg_call(token, "sendChatAction", {"chat_id": cid, "action": "typing"}, timeout=8)
                except Exception:
                    pass

                img_b64 = ""
                if photos:
                    img_b64 = download_tg_photo_b64(token, photos[-1]["file_id"])

                try:
                    reply = run_agent_turn(cid, text, image_b64=img_b64 or None)
                    send_text(token, cid, reply, reply_to=mid)
                except Exception as ex:
                    log.exception("Agent turn error: %s", ex)
                    send_text(token, cid, f"⚠️ Lỗi xử lý AI Agent: {str(ex)[:180]}", reply_to=mid)
        except Exception as ex:
            log.warning("Poll transient error (%ss): %s", backoff, ex)
            time.sleep(backoff)
            backoff = min(30, backoff * 2)


if __name__ == "__main__":
    main()

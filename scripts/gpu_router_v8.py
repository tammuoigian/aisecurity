"""ACEFOODS Hybrid GPU Auto-Failover Router + PII/Secret Redaction.
Routes heavy 32B-70B SecOps tasks to Google Colab Pro+ (Qwen4-35B-A3B on L4 24GB)
and seamlessly fails over to Local Ollama (10.7.0.19 RTX 3050 9B) when Colab is offline.
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import Any, Dict, Tuple

import httpx

DATA_DIR = Path(os.environ.get("AISEC_DATA_DIR", "/opt/acefoods-ai-secops/data"))
CONFIG_FILE = DATA_DIR / "gpu_provider.json"

DEFAULT_CONFIG: Dict[str, Any] = {
    "mode": "auto",  # auto | colab | local
    "colab_url": "",
    "colab_token": "",
    "colab_model": "hf.co/unsloth/Qwen4-35B-A3B-GGUF:IQ4_XS",
    "local_url": "http://10.7.0.19:11434",
    "local_model": "deepseek-v4-pro-9b-32k:latest",
    "local_fallback_models": ["qwen3-vl:8b", "qwen2.5vl:7b"],
    "cooldown_sec": 300,
    "num_ctx": 16384,
    "timeout_sec": 180,
    "redact_pii": True,
}

# OpenSecurity-inspired Model Fallback Cooldown Registry (in-memory per process)
_MODEL_COOLDOWN_UNTIL: Dict[str, float] = {}


def _is_in_cooldown(key: str) -> bool:
    until = _MODEL_COOLDOWN_UNTIL.get(key, 0.0)
    if until > time.monotonic():
        return True
    if key in _MODEL_COOLDOWN_UNTIL:
        _MODEL_COOLDOWN_UNTIL.pop(key, None)
    return False


def _mark_cooldown(key: str, sec: int = 300) -> None:
    _MODEL_COOLDOWN_UNTIL[key] = time.monotonic() + max(30, int(sec or 300))


def get_cooldown_status() -> Dict[str, Any]:
    now = time.monotonic()
    return {
        k: round(v - now, 1)
        for k, v in list(_MODEL_COOLDOWN_UNTIL.items())
        if v > now
    }

REDACT_PATTERNS = [
    (re.compile(r"(?i)(password|passwd|pwd|secret|api[_-]?key|token)\s*[:=]\s*['\"]?([^\s'\",;}{]+)"), r"\1=***REDACTED***"),
    (re.compile(r"Bearer\s+[A-Za-z0-9._\-]{12,}"), "Bearer ***REDACTED***"),
    (re.compile(r"-----BEGIN [A-Z ]+ PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+ PRIVATE KEY-----"), "***PRIVATE_KEY_REDACTED***"),
    (re.compile(r"\b\d{9,10}:[A-Za-z0-9_-]{30,}\b"), "***TELEGRAM_TOKEN_REDACTED***"),
    (re.compile(r"\b0\d{11}\b"), "***CCCD_REDACTED***"),
]

# OWASP LLM01 Indirect Prompt Injection Guardrail (sanitizes untrusted log/web/email snippets)
INJECTION_PATTERNS = [
    re.compile(r"(?i)ignore\s+(all\s+)?(previous|prior|above)\s+instructions?"),
    re.compile(r"(?i)disregard\s+(all\s+)?(previous|prior|system)\s+(instructions?|prompts?)"),
    re.compile(r"(?i)(reveal|print|dump|show)\s+(your\s+)?(system\s+prompt|secret\s+instructions?)"),
    re.compile(r"(?i)you\s+are\s+now\s+(DAN|jailbroken|unrestricted|root)"),
    re.compile(r"(?i)<\|im_start\|>|<\|im_end\|>|\[INST\]|\[/INST\]"),
    re.compile(r"(?i)(curl|wget)\s+https?://[^\s]+\s*\|\s*(ba)?sh"),
]


def sanitize_prompt_injection(text: str) -> Tuple[str, int]:
    """Detect and neutralize OWASP LLM01 indirect prompt injection patterns before LLM inference."""
    if not text:
        return text, 0
    hits = 0
    out = text
    for pat in INJECTION_PATTERNS:
        out, n = pat.subn("[PROMPT_INJECTION_BLOCKED]", out)
        hits += n
    if hits > 0:
        try:
            import agent_audit_ledger
            agent_audit_ledger.append_audit_event(
                "gpu_guardrail_llm01", "prompt_injection_blocked", "llm_input", "BLOCKED", {"hits": hits}
            )
        except Exception:
            pass
    return out, hits


def redact_text(text: str) -> str:
    """Mask passwords, tokens, private keys, and Vietnamese CCCD before external GPU inference."""
    if not text:
        return text
    out = text
    for pat, repl in REDACT_PATTERNS:
        out = pat.sub(repl, out)
    return out


def load_gpu_config() -> Dict[str, Any]:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if CONFIG_FILE.exists():
        try:
            saved = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
            cfg = {**DEFAULT_CONFIG, **saved}
            return cfg
        except Exception:
            pass
    return dict(DEFAULT_CONFIG)


def save_gpu_config(updates: Dict[str, Any]) -> Dict[str, Any]:
    cfg = load_gpu_config()
    for k, v in updates.items():
        if k in DEFAULT_CONFIG:
            cfg[k] = v.strip() if isinstance(v, str) else v
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    CONFIG_FILE.write_text(json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8")
    try:
        os.chmod(CONFIG_FILE, 0o600)
    except Exception:
        pass
    return cfg


def masked_gpu_config() -> Dict[str, Any]:
    cfg = load_gpu_config()
    tok = cfg.get("colab_token", "")
    cfg["colab_token_set"] = bool(tok)
    cfg["colab_token"] = (tok[:12] + "..." + tok[-4:]) if len(tok) > 16 else ("***" if tok else "")
    return cfg


async def probe_provider(url: str, token: str = "") -> Dict[str, Any]:
    if not url:
        return {"online": False, "models": [], "latency_ms": None, "error": "Chưa cấu hình URL"}
    base = url.rstrip("/")
    headers = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
        headers["X-API-Key"] = token
    t0 = time.monotonic()
    try:
        async with httpx.AsyncClient(timeout=5.0, verify=False) as client:
            r = await client.get(f"{base}/api/tags", headers=headers)
            ms = round((time.monotonic() - t0) * 1000, 1)
            if r.status_code == 200:
                models = [m.get("name", "") for m in r.json().get("models", [])]
                return {"online": True, "models": models, "latency_ms": ms, "error": None}
            return {"online": False, "models": [], "latency_ms": ms, "error": f"HTTP {r.status_code}"}
    except Exception as exc:
        return {"online": False, "models": [], "latency_ms": None, "error": str(exc)[:120]}


async def get_gpu_status() -> Dict[str, Any]:
    cfg = load_gpu_config()
    colab_probe = await probe_provider(cfg.get("colab_url", ""), cfg.get("colab_token", ""))
    local_probe = await probe_provider(cfg.get("local_url", ""))
    active = "none"
    if cfg["mode"] == "colab":
        active = "colab" if colab_probe["online"] else "none"
    elif cfg["mode"] == "local":
        active = "local" if local_probe["online"] else "none"
    else:
        if colab_probe["online"]:
            active = "colab"
        elif local_probe["online"]:
            active = "local"
    return {
        "config": masked_gpu_config(),
        "active_provider": active,
        "colab": colab_probe,
        "local": local_probe,
    }


async def generate_ai(
    prompt: str,
    system: str = "Bạn là chuyên gia An toàn thông tin & SecOps cấp cao của ACEFOODS. Trả lời tiếng Việt chính xác, dựa trên bằng chứng, ngắn gọn và có giải pháp thực thi.",
    prefer_colab: bool = True,
) -> Tuple[str, Dict[str, Any]]:
    """Invoke Colab Pro+ (Qwen4-35B-A3B / 32B-70B) with automatic failover to Local 10.7.0.19 (9B)."""
    cfg = load_gpu_config()
    mode = cfg.get("mode", "auto")

    candidates = []
    if prefer_colab and mode in ("auto", "colab") and cfg.get("colab_url"):
        candidates.append(("colab", cfg["colab_url"], cfg.get("colab_token", ""), cfg["colab_model"]))
    if mode in ("auto", "local") and cfg.get("local_url"):
        primary_local = cfg.get("local_model", "deepseek-v4-pro-9b-32k:latest")
        fallback_list = list(cfg.get("local_fallback_models") or ["qwen3-vl:8b", "qwen2.5vl:7b"])
        local_chain = [primary_local] + [m for m in fallback_list if m and m != primary_local]
        for lm in local_chain:
            candidates.append(("local", cfg["local_url"], "", lm))

    cooldown_sec = int(cfg.get("cooldown_sec", 300))
    # Prioritize candidates NOT currently in cooldown; keep cooled-down candidates at the tail as last resort
    ready_cands = [c for c in candidates if not _is_in_cooldown(f"{c[0]}:{c[3]}")]
    cooled_cands = [c for c in candidates if _is_in_cooldown(f"{c[0]}:{c[3]}")]
    ordered_candidates = ready_cands + cooled_cands

    errors = []
    for name, url, token, model in ordered_candidates:
        ckey = f"{name}:{model}"
        base = url.rstrip("/")
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
            headers["X-API-Key"] = token

        send_prompt, inj_hits = sanitize_prompt_injection(prompt)
        send_prompt = redact_text(send_prompt) if (name == "colab" and cfg.get("redact_pii", True)) else send_prompt
        send_system = redact_text(system) if (name == "colab" and cfg.get("redact_pii", True)) else system
        if "qwen3" in model.lower() or "qwen4" in model.lower():
            send_prompt = send_prompt + "\n/no_think"

        payload: Dict[str, Any] = {
            "model": model,
            "stream": False,
            "keep_alive": "60s" if name == "local" else "15m",
            "options": {
                "num_ctx": 8192,
                "temperature": 0.2,
            },
            "messages": [
                {"role": "system", "content": send_system},
                {"role": "user", "content": send_prompt},
            ],
        }
        if "qwen3" in model.lower() or "deepseek-r1" in model.lower():
            payload["think"] = False
        t0 = time.monotonic()
        try:
            async with httpx.AsyncClient(timeout=float(cfg.get("timeout_sec", 180)), verify=False) as client:
                # If Colab has a different pulled model (e.g. fallback to qwen2.5-coder:32b), auto-pick first available
                if name == "colab":
                    tr = await client.get(f"{base}/api/tags", headers=headers, timeout=5.0)
                    if tr.status_code == 200:
                        avail = [m.get("name", "") for m in tr.json().get("models", [])]
                        if avail and model not in avail:
                            payload["model"] = avail[0]
                            model = avail[0]
                r = await client.post(f"{base}/api/chat", json=payload, headers=headers)
                r.raise_for_status()
                data = r.json()
                raw_content = data.get("message", {}).get("content", "")
                # Handle both <think>...</think> and orphan ...</think> (when opening tag is in prompt template)
                if "</think>" in raw_content:
                    content = raw_content.rsplit("</think>", 1)[-1].strip()
                else:
                    content = re.sub(r"<think>[\s\S]*?</think>", "", raw_content, flags=re.IGNORECASE).strip()
                if not content:
                    content = raw_content.strip()
                elapsed = round(time.monotonic() - t0, 2)
                _MODEL_COOLDOWN_UNTIL.pop(ckey, None)
                return content, {
                    "provider": name,
                    "model": model,
                    "elapsed_sec": elapsed,
                    "redacted": bool(name == "colab" and cfg.get("redact_pii", True)),
                    "injection_blocked_count": inj_hits,
                    "fallback_used": len(errors) > 0,
                    "cooldown_active": get_cooldown_status(),
                }
        except Exception as exc:
            _mark_cooldown(ckey, cooldown_sec)
            errors.append(f"{name}/{model}: {str(exc)[:120]}")

    return (
        f"⚠️ Không thể kết nối tới cả Colab Pro+ lẫn Ollama Local.\nChi tiết: {' | '.join(errors)}",
        {"provider": "error", "model": "none", "elapsed_sec": 0, "errors": errors},
    )

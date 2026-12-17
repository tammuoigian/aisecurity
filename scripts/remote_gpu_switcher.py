"""
remote_gpu_switcher.py — AI Security Audit Platform v7.14.0
1-Click Local GPU (RTX 3050 8GB, 0 VND) <-> Remote Google Colab Pro+ GPU (L4 24GB / A100 40-80GB)
Provider Switcher with Bearer-Token Auth & Deterministic Auto-Failover back to Local Ollama.
"""
import json
import urllib.request
from pathlib import Path
from typing import Any, Dict

DEFAULT_CFG: Dict[str, Any] = {
    "active_mode": "local",  # "local" | "colab_pro_plus"
    "local_url": "http://127.0.0.1:11434",
    "remote_url": "",
    "remote_bearer_token": "",
    "remote_model": "qwen2.5-coder:32b",
    "auto_failover": True,
}


def load_gpu_config(cfg_path: Path) -> Dict[str, Any]:
    cfg = dict(DEFAULT_CFG)
    if cfg_path.exists():
        try:
            saved = json.loads(cfg_path.read_text(encoding="utf-8", errors="replace"))
            if isinstance(saved, dict):
                cfg.update(saved)
        except Exception:
            pass
    return cfg


def save_gpu_config(cfg_path: Path, updates: Dict[str, Any]) -> Dict[str, Any]:
    cfg = load_gpu_config(cfg_path)
    for k in ("active_mode", "local_url", "remote_url", "remote_bearer_token", "remote_model", "auto_failover"):
        if k in updates and updates[k] is not None:
            cfg[k] = updates[k]
    if cfg["active_mode"] not in ("local", "colab_pro_plus"):
        cfg["active_mode"] = "local"
    cfg["remote_url"] = str(cfg.get("remote_url") or "").strip().rstrip("/")
    cfg["local_url"] = str(cfg.get("local_url") or "http://127.0.0.1:11434").strip().rstrip("/")
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8")
    return mask_gpu_config(cfg)


def mask_gpu_config(cfg: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(cfg)
    tok = str(out.get("remote_bearer_token") or "")
    out["remote_token_configured"] = bool(tok)
    out["remote_bearer_token"] = (tok[:4] + "****" + tok[-3:]) if len(tok) > 8 else ("****" if tok else "")
    return out


def probe_ollama_endpoint(url: str, bearer_token: str = "", timeout: int = 5) -> Dict[str, Any]:
    url = (url or "").strip().rstrip("/")
    if not url:
        return {"ok": False, "error": "Chưa cấu hình URL endpoint."}
    headers = {"Accept": "application/json"}
    if bearer_token:
        headers["Authorization"] = f"Bearer {bearer_token}"
    try:
        req = urllib.request.Request(f"{url}/api/tags", headers=headers, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        models = [m.get("name") for m in (data.get("models") or []) if m.get("name")]
        return {"ok": True, "url": url, "models_count": len(models), "models": models[:20]}
    except Exception as e:
        return {"ok": False, "url": url, "error": str(e)[:180]}


def resolve_effective_gpu(cfg_path: Path) -> Dict[str, Any]:
    """Return active GPU endpoint; automatically fails over to Local RTX 3050 if Colab Pro+ is offline."""
    cfg = load_gpu_config(cfg_path)
    if cfg["active_mode"] == "colab_pro_plus" and cfg.get("remote_url"):
        pr = probe_ollama_endpoint(cfg["remote_url"], cfg.get("remote_bearer_token", ""), timeout=4)
        if pr.get("ok"):
            return {
                "ok": True,
                "effective_mode": "colab_pro_plus",
                "failover_triggered": False,
                "endpoint": cfg["remote_url"],
                "models": pr.get("models", []),
                "config": mask_gpu_config(cfg),
            }
        if cfg.get("auto_failover", True):
            loc = probe_ollama_endpoint(cfg["local_url"], "", timeout=4)
            return {
                "ok": loc.get("ok", False),
                "effective_mode": "local_failover",
                "failover_triggered": True,
                "failover_reason": f"Colab Pro+ không phản hồi ({pr.get('error', 'timeout')}) -> tự động chuyển về RTX 3050 Local.",
                "endpoint": cfg["local_url"],
                "models": loc.get("models", []),
                "config": mask_gpu_config(cfg),
            }
        return {
            "ok": False,
            "effective_mode": "colab_pro_plus_offline",
            "failover_triggered": False,
            "error": pr.get("error", "Colab Pro+ offline"),
            "config": mask_gpu_config(cfg),
        }

    loc = probe_ollama_endpoint(cfg["local_url"], "", timeout=4)
    return {
        "ok": loc.get("ok", False),
        "effective_mode": "local",
        "failover_triggered": False,
        "endpoint": cfg["local_url"],
        "models": loc.get("models", []),
        "config": mask_gpu_config(cfg),
    }

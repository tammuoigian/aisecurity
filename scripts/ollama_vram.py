"""
ollama_vram.py — AI Security Audit Platform v7.6.1
Instant Ollama VRAM Auto-Unload & GPU Release Helper.

Ensures 100% GPU VRAM is immediately returned (< 1s) to Ollama and sibling systems
as soon as any AI audit task finishes, switches models, errors out, or is stopped.
"""
import json
import os
import urllib.request
from typing import Any, Dict, List

OLLAMA_DEFAULT = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")


def unload_model(model: str, ollama_url: str = OLLAMA_DEFAULT, timeout: int = 8) -> bool:
    """Immediately evict `model` from GPU VRAM using Ollama's official keep_alive=0 API."""
    model = (model or "").strip()
    if not model:
        return False
    url = f"{ollama_url.rstrip('/')}/api/generate"
    payload = json.dumps({"model": model, "prompt": "", "keep_alive": 0, "stream": False}).encode("utf-8")
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            resp.read()
        return True
    except Exception:
        return False


def list_loaded_models(ollama_url: str = OLLAMA_DEFAULT, timeout: int = 4) -> List[str]:
    """Return names of models currently occupying VRAM in Ollama (/api/ps)."""
    try:
        with urllib.request.urlopen(f"{ollama_url.rstrip('/')}/api/ps", timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", "ignore"))
        return [m.get("name") or m.get("model") for m in (data.get("models") or []) if m.get("name") or m.get("model")]
    except Exception:
        return []


def unload_all_loaded_models(ollama_url: str = OLLAMA_DEFAULT) -> Dict[str, Any]:
    """Unload every model currently loaded in Ollama VRAM immediately."""
    loaded = list_loaded_models(ollama_url)
    unloaded = []
    for m in loaded:
        if unload_model(m, ollama_url=ollama_url):
            unloaded.append(m)
    remaining = list_loaded_models(ollama_url)
    return {
        "ok": len(remaining) == 0,
        "unloaded": unloaded,
        "remaining": remaining,
    }

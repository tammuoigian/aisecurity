#!/usr/bin/env python3
"""semantic_dlp.py — CyberServal-inspired Local LLM Semantic DLP Classifier (0đ, On-Premise).

Classifies Vietnamese/English business text, HAR snippets, email previews, or log extracts
for sensitive data leakage (payroll, customer lists, contracts, financials, CCCD/MST, credentials)
using local Ollama (zero bytes leave the LAN) with deterministic regex pre-screening.
"""
from __future__ import annotations

import json
import os
import re
import urllib.request
from typing import Any, Dict, List

OLLAMA_DEFAULT = os.environ.get("OLLAMA_URL", "http://10.7.0.19:11434").rstrip("/")
MODEL_DEFAULT = os.environ.get("AISEC_DLP_MODEL", "deepseek-v4-pro-9b-32k:latest")

DLP_HINTS = {
    "VN_PII": r"(?i)(cccd|cmnd|căn cước|ngày sinh|số điện thoại|\b0[0-9]{11}\b)",
    "FINANCE_PAYROLL": r"(?i)(bảng lương|thực lĩnh|lương cơ bản|số tài khoản|stk|mst|mã số thuế|báo cáo tài chính|công nợ)",
    "CUSTOMER_DATA": r"(?i)(danh sách khách hàng|đại lý|bảng giá sỉ|chiết khấu|crm|hợp đồng mật|phụ lục giá)",
    "CREDENTIALS_SECRET": r"(?i)(password|mật khẩu|connectionstring|api[_-]?key|secret|private key|bearer\s+eyj)",
}


def _heuristic_scan(text: str) -> List[str]:
    hits = []
    for cat, pat in DLP_HINTS.items():
        if re.search(pat, text or ""):
            hits.append(cat)
    return hits


def _strip_think(raw: str) -> str:
    txt = (raw or "").strip()
    if "</think>" in txt:
        txt = txt.rsplit("</think>", 1)[-1].strip()
    return txt


def classify_text_dlp(
    text: str,
    context_channel: str = "generic",
    ollama_url: str = OLLAMA_DEFAULT,
    model: str = MODEL_DEFAULT,
    use_llm: bool = True,
    timeout: int = 45,
) -> Dict[str, Any]:
    """Classify text for DLP sensitivity using regex hints + optional local Ollama semantic reasoning."""
    snippet = (text or "")[:3500]
    hints = _heuristic_scan(snippet)
    if not snippet.strip():
        return {"is_sensitive": False, "risk_level": "NONE", "categories": [], "confidence": 1.0, "engine": "empty"}

    if not use_llm:
        lvl = "HIGH" if "CREDENTIALS_SECRET" in hints else ("MEDIUM" if hints else "LOW")
        return {
            "is_sensitive": bool(hints),
            "risk_level": lvl if hints else "NONE",
            "categories": hints,
            "confidence": 0.7 if hints else 0.9,
            "reason": "Regex pre-screen only",
            "recommended_action": "REVIEW" if hints else "ALLOW",
            "engine": "heuristic",
        }

    prompt = (
        "Bạn là hệ thống AI Semantic DLP (kiểu CyberServal) bảo vệ dữ liệu doanh nghiệp Việt Nam.\n"
        f"Kênh dữ liệu: {context_channel}\n"
        f"Tín hiệu regex sơ bộ: {hints or 'Không có'}\n"
        "Hãy phân tích NGỮ NGHĨA đoạn văn bản sau xem có chứa dữ liệu mật/nhạy cảm "
        "(bảng lương, hợp đồng mật, danh sách khách hàng, công nợ, báo cáo tài chính, CCCD/MST/STK, mật khẩu/secret) hay không.\n"
        "Chỉ trả về ĐÚNG 1 đối tượng JSON hợp lệ, không markdown:\n"
        '{"is_sensitive": true/false, "risk_level": "CRITICAL|HIGH|MEDIUM|LOW|NONE", '
        '"categories": ["..."], "confidence": 0.0-1.0, "reason": "1 câu tiếng Việt ngắn", '
        '"recommended_action": "BLOCK|WARN_REVIEW|MASK|ALLOW"}\n\n'
        f"NỘI DUNG:\n{snippet}"
    )

    payload = json.dumps({
        "model": model,
        "stream": False,
        "keep_alive": "60s",
        "options": {"temperature": 0.0},
        "messages": [{"role": "user", "content": prompt}],
    }).encode("utf-8")

    try:
        req = urllib.request.Request(
            f"{ollama_url.rstrip('/')}/api/chat",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        raw = _strip_think((body.get("message") or {}).get("content", ""))
        m = re.search(r"\{.*\}", raw, flags=re.S)
        if m:
            parsed = json.loads(m.group(0))
            cats = sorted(set((parsed.get("categories") or []) + hints))
            return {
                "is_sensitive": bool(parsed.get("is_sensitive", bool(hints))),
                "risk_level": str(parsed.get("risk_level") or "MEDIUM").upper(),
                "categories": cats,
                "confidence": float(parsed.get("confidence", 0.8)),
                "reason": str(parsed.get("reason") or "")[:240],
                "recommended_action": str(parsed.get("recommended_action") or "WARN_REVIEW").upper(),
                "engine": f"ollama:{model}",
            }
    except Exception as exc:
        return {
            "is_sensitive": bool(hints),
            "risk_level": "HIGH" if "CREDENTIALS_SECRET" in hints else ("MEDIUM" if hints else "LOW"),
            "categories": hints,
            "confidence": 0.65,
            "reason": f"Fallback heuristic ({type(exc).__name__})",
            "recommended_action": "WARN_REVIEW" if hints else "ALLOW",
            "engine": "heuristic_fallback",
        }

    return {
        "is_sensitive": bool(hints),
        "risk_level": "MEDIUM" if hints else "NONE",
        "categories": hints,
        "confidence": 0.6,
        "reason": "Unparseable LLM output; fallback regex",
        "recommended_action": "WARN_REVIEW" if hints else "ALLOW",
        "engine": "heuristic_fallback",
    }

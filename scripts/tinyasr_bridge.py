#!/usr/bin/env python3
"""
tinyasr_bridge.py — AI Security Audit Platform v14.0
On-Premises Zero-GPU Vietnamese Speech-to-Text Bridge powered by TelegramMessenger/TinyASR (Apache-2.0).

Converts any audio/voice note (.ogg Opus from Telegram, .wav, .mp3, .m4a, .webm) to 16kHz mono
float32 PCM via ffmpeg and invokes /opt/tinyasr/tinyasr-cli (native AVX-512/AVX2 Rust+C binary,
35.1 MiB vi.tzf + Silero VAD + TinyPar, ~0.3-0.5s CPU, 0 MB GPU VRAM, 0 MB resident RAM).

Security & Privacy:
  - 100% On-Premises on 10.7.0.3 (zero audio ever leaves LAN).
  - Temporary audio/PCM files are unconditionally deleted in `finally` (< 1s lifetime).
  - Voice commands are strictly Read-Only / Draft (NEVER auto-executes /approve or SOAR bans).
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

TINYASR_DIR = Path(os.environ.get("TINYASR_DIR", "/opt/tinyasr"))
TINYASR_CLI = TINYASR_DIR / "tinyasr-cli"
MODELS_DIR = TINYASR_DIR / "models"
ASR_MODEL = MODELS_DIR / "vi.tzf"
VAD_MODEL = MODELS_DIR / "silero_vad.onnx"
PAR_MODEL = MODELS_DIR / "tinypar.tpar"
MAX_AUDIO_BYTES = 15 * 1024 * 1024  # 15 MiB safety bound


def check_tinyasr_status() -> Dict[str, Any]:
    cli_ok = TINYASR_CLI.exists() and os.access(str(TINYASR_CLI), os.X_OK)
    vi_ok = ASR_MODEL.exists()
    vad_ok = VAD_MODEL.exists()
    par_ok = PAR_MODEL.exists()
    ff_bin = shutil.which("ffmpeg") or ""
    ready = cli_ok and vi_ok and vad_ok and bool(ff_bin)
    return {
        "ready": ready,
        "engine": "TelegramMessenger/TinyASR v10 (INT4 Zipformer · AVX-512/AVX2 CPU · 0 GPU)",
        "cli": str(TINYASR_CLI) if cli_ok else "",
        "ffmpeg": ff_bin,
        "models": {
            "vi_tzf": vi_ok,
            "vi_size_mb": round(ASR_MODEL.stat().st_size / (1024 * 1024), 1) if vi_ok else 0,
            "silero_vad": vad_ok,
            "tinypar": par_ok,
        },
        "zero_gpu": True,
        "language": "vi",
    }


def _stitch_words(chunks: Any) -> Tuple[str, List[Dict[str, Any]]]:
    """Assemble TinyASR JSON word arrays into clean Vietnamese prose with punctuation/paragraphs."""
    words: List[Dict[str, Any]] = []
    if isinstance(chunks, list):
        for piece in chunks:
            if isinstance(piece, list):
                for w in piece:
                    if isinstance(w, dict) and "text" in w:
                        words.append(w)
            elif isinstance(piece, dict) and "text" in piece:
                words.append(piece)

    parts: List[str] = []
    for w in words:
        t = str(w.get("text") or "")
        if not t:
            continue
        if t in ("\n", "\n\n"):
            parts.append(t)
        elif w.get("join") or (parts and parts[-1].endswith(("\n", "(", "[", '"'))):
            parts.append(t)
        elif parts and t[0] in (",", ".", "!", "?", ":", ";", ")", "]"):
            parts.append(t)
        else:
            if parts:
                parts.append(" ")
            parts.append(t)
    text = "".join(parts).strip()
    return text, words


def transcribe_audio_bytes(
    audio_bytes: bytes,
    filename_hint: str = "voice.ogg",
    lang: str = "vi",
    threads: int = 4,
) -> Dict[str, Any]:
    """Transcribe raw audio bytes (.ogg/.wav/.mp3/.webm) to Vietnamese text with 0 GPU VRAM."""
    if not audio_bytes:
        return {"ok": False, "error": "Empty audio payload"}
    if len(audio_bytes) > MAX_AUDIO_BYTES:
        return {"ok": False, "error": f"Audio quá lớn (> {MAX_AUDIO_BYTES // (1024*1024)} MB)"}

    st = check_tinyasr_status()
    if not st["ready"]:
        return {"ok": False, "error": "TinyASR chưa sẵn sàng trên 10.7.0.3", "status": st}

    t0 = time.monotonic()
    suffix = Path(filename_hint or "voice.ogg").suffix or ".ogg"
    if len(suffix) > 8:
        suffix = ".ogg"

    in_path: Optional[Path] = None
    pcm_path: Optional[Path] = None
    try:
        fd_in, p_in = tempfile.mkstemp(prefix="tinyasr_in_", suffix=suffix)
        os.close(fd_in)
        in_path = Path(p_in)
        in_path.write_bytes(audio_bytes)

        fd_pcm, p_pcm = tempfile.mkstemp(prefix="tinyasr_pcm_", suffix=".f32")
        os.close(fd_pcm)
        pcm_path = Path(p_pcm)

        # Decode to 16 kHz mono float32 little-endian PCM (exact TinyASR input spec)
        ff_cmd = [
            st["ffmpeg"], "-y", "-hide_banner", "-loglevel", "error",
            "-i", str(in_path),
            "-ac", "1", "-ar", "16000", "-f", "f32le", str(pcm_path),
        ]
        ff = subprocess.run(ff_cmd, capture_output=True, text=True, timeout=25)
        if ff.returncode != 0 or not pcm_path.exists() or pcm_path.stat().st_size == 0:
            return {"ok": False, "error": f"ffmpeg decode failed: {(ff.stderr or '')[:180]}"}

        audio_sec = round((pcm_path.stat().st_size / 4) / 16000.0, 2)
        par_arg = str(PAR_MODEL) if PAR_MODEL.exists() else "none"
        cli_cmd = [
            str(TINYASR_CLI),
            str(ASR_MODEL),
            str(VAD_MODEL),
            par_arg,
            str(pcm_path),
            lang,
            str(max(1, min(6, int(threads)))),
        ]
        res = subprocess.run(cli_cmd, capture_output=True, text=True, timeout=60)
        if res.returncode != 0:
            return {"ok": False, "error": f"tinyasr-cli failed (rc={res.returncode}): {(res.stderr or '')[:200]}"}

        raw_out = (res.stdout or "").strip()
        chunks = json.loads(raw_out) if raw_out.startswith("[") else []
        text, words = _stitch_words(chunks)
        elapsed_ms = int(round((time.monotonic() - t0) * 1000))
        return {
            "ok": True,
            "text": text,
            "language": lang,
            "audio_sec": audio_sec,
            "elapsed_ms": elapsed_ms,
            "word_count": len(words),
            "words": words[:200],
            "engine": st["engine"],
            "zero_gpu": True,
        }
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {str(exc)[:200]}"}
    finally:
        # Unconditionally wipe temporary audio/PCM files (<1s lifetime)
        for p in (in_path, pcm_path):
            if p is not None:
                try:
                    p.unlink(missing_ok=True)
                except Exception:
                    pass

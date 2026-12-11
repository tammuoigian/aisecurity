#!/usr/bin/env python3
"""
ollama-vram-relay.py — Smart Ollama Reverse Proxy + 100% VRAM Auto-Unload Watchdog for /opt/artex
Listens on <docker0_ip>:11534 and proxies transparently to 127.0.0.1:11434 (Windows Ollama).
Supports streaming SSE/chunked responses with zero overhead.
When ARTEX has 0 in-flight requests for IDLE_UNLOAD_SEC (default 15s), automatically evicts
the model ARTEX loaded via keep_alive=0 so 100% GPU VRAM returns immediately to Ollama & sibling apps.
"""
import http.client
import http.server
import json
import os
import socketserver
import subprocess
import sys
import threading
import time
import urllib.request

UPSTREAM_HOST = os.environ.get("OLLAMA_UPSTREAM_HOST", "127.0.0.1")
UPSTREAM_PORT = int(os.environ.get("OLLAMA_UPSTREAM_PORT", "11434"))
LISTEN_PORT = int(os.environ.get("RELAY_PORT", "11534"))
IDLE_UNLOAD_SEC = int(os.environ.get("ARTEX_VRAM_IDLE_SEC", "15"))

STATE_LOCK = threading.Lock()
STATE = {
    "in_flight": 0,
    "active_models": set(),
    "last_done_ts": 0.0,
    "unload_count": 0,
    "last_unload_at": "",
    "last_unloaded_models": [],
}


def _evict_model(model: str) -> bool:
    ok = False
    for ep, body in (
        ("/api/chat", {"model": model, "messages": [], "keep_alive": 0, "stream": False}),
        ("/api/generate", {"model": model, "prompt": "", "keep_alive": 0, "stream": False}),
    ):
        try:
            req = urllib.request.Request(
                f"http://{UPSTREAM_HOST}:{UPSTREAM_PORT}{ep}",
                data=json.dumps(body).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                resp.read()
                ok = True
        except Exception:
            pass
    return ok


def _watchdog_loop():
    while True:
        time.sleep(2)
        models_to_evict = []
        with STATE_LOCK:
            if STATE["in_flight"] == 0 and STATE["active_models"] and STATE["last_done_ts"] > 0:
                if (time.time() - STATE["last_done_ts"]) >= IDLE_UNLOAD_SEC:
                    models_to_evict = sorted(STATE["active_models"])
                    STATE["active_models"].clear()
        if models_to_evict:
            evicted = []
            for m in models_to_evict:
                if _evict_model(m):
                    evicted.append(m)
            with STATE_LOCK:
                STATE["unload_count"] += 1
                STATE["last_unload_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
                STATE["last_unloaded_models"] = evicted
            print(f"[ARTEX-VRAM-RELAY] Auto-unloaded VRAM after {IDLE_UNLOAD_SEC}s idle: {evicted}", flush=True)


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class OllamaRelayHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass  # Keep systemd journal clean

    def _proxy(self):
        if self.path == "/__relay_status":
            with STATE_LOCK:
                idle = round(time.time() - STATE["last_done_ts"], 1) if STATE["last_done_ts"] else 0.0
                payload = json.dumps({
                    "ok": True,
                    "idle_unload_sec": IDLE_UNLOAD_SEC,
                    "in_flight": STATE["in_flight"],
                    "tracked_models": sorted(STATE["active_models"]),
                    "idle_seconds": idle,
                    "unload_count": STATE["unload_count"],
                    "last_unload_at": STATE["last_unload_at"],
                    "last_unloaded_models": STATE["last_unloaded_models"],
                }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(payload)
            return

        clen = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(clen) if clen > 0 else b""

        is_inference = any(self.path.startswith(p) for p in ("/v1/chat/completions", "/v1/completions", "/api/chat", "/api/generate"))
        model_name = ""
        if is_inference and body:
            try:
                j = json.loads(body.decode("utf-8", errors="ignore"))
                model_name = str(j.get("model") or "").strip()
            except Exception:
                pass

        if is_inference:
            with STATE_LOCK:
                STATE["in_flight"] += 1
                if model_name:
                    STATE["active_models"].add(model_name)

        conn = None
        try:
            conn = http.client.HTTPConnection(UPSTREAM_HOST, UPSTREAM_PORT, timeout=600)
            fwd_headers = {}
            for k, v in self.headers.items():
                kl = k.lower()
                if kl in ("host", "connection", "proxy-connection", "keep-alive", "transfer-encoding"):
                    continue
                fwd_headers[k] = v
            fwd_headers["Host"] = f"{UPSTREAM_HOST}:{UPSTREAM_PORT}"
            fwd_headers["Connection"] = "close"
            if body:
                fwd_headers["Content-Length"] = str(len(body))
            conn.request(self.command, self.path, body=body if body else None, headers=fwd_headers)
            resp = conn.getresponse()

            self.send_response(resp.status, resp.reason)
            is_chunked = False
            for k, v in resp.getheaders():
                kl = k.lower()
                if kl in ("connection", "keep-alive", "proxy-connection"):
                    continue
                if kl == "transfer-encoding" and "chunked" in v.lower():
                    is_chunked = True
                self.send_header(k, v)
            self.send_header("Connection", "close")
            self.end_headers()

            while True:
                chunk = resp.read(8192)
                if not chunk:
                    break
                if is_chunked:
                    self.wfile.write(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
                else:
                    self.wfile.write(chunk)
                self.wfile.flush()
            if is_chunked:
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
        except Exception as ex:
            msg = json.dumps({"error": f"relay error: {ex}"}).encode("utf-8")
            try:
                self.send_response(502)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(msg)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(msg)
            except Exception:
                pass
        finally:
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass
            if is_inference:
                with STATE_LOCK:
                    STATE["in_flight"] = max(0, STATE["in_flight"] - 1)
                    if STATE["in_flight"] == 0:
                        STATE["last_done_ts"] = time.time()

    do_GET = _proxy
    do_POST = _proxy
    do_PUT = _proxy
    do_DELETE = _proxy
    do_HEAD = _proxy
    do_OPTIONS = _proxy


def _get_docker0_ip() -> str:
    for _ in range(60):
        try:
            out = subprocess.check_output(["ip", "-4", "-o", "addr", "show", "docker0"], text=True)
            for part in out.split():
                if "/" in part and part[0].isdigit():
                    return part.split("/")[0]
        except Exception:
            pass
        time.sleep(2)
    raise RuntimeError("docker0 gateway not found")


def main():
    bind_ip = os.environ.get("RELAY_BIND_IP") or _get_docker0_ip()
    threading.Thread(target=_watchdog_loop, daemon=True).start()
    srv = ThreadingHTTPServer((bind_ip, LISTEN_PORT), OllamaRelayHandler)
    print(f"[ARTEX-VRAM-RELAY] Listening on {bind_ip}:{LISTEN_PORT} -> {UPSTREAM_HOST}:{UPSTREAM_PORT} (auto-unload after {IDLE_UNLOAD_SEC}s idle)", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()

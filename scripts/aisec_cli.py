#!/usr/bin/env python3
"""
aisec_cli.py — AI Security Audit Platform v7.13.0
Headless Developer CLI & CI/CD Pull-Request Security Gate (inspired by Strix CLI).
Zero external dependencies (pure Python 3 standard library).

Usage examples:
  python scripts/aisec_cli.py scan ./my-app --mode quick --max-critical 0 --max-high 5
  python scripts/aisec_cli.py xray https://pdf.acefoods.vn --min-grade B
  python scripts/aisec_cli.py gate 2026-12-12_1446_nginx --max-critical 0 --max-high 5
"""
import argparse
import io
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

DEFAULT_URL = os.environ.get("AISEC_URL", "http://10.7.0.19:2810").rstrip("/")
DEFAULT_KEY = os.environ.get("AISEC_API_KEY", "")

GRADE_ORDER = {"F": 0, "D": 1, "C": 2, "B": 3, "A": 4, "A+": 5}


def _api(base_url: str, api_key: str, method: str, path: str, payload=None, timeout: int = 120):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["X-API-Key"] = api_key
    req = urllib.request.Request(f"{base_url}{path}", data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def cmd_gate(args) -> int:
    res = _api(args.url, args.api_key, "POST", "/api/ci/gate", {
        "folder": args.folder,
        "max_critical": args.max_critical,
        "max_high": args.max_high,
    })
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res.get("passed") else 1


def cmd_xray(args) -> int:
    res = _api(args.url, args.api_key, "POST", "/api/web-xray", {"url": args.target_url})
    grade = res.get("header_grade", "F")
    print(f"[AISEC X-RAY] {res.get('url')} -> Score {res.get('header_score')}/100 (Grade {grade}) | Report: {res.get('report_folder')}")
    if GRADE_ORDER.get(grade, 0) < GRADE_ORDER.get(args.min_grade.upper(), 0):
        print(f"[FAIL] Grade {grade} is below required minimum {args.min_grade.upper()}")
        return 1
    print("[PASS] Web X-Ray threshold satisfied.")
    return 0


def cmd_scan(args) -> int:
    p = Path(args.path).expanduser().resolve()
    if not p.is_dir():
        print(f"[ERROR] Directory not found: {p}", file=sys.stderr)
        return 2
    skip_dirs = {".git", "node_modules", ".next", "dist", "build", "venv", ".venv", "__pycache__", "bin", "obj"}
    buf = io.BytesIO()
    count = 0
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, dirs, files in os.walk(p):
            dirs[:] = [d for d in dirs if d not in skip_dirs]
            for fn in files:
                fp = Path(root) / fn
                if fp.stat().st_size > 4 * 1024 * 1024 or count >= 5000:
                    continue
                zf.write(fp, arcname=str(fp.relative_to(p)).replace("\\", "/"))
                count += 1
    info = _api(args.url, args.api_key, "GET", "/api/collector-info")
    tok = info.get("token", "")
    qs = urllib.parse.urlencode({"token": tok, "name": args.name or p.name, "mode": args.mode})
    req = urllib.request.Request(
        f"{args.url}/api/push-source?{qs}",
        data=buf.getvalue(),
        headers={"Content-Type": "application/zip", "X-API-Key": args.api_key},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=120) as resp:
        job = json.loads(resp.read().decode("utf-8", errors="replace"))
    jid = job.get("job_id")
    rtag = job.get("report_tag")
    print(f"[AISEC CLI] Packed {count} files -> Job {jid} (Report: {rtag})")
    for _ in range(180):
        st = _api(args.url, args.api_key, "GET", f"/api/jobs/{jid}")
        if st.get("status") in ("COMPLETED", "FAILED", "STOPPED"):
            print(f"[AISEC CLI] Job {jid} finished: {st.get('status')}")
            break
        time.sleep(2)
    gate = _api(args.url, args.api_key, "POST", "/api/ci/gate", {
        "folder": rtag,
        "max_critical": args.max_critical,
        "max_high": args.max_high,
    })
    print(json.dumps(gate, indent=2, ensure_ascii=False))
    return 0 if gate.get("passed") else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="AI Security Audit Platform v7.13.0 — Headless CI/CD CLI")
    ap.add_argument("--url", default=DEFAULT_URL)
    ap.add_argument("--api-key", default=DEFAULT_KEY)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="Zip & scan a local directory and enforce CI/CD Gate")
    p_scan.add_argument("path")
    p_scan.add_argument("--name", default="")
    p_scan.add_argument("--mode", choices=["quick", "full"], default="quick")
    p_scan.add_argument("--max-critical", type=int, default=0)
    p_scan.add_argument("--max-high", type=int, default=5)
    p_scan.set_defaults(func=cmd_scan)

    p_xray = sub.add_parser("xray", help="Run passive Web X-Ray check on a URL")
    p_xray.add_argument("target_url")
    p_xray.add_argument("--min-grade", default="C")
    p_xray.set_defaults(func=cmd_xray)

    p_gate = sub.add_parser("gate", help="Evaluate CI/CD Quality Gate on an existing report folder")
    p_gate.add_argument("folder")
    p_gate.add_argument("--max-critical", type=int, default=0)
    p_gate.add_argument("--max-high", type=int, default=5)
    p_gate.set_defaults(func=cmd_gate)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

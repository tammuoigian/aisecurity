"""
plugin_store.py — AI Security Audit Platform v7.5.0 (Pha 4)
Yakit-inspired Hot-Reload Plugin Store (YAML & Sandboxed Python Rules)

Allows security engineers to upload, validate, enable/disable, and hot-reload custom
passive or SAST rules in plugins/ directly from Web UI (Port 2810) with ZERO server restart.

Security Sandbox:
  - Python plugins are AST-inspected before saving or loading.
  - Forbidden imports/calls (os, subprocess, sys, socket, shutil, open, eval, exec, __import__)
    are strictly rejected.
  - Only pure analysis builtins + re/json/hashlib are exposed in the execution namespace.
"""
import ast
import hashlib
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple


ALLOWED_PY_IMPORTS = {"re", "json", "math", "hashlib", "datetime"}
FORBIDDEN_CALLS = {
    "eval", "exec", "compile", "__import__", "open", "input", "breakpoint",
    "getattr", "setattr", "delattr", "globals", "locals", "vars",
}
FORBIDDEN_ATTRS = {
    "__subclasses__", "__bases__", "__mro__", "__class__", "__globals__",
    "__builtins__", "__code__", "__import__", "system", "popen", "Popen",
}

SAFE_BUILTINS = {
    "len": len, "str": str, "int": int, "float": float, "bool": bool,
    "list": list, "dict": dict, "set": set, "tuple": tuple,
    "any": any, "all": all, "min": min, "max": max, "sum": sum,
    "sorted": sorted, "enumerate": enumerate, "range": range, "isinstance": isinstance,
}


def validate_python_plugin(code: str) -> Tuple[bool, str]:
    """AST-validate a Python passive plugin before saving or executing."""
    code = (code or "").strip()
    if not code:
        return False, "Plugin code rỗng."
    if len(code) > 40000:
        return False, "Plugin vượt quá kích thước tối đa 40KB."
    try:
        tree = ast.parse(code)
    except SyntaxError as e:
        return False, f"Lỗi cú pháp Python tại dòng {e.lineno}: {e.msg}"

    has_check_flow = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root not in ALLOWED_PY_IMPORTS:
                    return False, f"Sandbox chặn import không được phép: '{alias.name}' (chỉ cho phép: {', '.join(sorted(ALLOWED_PY_IMPORTS))})"
        elif isinstance(node, ast.ImportFrom):
            root = (node.module or "").split(".")[0]
            if root not in ALLOWED_PY_IMPORTS:
                return False, f"Sandbox chặn from-import không được phép: '{node.module}'"
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in FORBIDDEN_CALLS:
                return False, f"Sandbox chặn lời gọi hàm nguy hiểm: '{node.func.id}()'"
            if isinstance(node.func, ast.Attribute) and node.func.attr in FORBIDDEN_ATTRS:
                return False, f"Sandbox chặn thuộc tính nguy hiểm: '.{node.func.attr}'"
        elif isinstance(node, ast.Attribute):
            if node.attr in FORBIDDEN_ATTRS:
                return False, f"Sandbox chặn truy cập thuộc tính nội bộ: '.{node.attr}'"
        elif isinstance(node, ast.FunctionDef) and node.name == "check_flow":
            has_check_flow = True

    if not has_check_flow:
        return False, "Python passive plugin phải định nghĩa hàm `def check_flow(flow: dict) -> list:`"
    return True, "AST Sandbox OK"


def _parse_simple_yaml_plugin(content: str) -> Dict[str, Any]:
    """Parse passive YAML rule (uses PyYAML if installed, else lightweight stdlib parser)."""
    try:
        import yaml  # type: ignore
        d = yaml.safe_load(content)
        return d if isinstance(d, dict) else {}
    except Exception:
        out: Dict[str, Any] = {}
        for line in content.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if ":" in s and not s.startswith("-"):
                k, v = s.split(":", 1)
                out[k.strip()] = v.strip().strip("'\"")
        return out


def validate_yaml_plugin(content: str) -> Tuple[bool, str, Dict[str, Any]]:
    content = (content or "").strip()
    if not content:
        return False, "YAML rỗng.", {}
    if len(content) > 60000:
        return False, "YAML vượt quá 60KB.", {}
    # Reject dangerous YAML tags (!!python/object etc.)
    if re.search(r"!!python|!python", content, re.I):
        return False, "Sandbox chặn thẻ YAML nguy hiểm (!!python).", {}

    parsed = _parse_simple_yaml_plugin(content)
    # Two supported YAML plugin kinds:
    # 1. Semgrep SAST rule (contains 'rules:' block)
    if re.search(r"^rules\s*:", content, re.M):
        if not re.search(r"id\s*:", content) or not re.search(r"message\s*:", content):
            return False, "Semgrep YAML rule phải có trường 'id:' và 'message:'.", {}
        return True, "Semgrep YAML Rule OK", {"kind": "semgrep_yaml", "id": parsed.get("id", "semgrep-plugin")}

    # 2. Passive Flow YAML rule (id, title, severity, pattern, target_field)
    if not parsed.get("id") or not parsed.get("pattern"):
        return False, "Passive YAML rule phải có các trường 'id:', 'title:', 'severity:', 'pattern:'.", {}
    try:
        re.compile(str(parsed["pattern"]))
    except re.error as e:
        return False, f"Regex trong trường 'pattern' không hợp lệ: {e}", {}
    return True, "Passive YAML Rule OK", {"kind": "passive_yaml", **parsed}


def _meta_file(plugins_dir: Path) -> Path:
    return Path(plugins_dir) / "_registry.json"


def _load_registry(plugins_dir: Path) -> Dict[str, Any]:
    mf = _meta_file(plugins_dir)
    if mf.exists():
        try:
            return json.loads(mf.read_text("utf-8", errors="ignore"))
        except Exception:
            pass
    return {"disabled": []}


def _save_registry(plugins_dir: Path, reg: Dict[str, Any]) -> None:
    plugins_dir = Path(plugins_dir)
    plugins_dir.mkdir(parents=True, exist_ok=True)
    _meta_file(plugins_dir).write_text(json.dumps(reg, indent=2, ensure_ascii=False), encoding="utf-8")


def list_plugins(plugins_dir: Path) -> List[Dict[str, Any]]:
    plugins_dir = Path(plugins_dir)
    plugins_dir.mkdir(parents=True, exist_ok=True)
    reg = _load_registry(plugins_dir)
    disabled = set(reg.get("disabled") or [])
    items = []
    for p in sorted(plugins_dir.iterdir()):
        if not p.is_file() or p.name.startswith("_"):
            continue
        ext = p.suffix.lower()
        if ext not in (".py", ".yaml", ".yml"):
            continue
        content = p.read_text("utf-8", errors="ignore")
        if ext == ".py":
            ok, msg = validate_python_plugin(content)
            kind = "passive_python"
        else:
            ok, msg, info = validate_yaml_plugin(content)
            kind = info.get("kind", "passive_yaml")
        items.append({
            "filename": p.name,
            "kind": kind,
            "enabled": (p.name not in disabled) and ok,
            "valid": ok,
            "validation_msg": msg,
            "size_bytes": p.stat().st_size,
            "sha256": hashlib.sha256(content.encode("utf-8")).hexdigest()[:12],
            "updated_at": datetime.fromtimestamp(p.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
            "content": content,
        })
    return items


def save_plugin(plugins_dir: Path, filename: str, content: str, enable: bool = True) -> Dict[str, Any]:
    plugins_dir = Path(plugins_dir)
    plugins_dir.mkdir(parents=True, exist_ok=True)
    clean_name = re.sub(r"[^a-zA-Z0-9._-]+", "_", Path(filename).name)[:64]
    if not clean_name.endswith((".py", ".yaml", ".yml")) or clean_name.startswith("_"):
        raise ValueError("Tên file plugin phải có đuôi .py, .yaml hoặc .yml")

    if clean_name.endswith(".py"):
        ok, msg = validate_python_plugin(content)
    else:
        ok, msg, _ = validate_yaml_plugin(content)
    if not ok:
        raise ValueError(f"Sandbox từ chối plugin '{clean_name}': {msg}")

    target = plugins_dir / clean_name
    target.write_text(content, encoding="utf-8")

    reg = _load_registry(plugins_dir)
    disabled = set(reg.get("disabled") or [])
    if enable:
        disabled.discard(clean_name)
    else:
        disabled.add(clean_name)
    reg["disabled"] = sorted(disabled)
    _save_registry(plugins_dir, reg)

    return next(p for p in list_plugins(plugins_dir) if p["filename"] == clean_name)


def toggle_plugin(plugins_dir: Path, filename: str, enabled: bool) -> Dict[str, Any]:
    plugins_dir = Path(plugins_dir)
    clean_name = Path(filename).name
    if not (plugins_dir / clean_name).exists():
        raise FileNotFoundError(f"Plugin not found: {clean_name}")
    reg = _load_registry(plugins_dir)
    disabled = set(reg.get("disabled") or [])
    if enabled:
        disabled.discard(clean_name)
    else:
        disabled.add(clean_name)
    reg["disabled"] = sorted(disabled)
    _save_registry(plugins_dir, reg)
    return next(p for p in list_plugins(plugins_dir) if p["filename"] == clean_name)


def delete_plugin(plugins_dir: Path, filename: str) -> bool:
    plugins_dir = Path(plugins_dir)
    clean_name = Path(filename).name
    target = plugins_dir / clean_name
    if target.exists() and not clean_name.startswith("_"):
        target.unlink()
        reg = _load_registry(plugins_dir)
        reg["disabled"] = [x for x in (reg.get("disabled") or []) if x != clean_name]
        _save_registry(plugins_dir, reg)
        return True
    return False


def load_active_passive_plugins(plugins_dir: Path) -> List[Callable[[Dict[str, Any]], List[Dict[str, Any]]]]:
    """
    Hot-load all enabled & sandbox-validated passive plugins (.py and passive .yaml)
    on demand — zero restart required.
    """
    callables: List[Callable[[Dict[str, Any]], List[Dict[str, Any]]]] = []
    for item in list_plugins(plugins_dir):
        if not item["enabled"] or not item["valid"]:
            continue
        content = item["content"]
        if item["kind"] == "passive_python":
            ns = {"__builtins__": SAFE_BUILTINS, "re": re, "json": json, "hashlib": hashlib}
            try:
                exec(compile(content, item["filename"], "exec"), ns, ns)
                fn = ns.get("check_flow")
                if callable(fn):
                    callables.append(fn)
            except Exception:
                continue
        elif item["kind"] == "passive_yaml":
            parsed = _parse_simple_yaml_plugin(content)
            try:
                rx = re.compile(str(parsed["pattern"]), re.I)
                field = str(parsed.get("target_field") or "resp_body").lower()
                rule_id = str(parsed.get("id") or item["filename"])
                title = str(parsed.get("title") or rule_id)
                sev = str(parsed.get("severity") or "MEDIUM").upper()
                asvs = str(parsed.get("asvs_chapter") or "V14")
                ctrl = str(parsed.get("control_id") or "V14.1")
                rem = str(parsed.get("remediation") or "")

                def _make_yaml_runner(_rx, _field, _rid, _title, _sev, _asvs, _ctrl, _rem):
                    def _run(flow: Dict[str, Any]) -> List[Dict[str, Any]]:
                        if _field == "url":
                            hay = str(flow.get("url") or "")
                        elif _field == "resp_headers":
                            hay = json.dumps(flow.get("resp_headers") or {})
                        else:
                            hay = str(flow.get("resp_body") or "")
                        m = _rx.search(hay)
                        if m:
                            return [{
                                "rule_id": _rid,
                                "severity": _sev,
                                "asvs_chapter": _asvs,
                                "control_id": _ctrl,
                                "title": _title,
                                "evidence": f"Plugin regex match: {m.group(0)[:60]}",
                                "remediation": _rem,
                            }]
                        return []
                    return _run

                callables.append(_make_yaml_runner(rx, field, rule_id, title, sev, asvs, ctrl, rem))
            except Exception:
                continue
    return callables

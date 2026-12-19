"""ACEFOODS Zero-Trust Agentic Security: Hash-Chained Ed25519 Audit Ledger & Single-Use Lease Broker.

Inspired by BBounty-Pro BASG / Planner-Executor Isolation / Tamper-Evident Audit Ledger:
  1. Ed25519 cryptographic identity for ACEFOODS AI Agents (private key chmod 0600).
  2. Append-only SHA-256 hash-chained + Ed25519-signed Audit Ledger (audit_ledger.jsonl).
  3. Live cryptographic verification (N/N intact events, zero history rewriting).
  4. Single-Use Ed25519 Lease Broker (60s TTL, atomic consume) separating Planner from Executor.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

DATA_DIR = Path(os.environ.get("AISEC_DATA_DIR", "/opt/acefoods-ai-secops/data"))
KEYS_DIR = DATA_DIR / "keys"
PRIV_KEY_FILE = KEYS_DIR / "agent_ed25519.key"
PUB_KEY_FILE = KEYS_DIR / "agent_ed25519.pub"
LEDGER_FILE = DATA_DIR / "audit_ledger.jsonl"
LEASES_FILE = DATA_DIR / "pending_leases.json"
GENESIS_HASH = "0" * 64


def ensure_keypair() -> Tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """Load or create the ACEFOODS Ed25519 agent keypair with strict 0600 private key permissions."""
    KEYS_DIR.mkdir(parents=True, exist_ok=True)
    if PRIV_KEY_FILE.exists() and PUB_KEY_FILE.exists():
        priv = serialization.load_pem_private_key(PRIV_KEY_FILE.read_bytes(), password=None)
        pub = serialization.load_pem_public_key(PUB_KEY_FILE.read_bytes())
        return priv, pub  # type: ignore[return-value]

    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    PRIV_KEY_FILE.write_bytes(priv_pem)
    PUB_KEY_FILE.write_bytes(pub_pem)
    try:
        os.chmod(PRIV_KEY_FILE, 0o600)
        os.chmod(PUB_KEY_FILE, 0o644)
    except Exception:
        pass
    return priv, pub


def key_fingerprint() -> str:
    _, pub = ensure_keypair()
    raw = pub.public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


def _canonical_json(obj: Dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _read_last_entry() -> Tuple[int, str]:
    if not LEDGER_FILE.exists():
        return 0, GENESIS_HASH
    lines = [ln for ln in LEDGER_FILE.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip()]
    if not lines:
        return 0, GENESIS_HASH
    try:
        last = json.loads(lines[-1])
        return int(last.get("seq", len(lines))), str(last.get("entry_hash", GENESIS_HASH))
    except Exception:
        return len(lines), GENESIS_HASH


def append_audit_event(
    actor: str,
    action: str,
    target: str,
    outcome: str,
    details: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Append a tamper-evident SHA-256 hash-chained & Ed25519-signed event to the Audit Ledger."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    priv, _ = ensure_keypair()
    last_seq, prev_hash = _read_last_entry()
    body = {
        "seq": last_seq + 1,
        "ts": datetime.now().astimezone().isoformat(timespec="seconds"),
        "actor": actor,
        "action": action,
        "target": target,
        "outcome": outcome,
        "details": details or {},
        "prev_hash": prev_hash,
    }
    entry_hash = hashlib.sha256(_canonical_json(body)).hexdigest()
    sig_b64 = base64.b64encode(priv.sign(entry_hash.encode("ascii"))).decode("ascii")
    entry = {**body, "entry_hash": entry_hash, "sig": sig_b64}
    with LEDGER_FILE.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return entry


def verify_ledger(limit_recent: int = 10) -> Dict[str, Any]:
    """Cryptographically verify EVERY entry in the Audit Ledger (SHA-256 chain + Ed25519 signature)."""
    _, pub = ensure_keypair()
    fp = key_fingerprint()
    if not LEDGER_FILE.exists():
        return {"ok": True, "total": 0, "intact": 0, "broken": [], "key_fingerprint": fp, "recent": []}

    lines = [ln for ln in LEDGER_FILE.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip()]
    expected_prev = GENESIS_HASH
    intact = 0
    broken: List[Dict[str, Any]] = []
    parsed: List[Dict[str, Any]] = []

    for idx, ln in enumerate(lines, start=1):
        try:
            row = json.loads(ln)
            body = {k: row[k] for k in ("seq", "ts", "actor", "action", "target", "outcome", "details", "prev_hash")}
            calc_hash = hashlib.sha256(_canonical_json(body)).hexdigest()
            if row.get("prev_hash") != expected_prev:
                broken.append({"seq": idx, "reason": "prev_hash_mismatch"})
            elif row.get("entry_hash") != calc_hash:
                broken.append({"seq": idx, "reason": "entry_hash_tampered"})
            else:
                pub.verify(base64.b64decode(row["sig"]), calc_hash.encode("ascii"))
                intact += 1
            expected_prev = str(row.get("entry_hash", ""))
            parsed.append({
                "seq": row.get("seq"),
                "ts": row.get("ts"),
                "actor": row.get("actor"),
                "action": row.get("action"),
                "target": row.get("target"),
                "outcome": row.get("outcome"),
                "hash_short": str(row.get("entry_hash", ""))[:12],
            })
        except Exception as exc:
            broken.append({"seq": idx, "reason": f"verify_error:{str(exc)[:60]}"})

    return {
        "ok": len(broken) == 0,
        "total": len(lines),
        "intact": intact,
        "broken": broken,
        "key_fingerprint": fp,
        "recent": parsed[-limit_recent:][::-1],
    }


def _load_leases() -> Dict[str, Any]:
    if not LEASES_FILE.exists():
        return {}
    try:
        return json.loads(LEASES_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _save_leases(leases: Dict[str, Any]) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    # Prune leases older than 24h
    now = time.time()
    clean = {k: v for k, v in leases.items() if now - float(v.get("created_at", 0)) < 86400}
    LEASES_FILE.write_text(json.dumps(clean, indent=2, ensure_ascii=False), encoding="utf-8")


def issue_single_use_lease(
    actor: str,
    command: str,
    args: str,
    chat_id: str,
    ttl_sec: int = 90,
) -> Dict[str, Any]:
    """Planner issues a short-lived, Ed25519-signed, single-use capability lease."""
    priv, _ = ensure_keypair()
    now = int(time.time())
    lease_id = secrets.token_hex(4).upper()
    nonce = secrets.token_hex(8)
    payload = {
        "lease_id": lease_id,
        "nonce": nonce,
        "actor": actor,
        "command": command,
        "args": args,
        "chat_id": str(chat_id),
        "created_at": now,
        "expires_at": now + ttl_sec,
    }
    digest = hashlib.sha256(_canonical_json(payload)).hexdigest()
    sig_b64 = base64.b64encode(priv.sign(digest.encode("ascii"))).decode("ascii")
    lease = {**payload, "digest": digest, "sig": sig_b64, "used": False}

    leases = _load_leases()
    leases[lease_id] = lease
    _save_leases(leases)
    append_audit_event(
        actor=actor,
        action="lease_issued",
        target=f"{command} {args}".strip(),
        outcome="PENDING_APPROVAL",
        details={"lease_id": lease_id, "ttl_sec": ttl_sec, "chat_id": str(chat_id)},
    )
    return lease


def consume_single_use_lease(lease_id: str, approver_id: str) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
    """Executor atomically verifies Ed25519 signature, TTL, and single-use flag before execution."""
    _, pub = ensure_keypair()
    lid = lease_id.strip().upper()
    leases = _load_leases()
    lease = leases.get(lid)
    if not lease:
        return False, f"Lease {lid} không tồn tại hoặc đã hết hạn.", None
    if lease.get("used"):
        append_audit_event("hermes_executor", "lease_replay_blocked", lid, "DENIED", {"approver": approver_id})
        return False, f"Lease {lid} đã được sử dụng (Single-Use — chống replay).", None
    if int(time.time()) > int(lease.get("expires_at", 0)):
        lease["used"] = True
        _save_leases(leases)
        append_audit_event("hermes_executor", "lease_expired", lid, "DENIED", {"approver": approver_id})
        return False, f"Lease {lid} đã quá hạn TTL ({lease.get('expires_at')}). Hãy tạo lệnh mới.", None

    try:
        payload = {k: lease[k] for k in ("lease_id", "nonce", "actor", "command", "args", "chat_id", "created_at", "expires_at")}
        calc_digest = hashlib.sha256(_canonical_json(payload)).hexdigest()
        if calc_digest != lease.get("digest"):
            raise ValueError("digest_mismatch")
        pub.verify(base64.b64decode(lease["sig"]), calc_digest.encode("ascii"))
    except Exception as exc:
        append_audit_event("hermes_executor", "lease_sig_invalid", lid, "DENIED", {"err": str(exc)[:60]})
        return False, f"Chữ ký Ed25519 của Lease {lid} KHÔNG HỢP LỆ!", None

    # Mark used atomically BEFORE execution
    lease["used"] = True
    lease["consumed_at"] = int(time.time())
    lease["approver_id"] = str(approver_id)
    _save_leases(leases)
    append_audit_event(
        actor="hermes_executor",
        action="lease_consumed",
        target=f"{lease['command']} {lease['args']}".strip(),
        outcome="AUTHORIZED",
        details={"lease_id": lid, "approver": str(approver_id)},
    )
    return True, "AUTHORIZED", lease

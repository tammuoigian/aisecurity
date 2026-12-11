"""
evidence_signer.py — AI Security Audit Platform v7.6.0 (Pha 1 — inspired by 0security spec/evidence-v1)
Cryptographically Signed Evidence Bundles (Ed25519) + Tamper-Evident SHA-256 Manifest.

Creates and verifies `12_evidence_signed_bundle.json` inside any audit report folder:
  - Computes SHA-256 of every audit artifact file in the folder (excluding the bundle itself)
  - Signs the canonical JSON manifest with an Ed25519 private key (via paramiko/cryptography or
    HMAC-SHA256 fallback if Ed25519 crypto backend is unavailable)
  - Verifies integrity & signature with 1-click tamper detection (any 1-byte edit -> TAMPERED)

100% Defensive-Only | Zero Source-Code Leakage.
"""
import base64
import hashlib
import hmac
import json
import secrets
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional

BUNDLE_FILENAME = "12_evidence_signed_bundle.json"

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    from cryptography.hazmat.primitives import serialization
    HAS_ED25519 = True
except Exception:
    HAS_ED25519 = False


def _ensure_signing_keys(keys_dir: Path) -> Dict[str, Any]:
    keys_dir = Path(keys_dir)
    keys_dir.mkdir(parents=True, exist_ok=True)
    if HAS_ED25519:
        priv_path = keys_dir / "evidence_signing_ed25519.pem"
        pub_path = keys_dir / "evidence_signing_ed25519.pub.pem"
        if not priv_path.exists():
            priv = Ed25519PrivateKey.generate()
            priv_pem = priv.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            pub_pem = priv.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            priv_path.write_bytes(priv_pem)
            pub_path.write_bytes(pub_pem)
        else:
            priv = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
            pub_pem = pub_path.read_bytes() if pub_path.exists() else priv.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        pub_fp = hashlib.sha256(pub_pem).hexdigest()[:16]
        return {"algorithm": "Ed25519", "priv": priv, "pub_pem": pub_pem.decode("utf-8"), "key_id": f"ed25519:{pub_fp}"}

    # Fallback: local HMAC-SHA256 signing key
    sec_path = keys_dir / "evidence_signing_hmac.key"
    if not sec_path.exists():
        sec_path.write_text(secrets.token_hex(32), encoding="utf-8")
    secret_bytes = bytes.fromhex(sec_path.read_text("utf-8").strip())
    key_id = "hmac-sha256:" + hashlib.sha256(secret_bytes).hexdigest()[:16]
    return {"algorithm": "HMAC-SHA256", "secret": secret_bytes, "pub_pem": "", "key_id": key_id}


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _canonical_bytes(manifest: Dict[str, Any]) -> bytes:
    return json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign_report_folder(folder: Path, keys_dir: Path, signer: str = "ai-security-audit-v7.6") -> Dict[str, Any]:
    """Build SHA-256 manifest of all report artifacts and sign with Ed25519."""
    folder = Path(folder)
    if not folder.exists() or not folder.is_dir():
        raise FileNotFoundError(f"Report folder not found: {folder}")

    artifacts = []
    for p in sorted(folder.iterdir()):
        if not p.is_file() or p.name == BUNDLE_FILENAME:
            continue
        artifacts.append({
            "filename": p.name,
            "size_bytes": p.stat().st_size,
            "sha256": _file_sha256(p),
        })

    key_info = _ensure_signing_keys(keys_dir)
    manifest = {
        "schema": "aisec-evidence-bundle-v1",
        "folder": folder.name,
        "signed_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "signer": signer,
        "key_id": key_info["key_id"],
        "algorithm": key_info["algorithm"],
        "artifact_count": len(artifacts),
        "artifacts": artifacts,
    }
    payload = _canonical_bytes(manifest)
    manifest_sha256 = hashlib.sha256(payload).hexdigest()

    if key_info["algorithm"] == "Ed25519":
        sig_bytes = key_info["priv"].sign(payload)
    else:
        sig_bytes = hmac.new(key_info["secret"], payload, hashlib.sha256).digest()

    bundle = {
        "manifest": manifest,
        "manifest_sha256": manifest_sha256,
        "signature_b64": base64.b64encode(sig_bytes).decode("ascii"),
        "public_key_pem": key_info["pub_pem"],
    }
    (folder / BUNDLE_FILENAME).write_text(json.dumps(bundle, indent=2, ensure_ascii=False), encoding="utf-8")
    return {
        "ok": True,
        "bundle_file": BUNDLE_FILENAME,
        "algorithm": key_info["algorithm"],
        "key_id": key_info["key_id"],
        "artifact_count": len(artifacts),
        "manifest_sha256": manifest_sha256,
        "signed_at": manifest["signed_at"],
    }


def verify_report_folder(folder: Path, keys_dir: Path) -> Dict[str, Any]:
    """Verify Ed25519 signature and every artifact's SHA-256 against the signed bundle."""
    folder = Path(folder)
    bf = folder / BUNDLE_FILENAME
    if not bf.exists():
        return {"verified": False, "status": "UNSIGNED", "reason": f"Chưa ký số (không tìm thấy {BUNDLE_FILENAME})."}

    try:
        bundle = json.loads(bf.read_text("utf-8"))
        manifest = bundle["manifest"]
        sig_bytes = base64.b64decode(bundle["signature_b64"])
    except Exception as ex:
        return {"verified": False, "status": "CORRUPT", "reason": f"Lỗi đọc bundle: {ex}"}

    payload = _canonical_bytes(manifest)
    computed_sha = hashlib.sha256(payload).hexdigest()
    if computed_sha != bundle.get("manifest_sha256"):
        return {"verified": False, "status": "TAMPERED_MANIFEST", "reason": "SHA-256 của manifest không khớp!"}

    algo = manifest.get("algorithm", "")
    key_info = _ensure_signing_keys(keys_dir)
    sig_ok = False
    if algo == "Ed25519" and HAS_ED25519:
        try:
            pub_pem = (bundle.get("public_key_pem") or key_info["pub_pem"]).encode("utf-8")
            pub_key = serialization.load_pem_public_key(pub_pem)
            pub_key.verify(sig_bytes, payload)
            sig_ok = True
        except Exception:
            sig_ok = False
    elif algo == "HMAC-SHA256" and "secret" in key_info:
        expected = hmac.new(key_info["secret"], payload, hashlib.sha256).digest()
        sig_ok = hmac.compare_digest(expected, sig_bytes)

    if not sig_ok:
        return {"verified": False, "status": "INVALID_SIGNATURE", "reason": "Chữ ký số không hợp lệ (có dấu hiệu giả mạo)!"}

    tampered_files = []
    missing_files = []
    for item in manifest.get("artifacts", []):
        fp = folder / item["filename"]
        if not fp.exists():
            missing_files.append(item["filename"])
        elif _file_sha256(fp) != item["sha256"]:
            tampered_files.append(item["filename"])

    if tampered_files or missing_files:
        return {
            "verified": False,
            "status": "TAMPERED_ARTIFACTS",
            "reason": f"Phát hiện file bị sửa/xóa sau khi ký! Sửa: {tampered_files} | Thiếu: {missing_files}",
            "tampered_files": tampered_files,
            "missing_files": missing_files,
        }

    return {
        "verified": True,
        "status": "VERIFIED_OK",
        "algorithm": algo,
        "key_id": manifest.get("key_id"),
        "signed_at": manifest.get("signed_at"),
        "artifact_count": len(manifest.get("artifacts", [])),
        "manifest_sha256": computed_sha,
        "reason": f"Toàn vẹn 100% ({len(manifest.get('artifacts', []))} tệp khớp SHA-256 & chữ ký {algo} hợp lệ).",
    }

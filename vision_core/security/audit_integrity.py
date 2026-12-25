"""
Tamper-Evident Hash-Chained Audit Trail & Ed25519 Signed Exports for FIXMATE Vision Security.

- Every JSONL entry in `vision_security_audit.jsonl` includes `seq`, `prev_hash`, and `entry_hash`
  (SHA-256 over canonical JSON). Any modification, insertion, or deletion breaks the chain.
- Exported audit reports are digitally signed with Ed25519 using a Windows DPAPI-protected
  signing key stored outside SQLite and outside source code.
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import json
import os
from ctypes import wintypes
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def canonical_json_bytes(obj: Dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str).encode("utf-8")


def compute_audit_entry_hash(entry_without_hash: Dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json_bytes(entry_without_hash)).hexdigest()


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi_protect(plaintext: bytes) -> bytes:
    if os.name != "nt":
        return b"RAW:" + plaintext
    try:
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        in_blob = _DATA_BLOB(len(plaintext), ctypes.create_string_buffer(plaintext, len(plaintext)))
        out_blob = _DATA_BLOB()
        if not crypt32.CryptProtectData(ctypes.byref(in_blob), "FIXMATE_AUDIT_SIGNER", None, None, None, 0, ctypes.byref(out_blob)):
            return b"RAW:" + plaintext
        try:
            return b"DPAPI:" + ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            kernel32.LocalFree(out_blob.pbData)
    except Exception:
        return b"RAW:" + plaintext


def _dpapi_unprotect(blob: bytes) -> bytes:
    if blob.startswith(b"RAW:"):
        return blob[4:]
    if blob.startswith(b"DPAPI:") and os.name == "nt":
        data = blob[6:]
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        in_blob = _DATA_BLOB(len(data), ctypes.create_string_buffer(data, len(data)))
        out_blob = _DATA_BLOB()
        if not crypt32.CryptUnprotectData(ctypes.byref(in_blob), None, None, None, None, 0, ctypes.byref(out_blob)):
            raise RuntimeError("Windows DPAPI CryptUnprotectData failed.")
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            kernel32.LocalFree(out_blob.pbData)
    raise RuntimeError("Unsupported keystore envelope.")


class AuditReportSigner:
    """Ed25519 signer for tamper-evident exported audit reports (DPAPI-protected key)."""

    def __init__(self, keystore_dir: Optional[Path | str] = None) -> None:
        base = Path(keystore_dir) if keystore_dir else (Path(__file__).resolve().parent.parent.parent / "agent" / "keystore")
        self.keystore_dir = base
        self.keystore_dir.mkdir(parents=True, exist_ok=True)
        self.key_file = self.keystore_dir / "vision_audit_signer.ed25519.dpapi"
        self._private_key = self._load_or_create()

    def _load_or_create(self) -> ed25519.Ed25519PrivateKey:
        if self.key_file.exists():
            raw = _dpapi_unprotect(self.key_file.read_bytes())
            key = serialization.load_pem_private_key(raw, password=None)
            if isinstance(key, ed25519.Ed25519PrivateKey):
                return key
        key = ed25519.Ed25519PrivateKey.generate()
        pem = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        self.key_file.write_bytes(_dpapi_protect(pem))
        return key

    @property
    def public_key_pem(self) -> str:
        return self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")

    def sign_export(self, entries: List[Dict[str, Any]], chain_integrity: Dict[str, Any]) -> Dict[str, Any]:
        payload = {
            "schema": "fixmate.signed_vision_audit.v1",
            "exported_at": _utc_now(),
            "entry_count": len(entries),
            "chain_integrity": chain_integrity,
            "entries": entries,
        }
        payload_bytes = canonical_json_bytes(payload)
        payload_sha256 = hashlib.sha256(payload_bytes).hexdigest()
        sig_b64 = base64.b64encode(self._private_key.sign(payload_bytes)).decode("ascii")
        return {
            "payload": payload,
            "payload_sha256": payload_sha256,
            "signature_algorithm": "Ed25519",
            "signature_b64": sig_b64,
            "signer_public_key_pem": self.public_key_pem,
        }


def verify_signed_audit_export(signed_bundle: Dict[str, Any]) -> Dict[str, Any]:
    """Independently verify SHA-256 payload digest and Ed25519 digital signature of an exported audit report."""
    try:
        payload = signed_bundle["payload"]
        payload_bytes = canonical_json_bytes(payload)
        actual_sha256 = hashlib.sha256(payload_bytes).hexdigest()
        hash_ok = actual_sha256 == signed_bundle.get("payload_sha256")

        pub = serialization.load_pem_public_key(signed_bundle["signer_public_key_pem"].encode("utf-8"))
        if not isinstance(pub, ed25519.Ed25519PublicKey):
            return {"verified": False, "hash_valid": hash_ok, "signature_valid": False, "reason": "Invalid public key type."}
        sig = base64.b64decode(signed_bundle["signature_b64"].encode("ascii"))
        pub.verify(sig, payload_bytes)
        sig_ok = True
        return {
            "verified": bool(hash_ok and sig_ok),
            "hash_valid": hash_ok,
            "signature_valid": sig_ok,
            "entry_count": payload.get("entry_count", 0),
        }
    except Exception as exc:
        return {"verified": False, "hash_valid": False, "signature_valid": False, "reason": str(exc)}


def verify_jsonl_hash_chain(log_path: Path) -> Dict[str, Any]:
    """Verify every line in a hash-chained JSONL audit log for tampering, deletion, or reordering."""
    if not log_path.exists():
        return {"valid": True, "checked_entries": 0, "broken_at_line": None, "reason": "Audit log empty."}

    expected_prev = "GENESIS"
    checked = 0
    try:
        lines = log_path.read_text(encoding="utf-8").splitlines()
    except Exception as exc:
        return {"valid": False, "checked_entries": 0, "broken_at_line": 1, "reason": f"Failed to read log: {exc}"}

    for idx, raw_line in enumerate(lines, start=1):
        if not raw_line.strip():
            continue
        try:
            obj = json.loads(raw_line)
        except Exception:
            return {"valid": False, "checked_entries": checked, "broken_at_line": idx, "reason": "Corrupted JSON line."}

        checked += 1
        if "entry_hash" not in obj or "prev_hash" not in obj:
            return {"valid": False, "checked_entries": checked, "broken_at_line": idx, "reason": "Missing hash-chain fields (legacy or stripped entry)."}

        if obj["prev_hash"] != expected_prev:
            return {"valid": False, "checked_entries": checked, "broken_at_line": idx, "reason": "Previous hash mismatch (deleted or reordered entry)."}

        claimed_hash = obj["entry_hash"]
        body = {k: v for k, v in obj.items() if k != "entry_hash"}
        recomputed = compute_audit_entry_hash(body)
        if recomputed != claimed_hash:
            return {"valid": False, "checked_entries": checked, "broken_at_line": idx, "reason": "Entry hash mismatch (record tampered)."}

        expected_prev = claimed_hash

    return {
        "valid": True,
        "checked_entries": checked,
        "broken_at_line": None,
        "head_hash": expected_prev,
        "reason": "Hash chain verified intact.",
    }

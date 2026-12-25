"""
AES-256-GCM Per-Report Attachment Encryption for FIXMATE Incident Reports.

SECURITY INVARIANTS:
- Generates a fresh random 256-bit AES key (os.urandom(32)) and 96-bit nonce (os.urandom(12)) per report.
- Uses authenticated encryption (AES-256-GCM) with AAD bound to incident_uid & format.
- NEVER hardcodes keys, NEVER logs keys, and NEVER embeds the decryption key inside the encrypted file.
- Recipients obtain the decryption key through a separate secure channel.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from typing import Any, Dict, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt_incident_attachment(
    *,
    incident_uid: str,
    report_format: str,
    plaintext_bytes: bytes,
) -> Tuple[bytes, str, str]:
    """
    Encrypt report bytes with a unique random AES-256-GCM key.
    Returns (encrypted_envelope_bytes, key_b64_for_separate_channel, key_sha256_fingerprint).
    """
    key = os.urandom(32)  # 256-bit random key
    nonce = os.urandom(12)  # 96-bit random nonce
    aad = f"FIXMATE-INCIDENT-V1|{incident_uid}|{report_format.upper()}".encode("utf-8")

    ciphertext = AESGCM(key).encrypt(nonce, plaintext_bytes, aad)
    key_b64 = base64.b64encode(key).decode("ascii")
    key_fingerprint = hashlib.sha256(key).hexdigest()

    envelope = {
        "schema": "fixmate.encrypted_incident.v1",
        "incident_uid": incident_uid,
        "report_format": report_format.upper(),
        "algorithm": "AES-256-GCM",
        "aad": aad.decode("utf-8"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
        "plaintext_sha256": hashlib.sha256(plaintext_bytes).hexdigest(),
        "key_fingerprint_sha256": key_fingerprint,
    }
    del key
    return json.dumps(envelope, indent=2).encode("utf-8"), key_b64, key_fingerprint


def decrypt_incident_attachment(encrypted_envelope_bytes: bytes, key_b64: str) -> bytes:
    """Decrypt a FIXMATE AES-256-GCM encrypted incident report using the separate-channel key."""
    envelope = json.loads(encrypted_envelope_bytes.decode("utf-8"))
    if envelope.get("algorithm") != "AES-256-GCM":
        raise ValueError(f"Unsupported algorithm: {envelope.get('algorithm')}")

    try:
        key = base64.b64decode(key_b64.strip().encode("ascii"))
    except Exception as exc:
        raise ValueError("Invalid base64 decryption key.") from exc

    if len(key) != 32:
        raise ValueError("AES-256-GCM requires a 32-byte (256-bit) key.")

    nonce = base64.b64decode(envelope["nonce_b64"].encode("ascii"))
    ciphertext = base64.b64decode(envelope["ciphertext_b64"].encode("ascii"))
    aad = (envelope.get("aad") or "").encode("utf-8")

    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
    except Exception as exc:
        raise PermissionError("Decryption failed: incorrect key or tampered encrypted attachment.") from exc

    expected_hash = envelope.get("plaintext_sha256", "")
    if expected_hash and hashlib.sha256(plaintext).hexdigest() != expected_hash:
        raise ValueError("Plaintext SHA-256 integrity check failed.")

    return plaintext

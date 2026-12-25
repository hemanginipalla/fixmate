"""
Offline Authorized Recipient Decryption Utility for FIXMATE Encrypted Incident Reports.

Usage:
    python scripts/decrypt_incident_report.py --file path/to/INC-XXXX.fxinc.enc.json --key <BASE64_KEY> --out decrypted.json
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from reporting.encryption import decrypt_incident_attachment


def main() -> int:
    parser = argparse.ArgumentParser(description="Decrypt a FIXMATE AES-256-GCM encrypted incident report.")
    parser.add_argument("--file", required=True, help="Path to encrypted .fxinc.enc.json file")
    parser.add_argument("--key", required=True, help="Base64 AES-256 decryption key received via separate secure channel")
    parser.add_argument("--out", required=True, help="Output path for decrypted JSON or PDF report")
    args = parser.parse_args()

    enc_bytes = Path(args.file).read_bytes()
    plaintext = decrypt_incident_attachment(enc_bytes, args.key)
    Path(args.out).write_bytes(plaintext)
    print(f"[OK] Decrypted and verified integrity -> {args.out} ({len(plaintext)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

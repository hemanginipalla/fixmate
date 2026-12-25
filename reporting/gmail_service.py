"""
FIXMATE Secure Gmail OAuth 2.0 Incident Reporting Service.

SECURITY INVARIANTS:
- Uses Google OAuth 2.0 (official Gmail API v1 `users/me/messages/send`).
- NEVER asks for or stores Gmail passwords.
- OAuth tokens stored encrypted at rest via Windows DPAPI (never in SQLite or logs).
- NEVER includes the AES-256-GCM decryption key in the same email as the encrypted attachment.
- Enforces rate limits, retry limits, duplicate-report prevention, and privacy-first defaults.
"""

from __future__ import annotations

import base64
import json
import os
import time
from datetime import datetime, timedelta, timezone
from email import encoders
from email.mime.base import MIMEBase
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

try:
    import requests  # type: ignore
except ImportError:
    requests = None

from monitoring.migrations import get_monitor_conn, run_monitor_migrations
from vision_core.security.audit_integrity import _dpapi_protect, _dpapi_unprotect

GMAIL_SEND_SCOPE = "https://www.googleapis.com/auth/gmail.send"
GMAIL_SEND_URL = "https://gmail.googleapis.com/gmail/v1/users/me/messages/send"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_REVOKE_URL = "https://oauth2.googleapis.com/revoke"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class DPAPITokenStore:
    """Stores Gmail OAuth 2.0 tokens protected with Windows DPAPI outside SQLite."""

    def __init__(self, token_path: Optional[Path | str] = None) -> None:
        default_path = Path(__file__).resolve().parent.parent / "agent" / "keystore" / "gmail_oauth_token.dpapi"
        self.token_path = Path(token_path) if token_path else default_path
        self.token_path.parent.mkdir(parents=True, exist_ok=True)

    def save(self, token_data: Dict[str, Any]) -> None:
        raw = json.dumps(token_data, ensure_ascii=True).encode("utf-8")
        self.token_path.write_bytes(_dpapi_protect(raw))

    def load(self) -> Optional[Dict[str, Any]]:
        if not self.token_path.exists():
            return None
        try:
            raw = _dpapi_unprotect(self.token_path.read_bytes())
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return None

    def clear(self) -> None:
        self.token_path.unlink(missing_ok=True)


class GmailReportingService:
    def __init__(
        self,
        *,
        db_path: Optional[Path | str] = None,
        token_store: Optional[DPAPITokenStore] = None,
        http_post: Optional[Callable[..., Any]] = None,
        max_retries: int = 3,
    ) -> None:
        self.db_path = db_path
        run_monitor_migrations(self.db_path)
        self.token_store = token_store or DPAPITokenStore()
        self._http_post = http_post or (requests.post if requests is not None else None)
        self.max_retries = max(1, int(max_retries))

    def get_settings(self) -> Dict[str, Any]:
        conn = get_monitor_conn(self.db_path)
        try:
            row = conn.execute("SELECT * FROM gmail_reporting_settings WHERE id = 1").fetchone()
            d = dict(row) if row else {}
            d["recipients"] = json.loads(d.pop("recipients_json", "[]") or "[]")
            for k in ("enabled", "oauth_connected", "auto_send_critical", "auto_send_high", "digest_medium", "require_manual_approval", "encrypt_attachments", "notifications_enabled"):
                d[k] = bool(d.get(k, 0))
            return d
        finally:
            conn.close()

    def update_settings(self, updates: Dict[str, Any]) -> Dict[str, Any]:
        curr = self.get_settings()
        recipients = updates.get("recipients", curr.get("recipients", []))
        if not isinstance(recipients, list):
            raise ValueError("recipients must be a list of email addresses.")
        clean_recipients = [str(r).strip() for r in recipients if "@" in str(r)]

        conn = get_monitor_conn(self.db_path)
        try:
            conn.execute(
                """
                UPDATE gmail_reporting_settings
                SET enabled=?, recipients_json=?, auto_send_critical=?, auto_send_high=?,
                    digest_medium=?, require_manual_approval=?, encrypt_attachments=?,
                    computer_identifier=?, retention_days=?, notifications_enabled=?,
                    cooldown_seconds=?, max_emails_per_hour=?, updated_at=?
                WHERE id = 1
                """,
                (
                    1 if updates.get("enabled", curr["enabled"]) else 0,
                    json.dumps(clean_recipients),
                    1 if updates.get("auto_send_critical", curr["auto_send_critical"]) else 0,
                    1 if updates.get("auto_send_high", curr["auto_send_high"]) else 0,
                    1 if updates.get("digest_medium", curr["digest_medium"]) else 0,
                    1 if updates.get("require_manual_approval", curr["require_manual_approval"]) else 0,
                    1 if updates.get("encrypt_attachments", curr["encrypt_attachments"]) else 0,
                    str(updates.get("computer_identifier", curr.get("computer_identifier", "FIXMATE-WORKSTATION")))[:80],
                    max(1, int(updates.get("retention_days", curr.get("retention_days", 30)))),
                    1 if updates.get("notifications_enabled", curr["notifications_enabled"]) else 0,
                    max(10, int(updates.get("cooldown_seconds", curr.get("cooldown_seconds", 300)))),
                    max(1, int(updates.get("max_emails_per_hour", curr.get("max_emails_per_hour", 10)))),
                    _utc_now().isoformat(),
                ),
            )
            conn.commit()
        finally:
            conn.close()
        return self.get_settings()

    def build_oauth_authorization_url(self, client_id: str, redirect_uri: str, state: str) -> str:
        from urllib.parse import urlencode
        params = urlencode(
            {
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "response_type": "code",
                "scope": GMAIL_SEND_SCOPE,
                "access_type": "offline",
                "prompt": "consent",
                "state": state,
            }
        )
        return f"https://accounts.google.com/o/oauth2/v2/auth?{params}"

    def complete_oauth_exchange(
        self,
        *,
        code: str,
        client_id: str,
        client_secret: str,
        redirect_uri: str,
        connected_email: str = "",
    ) -> Dict[str, Any]:
        """Exchange OAuth 2.0 authorization code for tokens and store encrypted via DPAPI."""
        if self._http_post is None:
            return {"connected": False, "error": "HTTP client unavailable."}
        resp = self._http_post(
            GOOGLE_TOKEN_URL,
            data={
                "code": code,
                "client_id": client_id,
                "client_secret": client_secret,
                "redirect_uri": redirect_uri,
                "grant_type": "authorization_code",
            },
            timeout=15,
        )
        if getattr(resp, "status_code", 500) != 200:
            return {"connected": False, "error": f"OAuth token exchange failed (HTTP {getattr(resp, 'status_code', 500)})."}

        tok = resp.json()
        expires_in = int(tok.get("expires_in", 3600))
        tok["expires_at"] = (_utc_now() + timedelta(seconds=expires_in)).isoformat()
        tok["client_id"] = client_id
        tok["client_secret"] = client_secret
        self.token_store.save(tok)

        conn = get_monitor_conn(self.db_path)
        try:
            conn.execute(
                "UPDATE gmail_reporting_settings SET oauth_connected = 1, connected_email = ?, updated_at = ? WHERE id = 1",
                (connected_email, _utc_now().isoformat()),
            )
            conn.commit()
        finally:
            conn.close()
        return {"connected": True, "connected_email": connected_email, "scope": GMAIL_SEND_SCOPE}

    def disconnect_and_revoke(self) -> Dict[str, Any]:
        tok = self.token_store.load()
        if tok and tok.get("access_token") and self._http_post is not None:
            try:
                self._http_post(GOOGLE_REVOKE_URL, params={"token": tok["access_token"]}, timeout=8)
            except Exception:
                pass
        self.token_store.clear()
        conn = get_monitor_conn(self.db_path)
        try:
            conn.execute(
                "UPDATE gmail_reporting_settings SET oauth_connected = 0, connected_email = '', updated_at = ? WHERE id = 1",
                (_utc_now().isoformat(),),
            )
            conn.commit()
        finally:
            conn.close()
        return {"disconnected": True, "oauth_connected": False}

    def _get_valid_access_token(self) -> Tuple[Optional[str], str]:
        tok = self.token_store.load()
        if not tok or not tok.get("access_token"):
            return None, "Gmail OAuth is not connected."
        exp_str = tok.get("expires_at", "")
        if exp_str:
            try:
                exp = datetime.fromisoformat(exp_str)
                if exp.tzinfo is None:
                    exp = exp.replace(tzinfo=timezone.utc)
                if _utc_now() >= exp:
                    # Attempt OAuth refresh if refresh_token is available
                    if tok.get("refresh_token") and self._http_post is not None:
                        resp = self._http_post(
                            GOOGLE_TOKEN_URL,
                            data={
                                "client_id": tok.get("client_id", ""),
                                "client_secret": tok.get("client_secret", ""),
                                "refresh_token": tok["refresh_token"],
                                "grant_type": "refresh_token",
                            },
                            timeout=10,
                        )
                        if getattr(resp, "status_code", 500) == 200:
                            new_tok = resp.json()
                            tok["access_token"] = new_tok["access_token"]
                            tok["expires_at"] = (_utc_now() + timedelta(seconds=int(new_tok.get("expires_in", 3600)))).isoformat()
                            self.token_store.save(tok)
                            return tok["access_token"], ""
                    return None, "Gmail OAuth token expired and refresh failed; please reconnect Gmail."
            except Exception:
                pass
        return tok["access_token"], ""

    def _is_duplicate_sent(self, incident_uid: str, recipient: str) -> bool:
        conn = get_monitor_conn(self.db_path)
        try:
            row = conn.execute(
                "SELECT id FROM gmail_delivery_history WHERE incident_uid = ? AND recipient = ? AND status = 'SENT' LIMIT 1",
                (incident_uid, recipient),
            ).fetchone()
            return row is not None
        finally:
            conn.close()

    def _within_rate_limit(self, max_per_hour: int) -> bool:
        cutoff = (_utc_now() - timedelta(hours=1)).isoformat()
        conn = get_monitor_conn(self.db_path)
        try:
            cnt = conn.execute(
                "SELECT COUNT(*) FROM gmail_delivery_history WHERE status = 'SENT' AND sent_at >= ?",
                (cutoff,),
            ).fetchone()[0]
            return int(cnt) < max_per_hour
        finally:
            conn.close()

    def send_encrypted_incident_email(
        self,
        *,
        incident_uid: str,
        recipient: str,
        severity: str,
        summary: str,
        encrypted_attachment_path: str | Path,
        manual_approved: bool = False,
    ) -> Dict[str, Any]:
        """
        Send an encrypted incident report attachment via Gmail API v1.
        NEVER includes the decryption key in the email body!
        """
        settings = self.get_settings()
        if settings.get("require_manual_approval", True) and not manual_approved:
            return {"sent": False, "error": "Manual report approval is required before sending email."}

        if self._is_duplicate_sent(incident_uid, recipient):
            return {"sent": False, "duplicate_prevented": True, "error": f"Incident {incident_uid} was already emailed to {recipient}."}

        if not self._within_rate_limit(int(settings.get("max_emails_per_hour", 10))):
            return {"sent": False, "rate_limited": True, "error": "Hourly Gmail reporting rate limit reached."}

        access_token, tok_err = self._get_valid_access_token()
        if not access_token:
            return {"sent": False, "error": tok_err}

        att_path = Path(encrypted_attachment_path)
        if not att_path.exists():
            return {"sent": False, "error": "Encrypted attachment file not found."}

        subject = f"[FIXMATE {severity.upper()}] Encrypted Incident Report {incident_uid}"
        body = (
            f"FIXMATE detected an incident ({incident_uid}, severity={severity.upper()}).\n\n"
            f"Summary: {summary[:400]}\n\n"
            "The full redacted incident report is attached as an AES-256-GCM encrypted file.\n"
            "SECURITY NOTICE: The decryption key is NOT included in this email. "
            "Obtain the decryption key through your separate authorized channel and decrypt offline using "
            "scripts/decrypt_incident_report.py.\n"
        )

        msg = MIMEMultipart()
        msg["To"] = recipient
        msg["Subject"] = subject
        msg.attach(MIMEText(body, "plain", "utf-8"))

        part = MIMEBase("application", "octet-stream")
        part.set_payload(att_path.read_bytes())
        encoders.encode_base64(part)
        part.add_header("Content-Disposition", f'attachment; filename="{att_path.name}"')
        msg.attach(part)

        raw_b64 = base64.urlsafe_b64encode(msg.as_bytes()).decode("ascii")

        attempts = 0
        last_err = ""
        msg_id = ""
        sent_ok = False
        while attempts < self.max_retries:
            attempts += 1
            try:
                resp = self._http_post(
                    GMAIL_SEND_URL,
                    headers={"Authorization": f"Bearer {access_token}", "Content-Type": "application/json"},
                    json={"raw": raw_b64},
                    timeout=15,
                )
                if getattr(resp, "status_code", 500) in (200, 201):
                    msg_id = str(resp.json().get("id", ""))
                    sent_ok = True
                    break
                last_err = f"Gmail API HTTP {getattr(resp, 'status_code', 500)}"
            except Exception as exc:
                last_err = str(exc)[:240]

        now = _utc_now().isoformat()
        conn = get_monitor_conn(self.db_path)
        try:
            conn.execute(
                """
                INSERT INTO gmail_delivery_history
                (incident_uid, recipient, subject, attachment_name, encrypted, status, attempts,
                 gmail_message_id, error_message, created_at, sent_at)
                VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)
                """,
                (
                    incident_uid, recipient, subject, att_path.name,
                    "SENT" if sent_ok else "FAILED", attempts, msg_id,
                    "" if sent_ok else last_err, now, now if sent_ok else "",
                ),
            )
            conn.commit()
        finally:
            conn.close()

        return {
            "sent": sent_ok,
            "incident_uid": incident_uid,
            "recipient": recipient,
            "attempts": attempts,
            "gmail_message_id": msg_id,
            "error": "" if sent_ok else last_err,
            "decryption_key_included_in_email": False,
        }

    def list_delivery_history(self, limit: int = 50) -> List[Dict[str, Any]]:
        conn = get_monitor_conn(self.db_path)
        try:
            rows = conn.execute(
                "SELECT * FROM gmail_delivery_history ORDER BY id DESC LIMIT ?",
                (max(1, min(int(limit), 200)),),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

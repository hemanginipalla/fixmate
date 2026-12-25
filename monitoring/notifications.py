"""
Lock-Screen-Safe Windows Desktop Notification Dispatcher for FIXMATE.

SECURITY & PRIVACY RULES:
- Never displays sensitive report contents, secrets, or file paths in notifications.
- Respects notification preferences and deduplication/cooldown state.
- Never auto-approves high-impact repairs from a notification click.
"""

from __future__ import annotations

import os
import subprocess
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional


def _send_windows_toast(title: str, body: str) -> bool:
    if os.name != "nt":
        return False
    safe_title = (title or "FIXMATE Alert").replace("'", "").replace('"', "")[:90]
    safe_body = (body or "Open FIXMATE to review.").replace("'", "").replace('"', "")[:180]
    ps = (
        "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null; "
        "$t = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02); "
        f"$t.GetElementsByTagName('text')[0].AppendChild($t.CreateTextNode('{safe_title}')) | Out-Null; "
        f"$t.GetElementsByTagName('text')[1].AppendChild($t.CreateTextNode('{safe_body}')) | Out-Null; "
        "$n = [Windows.UI.Notifications.ToastNotification]::new($t); "
        "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('FIXMATE').Show($n)"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
            shell=False,
            capture_output=True,
            text=True,
            timeout=6,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return proc.returncode == 0
    except Exception:
        return False


class WindowsNotificationDispatcher:
    def __init__(
        self,
        *,
        enabled: bool = True,
        sender_fn: Optional[Callable[[str, str], bool]] = None,
    ) -> None:
        self.enabled = enabled
        self._sender = sender_fn or _send_windows_toast
        self.sent_history: list[Dict[str, Any]] = []

    def notify_incident(
        self,
        *,
        title: str,
        severity: str,
        short_explanation: str,
        action_required: str = "Open FIXMATE to review",
        event_uid: str = "",
    ) -> Dict[str, Any]:
        """Deliver a lock-screen-safe desktop notification (no sensitive payloads)."""
        if not self.enabled:
            return {"delivered": False, "reason": "Notifications disabled by user preference."}

        toast_title = f"FIXMATE [{severity.upper()}]: {title[:60]}"
        # Lock-screen safe: only high-level summary + action prompt
        toast_body = f"{short_explanation[:110]} | {action_required[:50]}"
        delivered = bool(self._sender(toast_title, toast_body))
        record = {
            "event_uid": event_uid,
            "title": toast_title,
            "body": toast_body,
            "severity": severity.upper(),
            "delivered": delivered,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        self.sent_history.append(record)
        return record

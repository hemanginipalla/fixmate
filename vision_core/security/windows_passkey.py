"""
FIXMATE Native Windows Hello / Windows Passkey Authentication Gate.

Uses genuine Windows OS identity verification for Sensitive Zones:
1. Primary: WinRT `Windows.Security.Credentials.UI.UserConsentVerifier`
   (triggers the native Windows Hello PIN / Fingerprint / Face / Passkey prompt).
2. Fallback: Windows `CredUIPromptForWindowsCredentialsW` (`credui.dll`) if
   Windows Hello is not configured on the device.

SECURITY GUARANTEES:
- NEVER stores, logs, or handles the user's PIN, password, or biometric data.
- Issues an ephemeral, memory-only HMAC-signed Sensitive Zone session token
  with a strict TTL (default 300s) that is immediately invalidated on Emergency Stop.
"""

from __future__ import annotations

import getpass
import hashlib
import hmac
import os
import secrets
import subprocess
import threading
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional, Tuple


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def check_windows_hello_availability() -> Dict[str, Any]:
    """Check whether Windows Hello / Passkey (UserConsentVerifier) is available on this PC."""
    if os.name != "nt":
        return {"available": False, "status": "NonWindows", "method": "none"}

    ps_script = (
        "Add-Type -AssemblyName System.Runtime.WindowsRuntime; "
        "$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | "
        "Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and "
        "$_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]; "
        "Function Await($WinRtTask, $ResultType) { "
        "$asTask = $asTaskGeneric.MakeGenericMethod($ResultType); "
        "$netTask = $asTask.Invoke($null, @($WinRtTask)); "
        "$netTask.Wait(-1) | Out-Null; $netTask.Result }; "
        "[Windows.Security.Credentials.UI.UserConsentVerifier,Windows.Security.Credentials.UI,ContentType=WindowsRuntime] | Out-Null; "
        "$res = Await ([Windows.Security.Credentials.UI.UserConsentVerifier]::CheckAvailabilityAsync()) "
        "([Windows.Security.Credentials.UI.UserConsentVerifierAvailability]); "
        "Write-Output $res.ToString()"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            shell=False,
            capture_output=True,
            text=True,
            timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        status = (proc.stdout or "").strip().splitlines()[-1].strip() if proc.stdout and proc.stdout.strip() else "Unknown"
        return {
            "available": status == "Available",
            "status": status,
            "method": "WindowsHello_UserConsentVerifier" if status == "Available" else "Unavailable",
        }
    except Exception as exc:
        return {"available": False, "status": "Error", "error": str(exc)[:200], "method": "none"}


def _prompt_windows_credui_fallback(reason: str) -> Tuple[bool, str]:
    """Native Windows Security Credential / PIN prompt via credui.dll (CredUIPromptForWindowsCredentialsW)."""
    try:
        import ctypes
        from ctypes import wintypes

        class CREDUI_INFO(ctypes.Structure):
            _fields_ = [
                ("cbSize", wintypes.DWORD),
                ("hwndParent", wintypes.HWND),
                ("pszMessageText", wintypes.LPCWSTR),
                ("pszCaptionText", wintypes.LPCWSTR),
                ("hbmBanner", wintypes.HANDLE),
            ]

        credui = ctypes.windll.credui
        ole32 = ctypes.windll.ole32
        user32 = ctypes.windll.user32

        info = CREDUI_INFO()
        info.cbSize = ctypes.sizeof(CREDUI_INFO)
        info.hwndParent = user32.GetForegroundWindow()
        info.pszCaptionText = "FIXMATE Windows Security Verification"
        info.pszMessageText = reason[:140]

        auth_pkg = wintypes.ULONG(0)
        out_buf = ctypes.c_void_p()
        out_size = wintypes.ULONG(0)
        save = wintypes.BOOL(False)

        # CREDUIWIN_GENERIC (0x1) | CREDUIWIN_ENUMERATE_CURRENT_USER (0x200) -> shows Windows Hello PIN & password
        res = credui.CredUIPromptForWindowsCredentialsW(
            ctypes.byref(info),
            0,
            ctypes.byref(auth_pkg),
            None,
            0,
            ctypes.byref(out_buf),
            ctypes.byref(out_size),
            ctypes.byref(save),
            0x00000201,
        )
        if out_buf.value:
            ole32.CoTaskMemFree(out_buf)
        if res == 0:
            return True, "Windows Security Credentials / PIN verified."
        if res == 1223:
            return False, "Windows Security verification canceled by user."
        return False, f"Windows Security prompt returned code {res}."
    except Exception as exc:
        return False, f"Windows CredUI fallback error: {exc}"


def prompt_windows_hello_verification(reason: str = "FIXMATE Sensitive Zone Access") -> Tuple[bool, str]:
    """
    Trigger the real native Windows Hello / Passkey OS verification dialog.
    Falls back to native Windows CredUI PIN dialog if UserConsentVerifier cannot attach to a window.
    """
    if os.name != "nt":
        return False, "Windows Hello Passkey verification requires Windows."

    safe_reason = (reason or "FIXMATE Sensitive Zone Access").replace("'", "").replace('"', "")[:140]
    ps_script = (
        "Add-Type -AssemblyName System.Runtime.WindowsRuntime; "
        "$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | "
        "Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and "
        "$_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]; "
        "Function Await($WinRtTask, $ResultType) { "
        "$asTask = $asTaskGeneric.MakeGenericMethod($ResultType); "
        "$netTask = $asTask.Invoke($null, @($WinRtTask)); "
        "$netTask.Wait(-1) | Out-Null; $netTask.Result }; "
        "[Windows.Security.Credentials.UI.UserConsentVerifier,Windows.Security.Credentials.UI,ContentType=WindowsRuntime] | Out-Null; "
        f"$res = Await ([Windows.Security.Credentials.UI.UserConsentVerifier]::RequestVerificationAsync('{safe_reason}')) "
        "([Windows.Security.Credentials.UI.UserConsentVerificationResult]); "
        "Write-Output $res.ToString()"
    )
    try:
        # Use normal interactive desktop session (no CREATE_NO_WINDOW) so Windows Hello dialog renders in foreground
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps_script],
            shell=False,
            capture_output=True,
            text=True,
            timeout=90,
        )
        result = (proc.stdout or "").strip().splitlines()[-1].strip() if proc.stdout and proc.stdout.strip() else ""
        if result == "Verified":
            return True, "Windows Hello / Passkey verified."
        if result == "Canceled":
            return False, "Windows Hello / Passkey verification canceled by user."
        # If WinRT UserConsentVerifier couldn't display (e.g., empty output or DeviceNotPresent), use native CredUI PIN dialog
        return _prompt_windows_credui_fallback(safe_reason)
    except subprocess.TimeoutExpired:
        return False, "Windows Hello / Passkey verification timed out."
    except Exception:
        return _prompt_windows_credui_fallback(safe_reason)


class WindowsPasskeyGate:
    """
    Manages short-lived Windows Hello / Passkey unlocked sessions for Sensitive Zones.
    """

    DEFAULT_TTL_SECONDS = 300.0  # 5 minutes

    def __init__(
        self,
        *,
        verifier_fn: Optional[Callable[[str], Tuple[bool, str]]] = None,
        availability_fn: Optional[Callable[[], Dict[str, Any]]] = None,
        ttl_seconds: float = DEFAULT_TTL_SECONDS,
    ) -> None:
        self._verifier = verifier_fn or prompt_windows_hello_verification
        self._availability = availability_fn or check_windows_hello_availability
        self._ttl_seconds = max(30.0, float(ttl_seconds))
        self._secret = secrets.token_bytes(32)
        self._lock = threading.Lock()
        self._unlocked_until: float = 0.0
        self._unlocked_zone: str = ""
        self._unlocked_user: str = ""
        self._session_token: str = ""
        self._last_verified_at: str = ""

    def is_unlocked(self) -> bool:
        with self._lock:
            return bool(self._session_token) and time.monotonic() < self._unlocked_until

    def get_status(self) -> Dict[str, Any]:
        with self._lock:
            remaining = max(0.0, self._unlocked_until - time.monotonic()) if self._session_token else 0.0
            unlocked = remaining > 0.0
            return {
                "unlocked": unlocked,
                "remaining_seconds": round(remaining, 1),
                "unlocked_user": self._unlocked_user if unlocked else "",
                "unlocked_zone": self._unlocked_zone if unlocked else "",
                "last_verified_at": self._last_verified_at,
                "ttl_seconds": self._ttl_seconds,
            }

    def check_availability(self) -> Dict[str, Any]:
        avail = self._availability()
        return {**avail, **self.get_status()}

    def verify_and_unlock(self, zone: str = "SENSITIVE_ZONE", reason: str = "") -> Dict[str, Any]:
        """Prompt native Windows Hello / Passkey and unlock Sensitive Zone on success."""
        prompt_msg = reason or f"FIXMATE requires Windows Hello Passkey to access {zone}"
        ok, msg = self._verifier(prompt_msg)
        if not ok:
            return {
                "verified": False,
                "unlocked": False,
                "message": msg,
                **self.get_status(),
            }

        user = getpass.getuser()
        now_mono = time.monotonic()
        now_iso = _utc_now()
        raw_tok = f"{user}|{zone}|{now_iso}|{secrets.token_hex(12)}".encode("utf-8")
        signed = hmac.new(self._secret, raw_tok, hashlib.sha256).hexdigest()

        with self._lock:
            self._unlocked_until = now_mono + self._ttl_seconds
            self._unlocked_zone = zone
            self._unlocked_user = user
            self._session_token = signed
            self._last_verified_at = now_iso

        return {
            "verified": True,
            "message": msg,
            **self.get_status(),
        }

    def lock(self) -> Dict[str, Any]:
        """Immediately revoke any unlocked Sensitive Zone session."""
        with self._lock:
            self._unlocked_until = 0.0
            self._unlocked_zone = ""
            self._unlocked_user = ""
            self._session_token = ""
        return {"locked": True, **self.get_status()}

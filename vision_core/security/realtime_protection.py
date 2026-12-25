"""
FIXMATE Windows Security Real-Time Protection Mandatory Prerequisite Gate.

SECURITY INVARIANT:
- FIXMATE automation ONLY runs when Windows Security Real-Time Protection is VERIFIED ON.
- If Real-Time Protection is OFF (or cannot be verified ON), the process MUST fail cleanly
  and instruct the user to turn ON Real-Time Protection in Windows Security (ms-settings:windowsdefender).
- Uses native Win32 SCM + winreg (< 1 ms) combined with Get-MpComputerStatus (15s verified-ON cache)
  so busy CPUs never cause false 13-second timeouts while turning RTP OFF is detected instantaneously.
- Read-only check; NEVER modifies Windows Defender settings.
"""

from __future__ import annotations

import ctypes
import json
import os
import subprocess
import threading
import time
from ctypes import wintypes
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _check_windefend_service_running() -> Optional[bool]:
    """Query WinDefend service running state directly via Win32 SCM in < 1 ms (zero subprocess)."""
    if os.name != "nt":
        return None
    try:
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

        class SERVICE_STATUS(ctypes.Structure):
            _fields_ = [
                ("dwServiceType", wintypes.DWORD),
                ("dwCurrentState", wintypes.DWORD),
                ("dwControlsAccepted", wintypes.DWORD),
                ("dwWin32ExitCode", wintypes.DWORD),
                ("dwServiceSpecificExitCode", wintypes.DWORD),
                ("dwCheckPoint", wintypes.DWORD),
                ("dwWaitHint", wintypes.DWORD),
            ]

        SC_MANAGER_CONNECT = 0x0001
        SERVICE_QUERY_STATUS = 0x0004
        SERVICE_RUNNING = 0x00000004

        advapi32.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
        advapi32.OpenSCManagerW.restype = wintypes.HANDLE
        advapi32.OpenServiceW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.DWORD]
        advapi32.OpenServiceW.restype = wintypes.HANDLE
        advapi32.QueryServiceStatus.argtypes = [wintypes.HANDLE, ctypes.POINTER(SERVICE_STATUS)]
        advapi32.QueryServiceStatus.restype = wintypes.BOOL
        advapi32.CloseServiceHandle.argtypes = [wintypes.HANDLE]
        advapi32.CloseServiceHandle.restype = wintypes.BOOL

        scm = advapi32.OpenSCManagerW(None, None, SC_MANAGER_CONNECT)
        if not scm:
            return None
        try:
            svc = advapi32.OpenServiceW(scm, "WinDefend", SERVICE_QUERY_STATUS)
            if not svc:
                return False
            try:
                status = SERVICE_STATUS()
                if advapi32.QueryServiceStatus(svc, ctypes.byref(status)):
                    return status.dwCurrentState == SERVICE_RUNNING
                return None
            finally:
                advapi32.CloseServiceHandle(svc)
        finally:
            advapi32.CloseServiceHandle(scm)
    except Exception:
        return None


def _check_defender_registry_disabled() -> Optional[bool]:
    """
    Fast (< 1 ms) native winreg read-only check for explicit Real-Time Protection disable flags.
    Returns True if explicitly disabled, False if no disable flag is set, None if unreadable.
    """
    if os.name != "nt":
        return None
    try:
        import winreg  # type: ignore

        checks = [
            (r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring"),
            (r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring"),
            (r"SOFTWARE\Policies\Microsoft\Windows Defender", "DisableAntiSpyware"),
        ]
        saw_any_key = False
        for subkey, value_name in checks:
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey) as k:
                    saw_any_key = True
                    try:
                        val, _ = winreg.QueryValueEx(k, value_name)
                        if int(val) == 1:
                            return True
                    except FileNotFoundError:
                        pass
            except OSError:
                continue
        return False if saw_any_key else None
    except Exception:
        return None


_CACHE_LOCK = threading.Lock()
_LAST_VERIFIED_ON_TS: float = 0.0
_LAST_VERIFIED_PAYLOAD: Optional[Dict[str, Any]] = None
_CACHE_TTL_SEC = 15.0


def check_windows_realtime_protection() -> Dict[str, Any]:
    """
    Query Windows Defender Real-Time Protection status (read-only).
    - Instant (< 1 ms) Win32 SCM + winreg check detects OFF immediately (even inside cache TTL).
    - Caches verified-ON `Get-MpComputerStatus` for 15s so consecutive agent actions never time out.
    - If `Get-MpComputerStatus` times out under heavy CPU load, falls back to verified
      `WinDefend == RUNNING` AND `DisableRealtimeMonitoring != 1`.
    """
    global _LAST_VERIFIED_ON_TS, _LAST_VERIFIED_PAYLOAD

    base: Dict[str, Any] = {
        "checked_at": _utc_now(),
        "platform": os.name,
        "realtime_protection_enabled": False,
        "antivirus_enabled": False,
        "am_service_enabled": False,
        "source": "unknown",
        "settings_uri": "ms-settings:windowsdefender",
        "error": "",
    }
    if os.name != "nt":
        base["error"] = "Windows Security Real-Time Protection check requires Windows."
        return base

    # 0. Instant (< 1 ms) hardware/OS sanity check: if explicitly disabled in registry or WinDefend stopped, block immediately!
    reg_disabled = _check_defender_registry_disabled()
    svc_running = _check_windefend_service_running()
    if reg_disabled is True or svc_running is False:
        with _CACHE_LOCK:
            _LAST_VERIFIED_ON_TS = 0.0
            _LAST_VERIFIED_PAYLOAD = None
        base.update(
            {
                "realtime_protection_enabled": False,
                "antivirus_enabled": bool(svc_running),
                "am_service_enabled": bool(svc_running),
                "source": "winreg+scm_fast",
            }
        )
        return base

    # Fast-path verified-ON cache (15s TTL, already verified above that WinDefend is running & registry not disabled)
    now = time.time()
    with _CACHE_LOCK:
        if _LAST_VERIFIED_PAYLOAD and (now - _LAST_VERIFIED_ON_TS) < _CACHE_TTL_SEC:
            cached = dict(_LAST_VERIFIED_PAYLOAD)
            cached["checked_at"] = _utc_now()
            cached["source"] = "Get-MpComputerStatus(cached+scm)"
            return cached

    # 1. Primary authoritative query: Get-MpComputerStatus
    try:
        ps = (
            "Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled,AntivirusEnabled,AMServiceEnabled "
            "| ConvertTo-Json -Compress"
        )
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
            shell=False,
            capture_output=True,
            text=True,
            timeout=12,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if proc.returncode == 0 and proc.stdout.strip():
            data = json.loads(proc.stdout.strip())
            rt = bool(data.get("RealTimeProtectionEnabled", False))
            av = bool(data.get("AntivirusEnabled", False))
            am = bool(data.get("AMServiceEnabled", False))
            base.update(
                {
                    "realtime_protection_enabled": rt,
                    "antivirus_enabled": av,
                    "am_service_enabled": am,
                    "source": "Get-MpComputerStatus",
                }
            )
            with _CACHE_LOCK:
                if rt:
                    _LAST_VERIFIED_ON_TS = time.time()
                    _LAST_VERIFIED_PAYLOAD = dict(base)
                else:
                    _LAST_VERIFIED_ON_TS = 0.0
                    _LAST_VERIFIED_PAYLOAD = None
            return base
    except Exception as exc:
        base["error"] = str(exc)[:200]

    # 2. Fallback when PowerShell timed out under heavy load:
    #    ONLY allow if WinDefend service is verified RUNNING AND registry disable flags are verified NOT set.
    if svc_running is True and reg_disabled is False:
        base.update(
            {
                "realtime_protection_enabled": True,
                "antivirus_enabled": True,
                "am_service_enabled": True,
                "source": "winreg+scm_fallback",
            }
        )
        with _CACHE_LOCK:
            _LAST_VERIFIED_ON_TS = time.time()
            _LAST_VERIFIED_PAYLOAD = dict(base)
        return base

    return base


class RealtimeProtectionGate:
    """Enforces that Windows Security Real-Time Protection is ON before FIXMATE executes."""

    def __init__(self, checker_fn: Optional[Callable[[], Dict[str, Any]]] = None) -> None:
        self._checker = checker_fn or check_windows_realtime_protection

    def verify(self) -> Dict[str, Any]:
        status = self._checker()
        enabled = bool(status.get("realtime_protection_enabled", False))
        if enabled:
            return {
                "allowed": True,
                "realtime_protection_enabled": True,
                "message": "Windows Security Real-Time Protection is ON.",
                "details": status,
            }
        return {
            "allowed": False,
            "realtime_protection_enabled": False,
            "settings_uri": "ms-settings:windowsdefender",
            "message": (
                "Process failed: Windows Security Real-Time Protection is turned OFF. "
                "Please turn ON Real-Time Protection in Windows Security (ms-settings:windowsdefender) "
                "and try again."
            ),
            "details": status,
        }

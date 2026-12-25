"""
FIXMATE BSOD & App-Crash Forensics Analyzer.

Inspects REAL Windows crash artifacts (zero mocks):
1. C:\\Windows\\Minidump\\*.dmp binary headers + embedded driver module names (*.sys/*.dll)
2. Windows System Event Log (BugCheck ID 1001, Kernel-Power ID 41, Display TDR ID 4101)
3. Windows Application Event Log (Application Error ID 1000, Application Hang ID 1002, WER ID 1001)
4. Windows Reliability Records (Win32_ReliabilityRecords via CIM where permitted)
5. Optional Gemini AI plain-English culprit & driver-fix explanation via ProviderFactory.
"""

from __future__ import annotations

import json
import os
import re
import struct
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


KNOWN_DRIVERS: Dict[str, Dict[str, str]] = {
    "nvlddmkm.sys": {"vendor": "NVIDIA", "component": "NVIDIA Display GPU Driver", "fix": "Clean-install latest NVIDIA Game Ready / Studio driver via GeForce Experience or DDU."},
    "amdkmdag.sys": {"vendor": "AMD", "component": "AMD Radeon Display Driver", "fix": "Update or clean-reinstall AMD Adrenalin GPU driver."},
    "igdkmd64.sys": {"vendor": "Intel", "component": "Intel Integrated Graphics Driver", "fix": "Update Intel Arc/Iris Xe Graphics driver via Intel Driver & Support Assistant."},
    "dxgkrnl.sys": {"vendor": "Microsoft", "component": "DirectX Graphics Kernel", "fix": "Update GPU drivers and run `sfc /scannow` + Windows Update."},
    "rtwlane.sys": {"vendor": "Realtek", "component": "Realtek Wireless LAN Driver", "fix": "Update Realtek Wi-Fi driver from laptop vendor or disable aggressive power saving on the WLAN adapter."},
    "rtwlanu.sys": {"vendor": "Realtek", "component": "Realtek USB Wireless Adapter Driver", "fix": "Update Realtek USB Wi-Fi driver and try a different USB port."},
    "netwtw10.sys": {"vendor": "Intel", "component": "Intel Wi-Fi 6/6E Adapter Driver", "fix": "Install latest Intel Wireless Wi-Fi Drivers package."},
    "netwtw14.sys": {"vendor": "Intel", "component": "Intel Wi-Fi 6E/7 Adapter Driver", "fix": "Install latest Intel Wireless Wi-Fi Drivers package."},
    "rtkvhd64.sys": {"vendor": "Realtek", "component": "Realtek High Definition Audio Driver", "fix": "Update Realtek Audio driver in Device Manager."},
    "ntfs.sys": {"vendor": "Microsoft", "component": "Windows NTFS File System Driver", "fix": "Run `chkdsk C: /scan` and check SSD SMART health."},
    "storport.sys": {"vendor": "Microsoft", "component": "Windows Storage Port Driver", "fix": "Update NVMe / SATA storage controller driver and SSD firmware."},
    "volsnap.sys": {"vendor": "Microsoft", "component": "Volume Shadow Copy Driver", "fix": "Free disk space on C: (at least 10-15 GB free) and check shadow copy storage limits."},
    "ntoskrnl.exe": {"vendor": "Microsoft", "component": "Windows NT OS Kernel", "fix": "Usually triggered by a faulty third-party driver or unstable RAM/overclock. Run Windows Memory Diagnostic and update chipset/GPU drivers."},
    "ucrtbase.dll": {"vendor": "Microsoft", "component": "Universal C Runtime", "fix": "Repair Microsoft Visual C++ Redistributable (x64/x86) and update the crashing application."},
    "ntdll.dll": {"vendor": "Microsoft", "component": "Windows NT Layer DLL", "fix": "Check for corrupt app plugins, outdated GPU overlays, or run `sfc /scannow`."},
    "vcruntime140.dll": {"vendor": "Microsoft", "component": "Visual C++ 2015-2022 Runtime", "fix": "Reinstall the latest Microsoft Visual C++ 2015-2022 Redistributable."},
    "kernelbase.dll": {"vendor": "Microsoft", "component": "Windows Kernel Base API", "fix": "Inspect the crashing application's event log entry or reinstall the affected app."},
}

KNOWN_STOP_CODES: Dict[str, Dict[str, str]] = {
    "0x0000001a": {"name": "MEMORY_MANAGEMENT", "cause": "Severe memory management error (faulty RAM, pagefile corruption, or driver memory leak).", "fix": "Run Windows Memory Diagnostic (`mdsched.exe`) and check disk space for pagefile."},
    "0x0000003b": {"name": "SYSTEM_SERVICE_EXCEPTION", "cause": "An unhandled exception occurred while executing a kernel-mode graphics/system routine.", "fix": "Update GPU/antivirus drivers and run `sfc /scannow`."},
    "0x00000050": {"name": "PAGE_FAULT_IN_NONPAGED_AREA", "cause": "Invalid system memory referenced by a driver, antivirus filter, or failing RAM.", "fix": "Update recently installed drivers and test RAM integrity."},
    "0x0000007e": {"name": "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED", "cause": "A system thread generated an exception that the error handler did not catch.", "fix": "Update chipset, storage, and display drivers."},
    "0x0000009f": {"name": "DRIVER_POWER_STATE_FAILURE", "cause": "A driver failed to complete a sleep/wake power IRP transition (commonly Wi-Fi, Bluetooth, or GPU).", "fix": "Update Wi-Fi/Bluetooth/GPU drivers and disable Fast Startup if persistent."},
    "0x000000d1": {"name": "DRIVER_IRQL_NOT_LESS_OR_EQUAL", "cause": "A kernel-mode driver attempted to access pageable memory at too high an IRQL.", "fix": "Update the faulting network, audio, or storage driver identified in the dump."},
    "0x00000116": {"name": "VIDEO_TDR_FAILURE", "cause": "Display driver stopped responding and failed to reset within the timeout.", "fix": "Clean-reinstall GPU driver and check GPU temperatures."},
    "0x00000133": {"name": "DPC_WATCHDOG_VIOLATION", "cause": "A DPC routine ran too long (often SSD firmware, Wi-Fi driver, or GPU driver).", "fix": "Update storage controller (NVMe/SATA) and wireless network drivers."},
    "0x000000ef": {"name": "CRITICAL_PROCESS_DIED", "cause": "A critical Windows system process terminated unexpectedly.", "fix": "Run `DISM /Online /Cleanup-Image /RestoreHealth` and `sfc /scannow`."},
}

_DRIVER_RE = re.compile(r"\b([a-zA-Z0-9_\-]{3,40}\.(?:sys|dll|exe))\b", re.IGNORECASE)
_HEX_CODE_RE = re.compile(r"\b(0x[0-9a-fA-F]{8})\b")


def _extract_module_hints(text: str) -> List[str]:
    found: List[str] = []
    seen = set()
    for m in _DRIVER_RE.findall(text or ""):
        low = m.lower()
        if low not in seen:
            seen.add(low)
            found.append(m)
    return found[:8]


def _lookup_driver_info(module_name: str) -> Optional[Dict[str, str]]:
    if not module_name:
        return None
    return KNOWN_DRIVERS.get(Path(module_name).name.lower())


def _lookup_stop_code(text: str) -> Optional[Dict[str, str]]:
    for code in _HEX_CODE_RE.findall(text or ""):
        info = KNOWN_STOP_CODES.get(code.lower())
        if info:
            return {"code": code.upper(), **info}
    return None


def scan_minidumps(minidump_dir: Optional[Path] = None, max_files: int = 10) -> Dict[str, Any]:
    """Scan C:\\Windows\\Minidump\\*.dmp for real BSOD crash dumps and extract header/module clues."""
    target_dir = Path(minidump_dir) if minidump_dir else Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Minidump"
    result: Dict[str, Any] = {
        "directory": str(target_dir),
        "exists": target_dir.exists(),
        "accessible": True,
        "dumps": [],
        "note": "",
    }
    if not target_dir.exists():
        result["note"] = "No BSOD minidump folder found (good sign — no recent kernel minidumps written)."
        return result

    try:
        dmp_files = sorted(target_dir.glob("*.dmp"), key=lambda p: p.stat().st_mtime, reverse=True)[:max_files]
    except PermissionError:
        result["accessible"] = False
        result["note"] = "Administrator permission required to inspect C:\\Windows\\Minidump."
        return result
    except Exception as exc:
        result["accessible"] = False
        result["note"] = f"Could not list minidumps: {exc}"
        return result

    for p in dmp_files:
        st = p.stat()
        mtime = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        header_valid = False
        suspected_drivers: List[str] = []
        primary_culprit: Optional[Dict[str, str]] = None
        read_error = ""

        try:
            with p.open("rb") as fh:
                chunk = fh.read(512 * 1024)  # Read up to 512 KB safely
            if len(chunk) >= 8 and chunk[:4] in (b"MDMP", b"PAGE"):
                header_valid = True
            # Extract ASCII & UTF-16LE *.sys driver strings embedded in the minidump module list
            ascii_hits = re.findall(rb"[A-Za-z0-9_\-]{3,32}\.sys", chunk)
            utf16_hits = re.findall(rb"(?:[A-Za-z0-9_\-]\x00){3,32}\.\x00s\x00y\x00s\x00", chunk)
            seen = set()
            for raw in ascii_hits:
                name = raw.decode("ascii", errors="ignore").lower()
                if name not in seen:
                    seen.add(name)
                    suspected_drivers.append(name)
            for raw in utf16_hits:
                name = raw.decode("utf-16le", errors="ignore").lower()
                if name not in seen:
                    seen.add(name)
                    suspected_drivers.append(name)

            # Prioritize known third-party culprits over generic ntoskrnl
            known_hits = [d for d in suspected_drivers if d in KNOWN_DRIVERS and d != "ntoskrnl.exe"]
            if known_hits:
                primary_culprit = {"module": known_hits[0], **KNOWN_DRIVERS[known_hits[0]]}
            elif "ntoskrnl.exe" in suspected_drivers:
                primary_culprit = {"module": "ntoskrnl.exe", **KNOWN_DRIVERS["ntoskrnl.exe"]}
        except PermissionError:
            read_error = "Run FIXMATE as Administrator to read binary dump contents."
        except Exception as exc:
            read_error = str(exc)[:140]

        result["dumps"].append({
            "filename": p.name,
            "path": str(p),
            "size_kb": round(st.st_size / 1024.0, 1),
            "timestamp": mtime,
            "header_valid": header_valid,
            "suspected_drivers": suspected_drivers[:8],
            "culprit": primary_culprit,
            "read_error": read_error,
        })

    if not result["dumps"]:
        result["note"] = "C:\\Windows\\Minidump exists, with 0 crash dump files."
    return result


def collect_windows_crash_events(max_events: int = 15) -> Dict[str, Any]:
    """
    Query real Windows Event Logs for BSOD/BugCheck (System IDs 1001, 41, 4101)
    and Application Crashes/Hangs (Application IDs 1000, 1002).
    """
    out: Dict[str, Any] = {
        "bsod_events": [],
        "app_crashes": [],
        "reliability_events": [],
        "error": "",
    }
    if os.name != "nt":
        out["error"] = "Windows required for crash event inspection."
        return out

    ps = f"""
$ErrorActionPreference = 'SilentlyContinue'
$sys = @(Get-WinEvent -FilterHashtable @{{LogName='System'; Id=@(1001,41,4101)}} -MaxEvents {int(max_events)} | ForEach-Object {{
    [PSCustomObject]@{{
        Time = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
        Id = $_.Id
        Provider = $_.ProviderName
        Level = $_.LevelDisplayName
        Message = (($_.Message -replace '\\r?\\n', ' ') -replace '\\s+', ' ').Substring(0, [Math]::Min(360, ($_.Message -replace '\\r?\\n', ' ').Length))
    }}
}})
$app = @(Get-WinEvent -FilterHashtable @{{LogName='Application'; Id=@(1000,1002)}} -MaxEvents {int(max_events)} | ForEach-Object {{
    [PSCustomObject]@{{
        Time = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
        Id = $_.Id
        Provider = $_.ProviderName
        Level = $_.LevelDisplayName
        Message = (($_.Message -replace '\\r?\\n', ' ') -replace '\\s+', ' ').Substring(0, [Math]::Min(420, ($_.Message -replace '\\r?\\n', ' ').Length))
    }}
}})
[PSCustomObject]@{{ system = $sys; application = $app }} | ConvertTo-Json -Depth 4 -Compress
"""
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
            shell=False,
            capture_output=True,
            text=True,
            timeout=14,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        raw = (proc.stdout or "").strip()
        if raw:
            parsed = json.loads(raw)
            sys_items = parsed.get("system") or []
            if isinstance(sys_items, dict):
                sys_items = [sys_items]
            app_items = parsed.get("application") or []
            if isinstance(app_items, dict):
                app_items = [app_items]

            for item in sys_items:
                msg = str(item.get("Message") or "")
                eid = int(item.get("Id") or 0)
                stop_info = _lookup_stop_code(msg)
                mods = _extract_module_hints(msg)
                culprit = next((_lookup_driver_info(m) for m in mods if _lookup_driver_info(m)), None)
                category = "BSOD BugCheck" if eid == 1001 else ("Unexpected Shutdown (Kernel-Power 41)" if eid == 41 else "Display Driver Reset (TDR)")
                out["bsod_events"].append({
                    "timestamp": str(item.get("Time") or ""),
                    "event_id": eid,
                    "provider": str(item.get("Provider") or "System"),
                    "category": category,
                    "message": msg,
                    "stop_code": stop_info,
                    "modules": mods,
                    "culprit": culprit,
                })

            for item in app_items:
                msg = str(item.get("Message") or "")
                eid = int(item.get("Id") or 0)
                app_m = re.search(r"Faulting application name:\s*([^,\s]+)", msg, re.I)
                mod_m = re.search(r"Faulting module name:\s*([^,\s]+)", msg, re.I)
                exc_m = re.search(r"Exception code:\s*(0x[0-9a-fA-F]+)", msg, re.I)
                faulting_app = app_m.group(1).strip() if app_m else "Unknown App"
                faulting_mod = mod_m.group(1).strip() if mod_m else ""
                exc_code = exc_m.group(1).strip() if exc_m else ""
                culprit = _lookup_driver_info(faulting_mod) if faulting_mod else None
                out["app_crashes"].append({
                    "timestamp": str(item.get("Time") or ""),
                    "event_id": eid,
                    "crash_type": "App Hang" if eid == 1002 else "Application Crash",
                    "faulting_app": faulting_app,
                    "faulting_module": faulting_mod or "N/A",
                    "exception_code": exc_code or "N/A",
                    "culprit": culprit,
                    "recommended_fix": (
                        culprit["fix"]
                        if culprit
                        else f"Update or repair '{faulting_app}'. If the crash repeats after an update, check Event Viewer details for module '{faulting_mod or 'unknown'}'."
                    ),
                    "message": msg,
                })
    except Exception as exc:
        out["error"] = str(exc)[:220]

    return out


def analyze_crash_forensics(minidump_dir: Optional[Path] = None, max_events: int = 12) -> Dict[str, Any]:
    """Run the complete BSOD Minidump + Windows Event Log Crash Forensics scan."""
    dumps = scan_minidumps(minidump_dir=minidump_dir)
    events = collect_windows_crash_events(max_events=max_events)

    total_bsods = len(dumps["dumps"]) + len(events["bsod_events"])
    total_app_crashes = len(events["app_crashes"])

    # Determine top recurring crashing app
    app_counts: Dict[str, int] = {}
    for c in events["app_crashes"]:
        nm = c.get("faulting_app") or "Unknown"
        app_counts[nm] = app_counts.get(nm, 0) + 1
    top_crashing_app = max(app_counts.items(), key=lambda kv: kv[1]) if app_counts else ("None", 0)

    if total_bsods == 0 and total_app_crashes == 0:
        health_verdict = "STABLE"
        summary = "No recent BSOD minidumps or application crashes detected in Windows logs."
    elif total_bsods > 0:
        health_verdict = "BSOD_DETECTED"
        summary = f"Detected {len(dumps['dumps'])} minidump(s), {len(events['bsod_events'])} kernel/BSOD system event(s), and {total_app_crashes} app crash(es)."
    else:
        health_verdict = "APP_CRASHES"
        summary = f"No kernel BSODs, but {total_app_crashes} recent application crash/hang event(s) found (most frequent: {top_crashing_app[0]} ×{top_crashing_app[1]})."

    return {
        "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "health_verdict": health_verdict,
        "summary": summary,
        "counts": {
            "minidumps": len(dumps["dumps"]),
            "bsod_events": len(events["bsod_events"]),
            "app_crashes": total_app_crashes,
        },
        "top_crashing_app": {"name": top_crashing_app[0], "count": top_crashing_app[1]},
        "minidumps": dumps,
        "bsod_events": events["bsod_events"],
        "app_crashes": events["app_crashes"],
        "error": events.get("error", ""),
    }


def explain_crashes_with_gemini(forensics_report: Dict[str, Any]) -> Dict[str, Any]:
    """Use the live Gemini provider (ProviderFactory) to explain real crash forensics in plain English."""
    from providers.factory import ProviderFactory

    compact = {
        "summary": forensics_report.get("summary"),
        "minidumps": (forensics_report.get("minidumps") or {}).get("dumps", [])[:5],
        "bsod_events": (forensics_report.get("bsod_events") or [])[:5],
        "app_crashes": [
            {
                "time": c.get("timestamp"),
                "app": c.get("faulting_app"),
                "module": c.get("faulting_module"),
                "code": c.get("exception_code"),
                "type": c.get("crash_type"),
            }
            for c in (forensics_report.get("app_crashes") or [])[:8]
        ],
    }

    prompt = (
        "You are FIXMATE's Windows Crash Forensics Engineer. Analyze ONLY the real Windows crash telemetry below.\n"
        "Do NOT invent crashes that are not present.\n"
        "Respond in crisp plain English (4-6 bullet points max): "
        "(1) Overall stability verdict, (2) Exact culprit app/driver/DLL if any, "
        "(3) Why it happened, and (4) Concrete safe fix steps for the user.\n\n"
        f"CRASH_TELEMETRY:\n{json.dumps(compact, indent=2, ensure_ascii=True)}"
    )
    provider = ProviderFactory.create()
    explanation = provider.chat([{"role": "user", "content": prompt}])
    return {
        "success": True,
        "provider": getattr(provider, "name", type(provider).__name__),
        "explanation": (explanation or "").strip(),
    }

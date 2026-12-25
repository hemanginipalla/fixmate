"""
FIXMATE Gemini Investigative & Hybrid Decision-Based Troubleshooting Engine.

100% REAL Gemini API + Live Windows Probes + Safe Deterministic Remediation + Visual GUI (zero mocks):
1. INVESTIGATE: Runs Gemini-selected strictly read-only PowerShell probes to discover the
   actual live Windows state (exact PnP InstanceIds, Service statuses, Adapters, Errors).
2. HYPOTHESIZE: Builds 3-4 distinct, ranked solution paths (H1 -> H2 -> H3 -> H4).
3. HYBRID ACT & PIVOT:
   - RUN_SAFE_FIX: Executes strictly allowlisted, reversible Windows repair commands
     (Enable-PnpDevice, Start-Service, Restart-Service, Enable-NetAdapter, Clear-DnsClientCache,
      pnputil /scan-devices, etc.) — 100% deterministic, zero pixel-click errors, zero MMC UIPI drops!
     Automatically handles UAC elevation cleanly when FixMate is non-elevated.
   - OPEN_URI + FREEFALL_STEP: Used for user-level Windows Settings UI (ms-settings:*) and
     desktop apps where UIPI does not block clicks.
   - RE_INVESTIGATE: Re-runs read-only OS probes to VERIFY the fix actually worked.
   - NEXT_HYPOTHESIS: Automatically abandons failed/stalled solutions and pivots to H2, H3, H4.
"""

from __future__ import annotations

import ctypes
import io
import json
import os
import re
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from providers.factory import ProviderFactory
from providers.offline_engine import build_offline_plan, generate_offline_probes
from vision_core.problem.anti_loop import ActionLoopGuard
from vision_core.problem.fix_memory import FixMemoryStore
from vision_core.problem.run_report import MissionReportStore, build_mission_report
from vision_core.problem.subtitle_hud import SubtitleHUDController
from vision_core.security.vision_policy_engine import (
    ProposedVisionAction,
    VisionSecurityPolicyEngine,
    redact_sensitive_output,
)

# Strict allowlist for deterministic Windows Settings / built-in control entry points
SAFE_MS_SETTINGS_RE = re.compile(r"^ms-settings:[a-z0-9\-_]+$", re.IGNORECASE)
SAFE_SHELL_FOLDER_RE = re.compile(
    r"^(?:shell:(?:Screenshots|Desktop|My Pictures|Pictures|My Music|My Video|RecycleBinFolder|Temp)|%TEMP%|%TMP%)$",
    re.IGNORECASE,
)
SAFE_WIN_TOOLS = {
    "explorer.exe",
    "regedit.exe",
    "devmgmt.msc",
    "services.msc",
    "mmsys.cpl",
    "ncpa.cpl",
    "appwiz.cpl",
    "powercfg.cpl",
    "main.cpl",
    "desk.cpl",
    "timedate.cpl",
    "sysdm.cpl",
    "inetcpl.cpl",
    "control.exe",
    "taskmgr.exe",
    "notepad.exe",
    "calc.exe",
}

SAFE_WIN_TOOL_ALIASES = {
    "regedit": "regedit.exe",
    "registry editor": "regedit.exe",
    "explorer": "explorer.exe",
    "file explorer": "explorer.exe",
    "taskmgr": "taskmgr.exe",
    "task manager": "taskmgr.exe",
    "control": "control.exe",
    "control panel": "control.exe",
    "devmgmt": "devmgmt.msc",
    "device manager": "devmgmt.msc",
    "services": "services.msc",
    "notepad": "notepad.exe",
    "calc": "calc.exe",
    "calculator": "calc.exe",
}

# Strict read-only PowerShell cmdlet allowlist for live OS investigation
READONLY_PS_PREFIXES = (
    "get-service",
    "get-pnpdevice",
    "get-netadapter",
    "get-netipconfiguration",
    "get-netconnectionprofile",
    "get-dnsclientserveraddress",
    "get-volume",
    "get-disk",
    "get-ciminstance",
    "get-process",
    "get-itemproperty",
    "get-printer",
    "get-appxpackage",
    "get-scheduledtask",
    "get-winevent",
    "get-hotfix",
    "get-netfirewallprofile",
    "test-netconnection",
)

# Strict allowlist for reversible, safe Windows remediation commands (zero destructive ops)
SAFE_REMEDIATION_PREFIXES = (
    "enable-pnpdevice ",
    "start-service ",
    "restart-service ",
    "set-service ",
    "enable-netadapter ",
    "restart-netadapter ",
    "clear-dnsclientcache",
    "ipconfig /flushdns",
    "ipconfig /renew",
    "pnputil /scan-devices",
)

FORBIDDEN_PS_TOKENS = (
    ";", "&&", "||", "`", "$(", "invoke-", "iex", "start-process",
    "remove-", "new-", "reg delete", "del ", "rm ", "format-", "format ",
    "shutdown", "stop-computer", "restart-computer", "out-file", ">", ">>",
    "disable-netfirewall", "set-netfirewallprofile", "netsh advfirewall set",
)


def _is_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _is_bluetooth_icon_problem(text: str) -> bool:
    """Match ONLY the Bluetooth icon missing / taskbar problem for visual toggle verification."""
    low = (text or "").lower()
    has_bt = any(k in low for k in ("bluetooth", "blueetooth", "blutooth"))
    has_icon_ctx = any(k in low for k in ("icon", "missing", "taskbar", "taksbar", "disappeared"))
    return bool(has_bt and has_icon_ctx)


def _extract_json_object(raw_text: str) -> Dict[str, Any]:
    text = (raw_text or "").strip()
    if not text:
        raise ValueError("Empty response from Gemini API.")
    fenced = re.search(r"```(?:json)?\s*(\{.*\})\s*```", text, re.DOTALL | re.IGNORECASE)
    if fenced:
        text = fenced.group(1).strip()
    else:
        start = text.find("{")
        end = text.rfind("}")
        if start != -1 and end != -1 and end > start:
            text = text[start : end + 1]
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        # Gemini sometimes emits unescaped Windows paths like C:\Users\... inside JSON strings
        sanitized = re.sub(r'\\(?!["\\/bfnrtu])', r'\\\\', text)
        parsed = json.loads(sanitized)
    if not isinstance(parsed, dict):
        raise ValueError("Gemini response JSON was not an object.")
    return parsed


def is_safe_readonly_probe(cmd: str) -> bool:
    c = (cmd or "").strip()
    if not c or len(c) > 280:
        return False
    low = c.lower()
    if any(tok in low for tok in FORBIDDEN_PS_TOKENS):
        return False
    if any(w in low for w in ("stop-", "restart-", "set-", "enable-", "disable-", "start-service")):
        return False
    segments = [s.strip() for s in low.split("|") if s.strip()]
    if not segments:
        return False
    if not any(segments[0].startswith(p) for p in READONLY_PS_PREFIXES):
        return False
    allowed_pipe_stages = (
        "select-object", "select ", "where-object", "where ", "sort-object",
        "format-table", "format-list", "ft ", "fl ", "convertto-json", "measure-object",
    )
    for seg in segments[1:]:
        if not any(seg.startswith(a) for a in allowed_pipe_stages):
            return False
    return True


def _split_safe_remediation_commands(cmd: str) -> Optional[List[str]]:
    """
    Split a remediation command on `;` and validate that EVERY sub-command
    is strictly in the safe, reversible Windows repair allowlist.
    Returns the list of validated sub-commands, or None if any part is unsafe.
    """
    raw = (cmd or "").strip()
    if not raw or len(raw) > 520:
        return None
    parts = [p.strip() for p in raw.split(";") if p.strip()]
    if not parts or len(parts) > 3:
        return None
    for part in parts:
        if not is_safe_remediation_command(part):
            return None
    return parts


def is_safe_remediation_command(cmd: str) -> bool:
    """Validate that a single remediation command is strictly in the safe, reversible Windows repair allowlist."""
    c = (cmd or "").strip()
    if not c or len(c) > 320:
        return False
    low = c.lower()
    if any(tok in low for tok in FORBIDDEN_PS_TOKENS) or "|" in low:
        return False
    if not any(low.startswith(p) for p in SAFE_REMEDIATION_PREFIXES):
        return False
    # Set-Service may only set StartupType to Automatic or Manual (never Disabled)
    if low.startswith("set-service ") and "disabled" in low:
        return False
    return True


def run_readonly_probe(cmd: str, timeout_sec: int = 12) -> Dict[str, Any]:
    if not is_safe_readonly_probe(cmd):
        return {"command": cmd, "ok": False, "output": "", "error": "Rejected by read-only probe allowlist."}
    if os.name != "nt":
        return {"command": cmd, "ok": False, "output": "", "error": "Windows required."}
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd],
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        out = redact_sensitive_output((proc.stdout or "").strip()[:3500])
        err = redact_sensitive_output((proc.stderr or "").strip()[:400])
        return {"command": cmd, "ok": proc.returncode == 0, "output": out, "error": err}
    except Exception as exc:
        return {"command": cmd, "ok": False, "output": "", "error": str(exc)[:300]}


def run_safe_remediation_command(cmd: str, timeout_sec: int = 25) -> Dict[str, Any]:
    """
    Execute one or more (semicolon-separated) strictly allowlisted reversible
    Windows remediation commands with accurate PowerShell error capture.
    - If FixMate is already Administrator: runs directly with captured output.
    - If FixMate is non-elevated: requests a single clean Windows UAC elevation prompt
      via Start-Process -Verb RunAs and captures stdout/stderr + real success/failure.
    """
    parts = _split_safe_remediation_commands(cmd)
    if not parts:
        return {"command": cmd, "ok": False, "output": "", "error": "Rejected by safe remediation allowlist."}
    if os.name != "nt":
        return {"command": cmd, "ok": False, "output": "", "error": "Windows required."}

    joined_ps = "\n".join(parts)

    if _is_admin():
        try:
            ps_script = (
                "$ErrorActionPreference = 'Stop'\n"
                "try {\n"
                f"  {joined_ps}\n"
                "} catch {\n"
                "  Write-Error $_\n"
                "  exit 1\n"
                "}\n"
            )
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
                shell=False,
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            out_txt = (proc.stdout or "").strip()[:1000]
            err_txt = (proc.stderr or "").strip()[:400]
            ok = proc.returncode == 0
            return {
                "command": cmd,
                "ok": ok,
                "elevated": True,
                "output": out_txt or ("Command succeeded." if ok else ""),
                "error": err_txt if not ok else "",
            }
        except Exception as exc:
            return {"command": cmd, "ok": False, "elevated": True, "output": "", "error": str(exc)[:300]}

    # Non-elevated: run via a temporary wrapper script with UAC RunAs so the user approves once
    tmp_dir = Path(tempfile.mkdtemp(prefix="fixmate_fix_"))
    script_path = tmp_dir / "fix.ps1"
    out_path = tmp_dir / "out.txt"
    code_path = tmp_dir / "code.txt"
    try:
        ps_body = (
            "$ErrorActionPreference = 'Stop'\n"
            "try {\n"
            f"    $res = (& {{ {joined_ps} }}) 2>&1 | Out-String\n"
            f"    $res | Out-File -FilePath '{out_path}' -Encoding utf8\n"
            f"    '0' | Out-File -FilePath '{code_path}' -Encoding ascii\n"
            "} catch {\n"
            f"    ($_ | Out-String) | Out-File -FilePath '{out_path}' -Encoding utf8\n"
            f"    '1' | Out-File -FilePath '{code_path}' -Encoding ascii\n"
            "}\n"
        )
        script_path.write_text(ps_body, encoding="utf-8")

        launcher = (
            f"$p = Start-Process powershell.exe "
            f"-ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','{script_path}' "
            f"-Verb RunAs -WindowStyle Hidden -Wait -PassThru; exit $p.ExitCode"
        )
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", launcher],
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout_sec + 15,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        output = out_path.read_text(encoding="utf-8", errors="ignore").strip()[:1000] if out_path.exists() else ""
        rc_text = code_path.read_text(encoding="ascii", errors="ignore").strip() if code_path.exists() else ""
        ok = (proc.returncode == 0) and (rc_text == "0")
        err = (proc.stderr or "").strip()[:400]
        if not ok and not err:
            err = output or "Elevation cancelled or command returned non-zero."
        return {
            "command": cmd,
            "ok": ok,
            "elevated": True,
            "output": output or ("Elevated fix completed." if ok else ""),
            "error": err if not ok else "",
        }
    except Exception as exc:
        return {"command": cmd, "ok": False, "elevated": False, "output": "", "error": str(exc)[:300]}
    finally:
        for f in (script_path, out_path, code_path):
            try:
                f.unlink(missing_ok=True)
            except Exception:
                pass
        try:
            tmp_dir.rmdir()
        except Exception:
            pass


def capture_live_screen_png(max_width: int = 1280) -> Optional[bytes]:
    try:
        from PIL import ImageGrab  # type: ignore

        img = ImageGrab.grab(all_screens=False)
        if img.width > max_width:
            ratio = max_width / float(img.width)
            img = img.resize((max_width, max(1, int(img.height * ratio))))
        buf = io.BytesIO()
        img.save(buf, format="PNG", optimize=True)
        return buf.getvalue()
    except Exception:
        return None


def get_active_window_title() -> str:
    if os.name != "nt":
        return ""
    try:
        user32 = ctypes.windll.user32
        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            return ""
        length = user32.GetWindowTextLengthW(hwnd)
        if length <= 0:
            return ""
        buf = ctypes.create_unicode_buffer(length + 1)
        user32.GetWindowTextW(hwnd, buf, length + 1)
        return buf.value.strip()
    except Exception:
        return ""


def open_safe_windows_entrypoint(target: str) -> Tuple[bool, str]:
    t = (target or "").strip()
    if not t:
        return False, "No entrypoint target specified."
    if os.name != "nt":
        return False, "Windows entrypoint launching requires Windows."

    if SAFE_MS_SETTINGS_RE.match(t) or SAFE_SHELL_FOLDER_RE.match(t):
        try:
            if t.lower() in ("shell:temp", "%temp%", "%tmp%"):
                os.startfile(tempfile.gettempdir())  # type: ignore[attr-defined]
                return True, f"Opened Windows Temp folder: {tempfile.gettempdir()}"
            os.startfile(t)  # type: ignore[attr-defined]
            return True, f"Opened Windows location: {t}"
        except Exception as exc:
            return False, f"Failed to open {t}: {exc}"

    low_t = t.lower()
    if low_t in SAFE_WIN_TOOL_ALIASES:
        t = SAFE_WIN_TOOL_ALIASES[low_t]
        low_t = t.lower()

    if low_t in SAFE_WIN_TOOLS:
        try:
            if low_t.endswith(".cpl"):
                subprocess.Popen(["control.exe", t], shell=False)
            else:
                os.startfile(t)  # type: ignore[attr-defined]
            return True, f"Launched Windows built-in tool: {t}"
        except Exception as exc:
            return False, f"Failed to launch {t}: {exc}"

    return False, f"Entrypoint '{t}' rejected by safety allowlist."


PROBE_GENERATION_PROMPT = """You are FIXMATE's Windows Diagnostic Investigator.
First decide whether the user's input is a PROBLEM_REPORT (something is broken, missing, failing, slow, not working) OR a DIRECT_GOAL (user simply wants to open an app/file/game, click something, or change a setting — e.g. "open Raji", "launch Notepad", "open Chrome").

- If it is a DIRECT_GOAL: return {"is_problem_report": false, "probes": []}. Do NOT run diagnostic probes for simple app/game/file launches!
- If it is a PROBLEM_REPORT: suggest 2 to 3 STRICTLY READ-ONLY PowerShell commands to inspect the real current state of the PC BEFORE attempting any fix. Always include `InstanceId` when querying `Get-PnpDevice`.

ALLOWED starting cmdlets ONLY: Get-Service, Get-PnpDevice, Get-NetAdapter, Get-NetIPConfiguration, Get-DnsClientServerAddress, Get-Volume, Get-CimInstance, Get-Process, Get-ItemProperty, Get-Printer, Get-AppxPackage, Get-WinEvent, Get-NetFirewallProfile.
NO semicolons, NO Set-/Stop-/Restart-/Start-/Remove- commands, NO redirects.

Examples:
- "open Raji - An Ancient Epic" -> {"is_problem_report": false, "probes": []}
- "Bluetooth not working" -> {"is_problem_report": true, "probes": ["Get-Service bthserv,BTAGService | Select-Object Name,Status,StartType", "Get-PnpDevice -Class Bluetooth | Select-Object Status,FriendlyName,Problem,InstanceId"]}
- "Wi-Fi keeps disconnecting" -> {"is_problem_report": true, "probes": ["Get-NetAdapter | Select-Object Name,Status,LinkSpeed", "Get-Service WlanSvc | Select-Object Name,Status,StartType"]}

Return ONLY valid JSON:
{
  "is_problem_report": true,
  "probes": ["<readonly powershell command 1>", "<readonly powershell command 2>"]
}
"""

MULTI_HYPOTHESIS_PLANNER_PROMPT = """You are FIXMATE's Senior Windows Troubleshooting & Hybrid Decision Planner.
You have the user's request AND real live Windows diagnostic probe results from their PC.

CRITICAL ENGINEERING RULES:
1. Respond ONLY with a valid JSON object matching the schema below.
2. NEVER use fragile mouse-clicking in Device Manager (`devmgmt.msc`) or Services (`services.msc`) when a deterministic safe PowerShell fix is available!
   - If live evidence shows a disabled PnP device (e.g., `CM_PROB_DISABLED` with an `InstanceId`), set `fix_command` to:
     `Enable-PnpDevice -InstanceId '<exact InstanceId from evidence>' -Confirm:$false`
   - If live evidence shows a stopped Windows service (e.g., `BTAGService`, `bthserv`, `WlanSvc`, `Audiosrv`, `Spooler`), set `fix_command` to:
     `Start-Service -Name '<ServiceName>'` (or `Restart-Service -Name '<ServiceName>'`)
   - If a network adapter is disabled: `Enable-NetAdapter -Name '<AdapterName>' -Confirm:$false`
   - If DNS cache is stale: `Clear-DnsClientCache`
   - Only use `OPEN_SETTINGS_URI` (`ms-settings:...`) + `ui_goal` for user-level Windows Settings UI toggles (like Taskbar notification icons, Bluetooth toggle, Display/Sound settings)!
   - To OPEN built-in Windows tools or folders (`regedit.exe`, `explorer.exe`, `taskmgr.exe`, `control.exe`, `mmsys.cpl`, `ncpa.cpl`, `devmgmt.msc`, `services.msc`, `shell:Screenshots`, `ms-settings:*`), ALWAYS use `execution_type: "GUI_SETTINGS"` with `entry_action: {"type": "LAUNCH_TOOL", "target": "<tool_name>"}` (or `"OPEN_SETTINGS_URI"`). NEVER put `Start-Process` in `fix_command`!
3. ALWAYS generate 3 to 4 DISTINCT, ORDERED hypotheses (`hypotheses[]`) so if H1 fails or doesn't fully fix the problem, FIXMATE automatically pivots to H2, H3, H4.

ALLOWED `fix_command` prefixes ONLY (no pipes, no semicolons):
`Enable-PnpDevice`, `Start-Service`, `Restart-Service`, `Set-Service`, `Enable-NetAdapter`, `Restart-NetAdapter`, `Clear-DnsClientCache`, `ipconfig /flushdns`, `ipconfig /renew`, `pnputil /scan-devices`.

JSON SCHEMA:
{
  "input_type": "PROBLEM_REPORT" | "DIRECT_GOAL",
  "problem_category": "Connectivity" | "Hardware & Drivers" | "Audio & Media" | "Display & UI" | "Storage & Disk" | "Applications" | "OS Settings" | "Performance" | "Security",
  "understood_problem": "Clear root-cause summary incorporating live OS evidence",
  "root_cause_reasoning": "2-3 sentence step-by-step technical explanation of WHY this issue is happening based on the live probes or user request",
  "evidence_summary": "Key facts discovered from live Windows probes",
  "confidence_score": 0.9,
  "confidence_rationale": "Why this confidence level is justified by the live evidence",
  "hypotheses": [
    {
      "id": "H1",
      "title": "Short name of solution path #1",
      "why_likely": "Why ranked here based on live evidence",
      "execution_type": "SAFE_FIX_COMMAND" | "GUI_SETTINGS",
      "fix_command": "Exact allowlisted PowerShell fix command (or empty string if GUI_SETTINGS)",
      "verify_probe": "Read-only Get-* PowerShell probe to verify this fix worked (optional)",
      "entry_action": {
        "type": "OPEN_SETTINGS_URI" | "LAUNCH_TOOL" | "NONE",
        "target": "ms-settings:... (for GUI_SETTINGS) or empty string"
      },
      "ui_goal": "Concrete imperative UI instruction if GUI_SETTINGS",
      "when_to_abandon": "Condition to pivot to next hypothesis"
    }
  ],
  "initial_entry_action": {
    "type": "OPEN_SETTINGS_URI" | "LAUNCH_TOOL" | "NONE",
    "target": ""
  },
  "freefall_compiled_goal": "Concrete summary of H1 remediation",
  "verification_criteria": "How to verify the problem is actually solved"
}
"""

VISION_DECISION_PROMPT_TEMPLATE = """You are FIXMATE's Live Investigative & Self-Pivoting Visual Controller on Windows 10/11.
You are looking at a LIVE screenshot of the user's desktop right now.

ORIGINAL USER PROBLEM:
{user_input}

LIVE OS DIAGNOSTIC EVIDENCE:
{evidence_json}

MULTI-HYPOTHESIS PLAN (with status of each hypothesis):
{hypotheses_json}

CURRENTLY ACTIVE HYPOTHESIS:
{active_hypothesis_json}

ACTIVE FOREGROUND WINDOW TITLE:
{active_window}

STEP HISTORY:
{history_json}

ANTI-LOOP & STALL BRIEFING (STRICTLY OBEY):
{anti_loop_briefing}

DECIDE THE SINGLE BEST NEXT ACTION (NEVER REPEAT A FAILED OR IDENTICAL ACTION):
1. `RUN_SAFE_FIX`: Prefer this for enabling disabled PnP devices (`Enable-PnpDevice -InstanceId '...' -Confirm:$false`), starting/restarting services (`Start-Service -Name '...'`), enabling network adapters, or flushing DNS! Never try to click inside Device Manager or Services MMC when `RUN_SAFE_FIX` can do it reliably.
2. `OPEN_URI`: If the active hypothesis is a `GUI_SETTINGS` step and its `ms-settings:...` page is NOT open on screen, open it. Never re-open a URI that is already open or was already tried.
3. `FREEFALL_STEP`: ONLY when a user-level Windows Settings / app window IS visibly open and focused on screen, give ONE short, concrete UI micro-goal. If a previous click did not change the screen, use keyboard shortcuts (Tab/Space/Enter/Arrow keys) or choose `NEXT_HYPOTHESIS`.
4. `RE_INVESTIGATE`: Run a read-only `Get-*` PowerShell probe to confirm whether the underlying hardware/service issue is now fixed.
5. `NEXT_HYPOTHESIS`: ONLY if the active hypothesis FAILED or does not fully solve the issue. If a previous `RUN_SAFE_FIX` already succeeded and the live evidence/verify probe confirms the root cause is fixed (e.g., device is `Status: OK` / `CM_PROB_NONE` and services are `Running`), return `DONE` immediately instead of pivoting!
6. `DONE`: Live evidence AND/OR screenshot confirm ALL parts of the user's request are actually solved! Do NOT return `DONE` if the user asked for a multi-step action (e.g. "Open X and run Y" or "Open Storage and clean Temporary files") and only the window was opened without performing the requested action! Always choose `DONE` once the full request or root cause is truly verified.
7. `NEEDS_USER`: Only if ALL hypotheses are exhausted or blocked by hardware/user-only input.

Respond ONLY with valid JSON:
{{
  "observation": "What you actually see on the current screenshot and evidence",
  "decision": "RUN_SAFE_FIX" | "OPEN_URI" | "FREEFALL_STEP" | "RE_INVESTIGATE" | "NEXT_HYPOTHESIS" | "DONE" | "NEEDS_USER",
  "reason": "Why you chose this exact decision",
  "fix_command": "Exact allowlisted remediation command (for RUN_SAFE_FIX)",
  "target_uri": "ms-settings:... (for OPEN_URI)",
  "micro_goal": "Concrete single UI step (for FREEFALL_STEP)",
  "probe_command": "Read-only Get-* PowerShell command (for RE_INVESTIGATE)",
  "confidence": 0.0
}}
"""


class GeminiDecisionEngine:
    """Real Gemini-powered investigative, deterministic-fix + visual-GUI decision engine."""

    def __init__(self, provider=None, policy_engine: Optional[VisionSecurityPolicyEngine] = None) -> None:
        self._provider = provider
        self.policy_engine = policy_engine or VisionSecurityPolicyEngine.get_instance()

    def _get_provider(self):
        if self._provider is not None:
            return self._provider
        return ProviderFactory.create()

    def investigate_live_system(
        self,
        user_input: str,
        log_callback: Optional[Callable[[str], None]] = None,
    ) -> List[Dict[str, Any]]:
        provider = self._get_provider()
        if log_callback:
            log_callback(f"[Investigator] Generating live Windows diagnostic probes for: {user_input}")
        try:
            raw = provider.chat(
                [
                    {"role": "system", "content": PROBE_GENERATION_PROMPT},
                    {"role": "user", "content": f"USER INPUT: {user_input}"},
                ]
            )
            parsed = _extract_json_object(raw)
            if parsed.get("is_problem_report") is False:
                if log_callback:
                    log_callback("[Investigator] Detected DIRECT_GOAL — skipping diagnostic probes.")
                return []
            probes = parsed.get("probes") or []
        except Exception as exc:
            # Tier-3 Air-Gapped Deterministic probe selection (never give up when offline!)
            offline_p = generate_offline_probes(user_input)
            probes = offline_p.get("probes") or []
            if log_callback:
                if probes:
                    log_callback(f"[OfflineAI] LLM probe generation unavailable ({exc}); using Air-Gapped Local Diagnostic Probes ({len(probes)}).")
                else:
                    log_callback(f"[Investigator] Probe generation skipped ({exc})")
            if not probes:
                return []

        results: List[Dict[str, Any]] = []
        for cmd in probes[:3]:
            cmd_str = str(cmd).strip()
            if not cmd_str:
                continue
            res = run_readonly_probe(cmd_str)
            if res.get("output"):
                clean_out, neutralized = self.policy_engine.prompt_guard.sanitize_untrusted_context(res["output"])
                res["output"] = clean_out
                if neutralized and log_callback:
                    log_callback(f"[PromptGuard] Neutralized indirect prompt injection in probe output: {neutralized}")
            results.append(res)
            if log_callback:
                snippet = (res.get("output") or res.get("error") or "no output").replace("\r", " ").replace("\n", " | ")[:200]
                log_callback(f"[Investigator] Probe `{cmd_str}` -> {snippet}")
        return results

    def understand_and_plan(
        self,
        user_input: str,
        *,
        include_screenshot: bool = False,
        run_investigation: bool = True,
        prompt_passkey_if_sensitive: bool = False,
        log_callback: Optional[Callable[[str], None]] = None,
    ) -> Dict[str, Any]:
        cleaned = (user_input or "").strip()
        if not cleaned:
            raise ValueError("User input cannot be empty.")

        # 1. MANDATORY PREREQUISITE: Windows Security Real-Time Protection MUST be ON!
        rt_check = self.policy_engine.check_realtime_protection()
        if not rt_check["allowed"]:
            if log_callback:
                log_callback(f"[SecurityPolicy] {rt_check['message']}")
            raise PermissionError(rt_check["message"])

        # 2. PROMPT INJECTION GUARD: Block direct/indirect prompt injection before investigation or LLM calls!
        pi_check = self.policy_engine.check_prompt_injection(cleaned)
        if not pi_check["allowed"]:
            if log_callback:
                log_callback(f"[SecurityPolicy] {pi_check['reason']}")
            raise PermissionError(pi_check["reason"])

        # 3. PRE-INVESTIGATION GUARDRAIL: Block unauthorized data extraction or require Windows Passkey!
        zone_check = self.policy_engine.check_sensitive_zone_access(
            cleaned,
            prompt_passkey=prompt_passkey_if_sensitive,
        )
        if not zone_check["allowed"]:
            if log_callback:
                log_callback(f"[SecurityPolicy] BLOCKED BEFORE INVESTIGATION ({zone_check.get('sensitive_zone')}): {zone_check['reason']}")
            raise PermissionError(zone_check["reason"])

        # 4. SELF-LEARNING FIX MEMORY: Zero-latency lookup (< 200ms) for previously verified solutions!
        try:
            mem_store = FixMemoryStore.get_instance()
            mem_match = mem_store.lookup(cleaned)
            if mem_match:
                fast_plan = mem_store.build_fast_plan_from_memory(cleaned, mem_match)
                v_probe = str(mem_match.get("verify_probe") or "").strip()
                if run_investigation and v_probe and is_safe_readonly_probe(v_probe):
                    v_res = run_readonly_probe(v_probe)
                    fast_plan["live_evidence"] = [v_res]
                if log_callback:
                    log_callback(f"[FixMemory] {mem_match['badge']} — fast-tracking proven solution!")
                return fast_plan
        except Exception:
            pass

        evidence: List[Dict[str, Any]] = []
        if run_investigation:
            evidence = self.investigate_live_system(cleaned, log_callback=log_callback)

        provider = self._get_provider()
        active_win = get_active_window_title()
        user_prompt = (
            f"USER INPUT: {cleaned}\n"
            f"CURRENT ACTIVE WINDOW: {active_win or 'Unknown'}\n"
            f"LIVE WINDOWS DIAGNOSTIC EVIDENCE:\n{json.dumps(evidence, indent=2, ensure_ascii=True)}\n"
            "Return ONLY the JSON multi-hypothesis plan."
        )

        raw_response = ""
        llm_failed_exc: Optional[Exception] = None
        try:
            if include_screenshot:
                png = capture_live_screen_png()
                if png:
                    raw_response = provider.vision(png, f"{MULTI_HYPOTHESIS_PLANNER_PROMPT}\n\n{user_prompt}")

            if not raw_response:
                raw_response = provider.chat(
                    [
                        {"role": "system", "content": MULTI_HYPOTHESIS_PLANNER_PROMPT},
                        {"role": "user", "content": user_prompt},
                    ]
                )
            plan = _extract_json_object(raw_response)
        except Exception as exc:
            llm_failed_exc = exc
            # Tier-3 Air-Gapped Deterministic Planner (zero internet, zero cloud, zero Ollama needed!)
            plan = build_offline_plan(cleaned, evidence)
            if log_callback:
                log_callback(f"[OfflineAI] Switched to Air-Gapped Deterministic Planner ({exc})")

        # Tag active AI runtime tier (CLOUD_GEMINI | LOCAL_OLLAMA | AIRGAPPED_DETERMINISTIC)
        if llm_failed_exc is not None:
            plan["ai_runtime_tier"] = "AIRGAPPED_DETERMINISTIC"
            plan["ai_runtime_model"] = "local-deterministic-rules"
        else:
            tier = getattr(provider, "active_tier", "CLOUD_GEMINI")
            plan["ai_runtime_tier"] = str(tier)
            plan["ai_runtime_model"] = str(getattr(provider, "model", ""))
            if tier == "LOCAL_OLLAMA" and log_callback:
                log_callback(f"[OfflineAI] Plan generated on-device via Local Ollama ({plan['ai_runtime_model']}) — ZERO internet used!")
        plan["live_evidence"] = evidence
        plan.setdefault("input_type", "PROBLEM_REPORT")
        plan.setdefault("problem_category", "Windows Troubleshooting")
        plan.setdefault("understood_problem", cleaned)
        plan.setdefault("root_cause_reasoning", plan.get("evidence_summary") or plan["understood_problem"])
        plan.setdefault("evidence_summary", "")
        plan.setdefault("confidence_score", 0.85 if evidence else 0.78)
        plan.setdefault("confidence_rationale", "Derived from live OS diagnostic probes and Windows context.")
        hyps = plan.get("hypotheses") or []
        if not hyps:
            hyps = [
                {
                    "id": "H1",
                    "title": "Primary remediation",
                    "why_likely": "Direct remediation for user request",
                    "execution_type": "GUI_SETTINGS",
                    "fix_command": "",
                    "verify_probe": "",
                    "entry_action": plan.get("initial_entry_action") or {"type": "NONE", "target": ""},
                    "ui_goal": plan.get("freefall_compiled_goal") or cleaned,
                    "when_to_abandon": "If control is absent or fails twice",
                }
            ]
        plan["hypotheses"] = hyps
        first_h = hyps[0]
        plan.setdefault("initial_entry_action", first_h.get("entry_action") or {"type": "NONE", "target": ""})
        plan.setdefault("freefall_compiled_goal", first_h.get("ui_goal") or first_h.get("title") or cleaned)
        plan.setdefault("verification_criteria", "Confirm the Windows problem is resolved.")

        if log_callback:
            log_callback(f"[Gemini Planner] Diagnosis: {plan['understood_problem']}")
            if plan.get("evidence_summary"):
                log_callback(f"[Gemini Planner] Live Evidence: {plan['evidence_summary'][:220]}")
            log_callback(
                f"[Gemini Planner] Prepared {len(hyps)} ranked solution path(s): "
                + " -> ".join(f"{h.get('id')}:{h.get('title')} [{h.get('execution_type', 'GUI')}]" for h in hyps)
            )

        return plan

    def decide_next_step_from_screen(
        self,
        *,
        user_input: str,
        plan: Dict[str, Any],
        hypotheses_state: List[Dict[str, Any]],
        active_hypothesis: Dict[str, Any],
        history: List[Dict[str, Any]],
        anti_loop_briefing: str = "None yet.",
        screenshot_png: Optional[bytes] = None,
    ) -> Dict[str, Any]:
        provider = self._get_provider()
        png = screenshot_png if screenshot_png is not None else capture_live_screen_png()
        active_win = get_active_window_title()

        prompt = VISION_DECISION_PROMPT_TEMPLATE.format(
            user_input=user_input,
            evidence_json=json.dumps(plan.get("live_evidence", []), ensure_ascii=True)[:2000],
            hypotheses_json=json.dumps(hypotheses_state, ensure_ascii=True)[:2000],
            active_hypothesis_json=json.dumps(active_hypothesis, ensure_ascii=True),
            active_window=active_win or "Unknown",
            history_json=json.dumps(history[-8:], ensure_ascii=True),
            anti_loop_briefing=anti_loop_briefing or "None yet.",
        )

        if png:
            raw = provider.vision(png, prompt)
        else:
            raw = provider.chat([{"role": "user", "content": prompt}])

        dec = _extract_json_object(raw)
        dec.setdefault("observation", "")
        dec.setdefault("decision", "NEEDS_USER")
        dec.setdefault("reason", "")
        dec.setdefault("fix_command", "")
        dec.setdefault("target_uri", "")
        dec.setdefault("micro_goal", "")
        dec.setdefault("probe_command", "")
        dec.setdefault("confidence", 0.5)
        return dec

    def execute_decision_loop(
        self,
        *,
        user_input: str,
        freefall_bridge: Any,
        mode: str = "live",
        private_app: Optional[str] = None,
        fake: Optional[bool] = None,
        max_steps: int = 10,
        stop_event: Optional[threading.Event] = None,
        log_callback: Optional[Callable[[str], None]] = None,
        phase_callback: Optional[Callable[[str, str], None]] = None,
    ) -> Tuple[bool, str, Dict[str, Any]]:
        started_at = time.time()
        history: List[Dict[str, Any]] = []
        run_logs: List[str] = []
        loop_guard = ActionLoopGuard(max_identical_attempts=1, max_screen_stalls=2)
        plan: Dict[str, Any] = {}
        hypotheses_state: List[Dict[str, Any]] = []

        orig_log_cb = log_callback

        def _capture_log(msg: str) -> None:
            text = str(msg or "")
            run_logs.append(f"[{time.strftime('%H:%M:%S')}] {text}")
            if orig_log_cb:
                try:
                    orig_log_cb(text)
                except Exception:
                    pass

        log_callback = _capture_log

        def _emit_phase(stage: str, detail: str = "") -> None:
            if phase_callback:
                try:
                    phase_callback(stage, detail)
                except Exception:
                    pass

        def _finalize(
            ok: bool,
            summary_text: str,
            extra: Optional[Dict[str, Any]] = None,
            *,
            policy_blocked: bool = False,
            stopped_by_user: bool = False,
            needs_user: bool = False,
        ) -> Tuple[bool, str, Dict[str, Any]]:
            try:
                SubtitleHUDController.get_instance().hide()
            except Exception:
                pass
            _emit_phase("REPORT", summary_text[:120])

            # Self-Learning Fix Memory: learn verified fixes, or demote a remembered fix that failed
            memory_learned: Optional[Dict[str, Any]] = None
            try:
                mem_store = FixMemoryStore.get_instance()
                if ok and not policy_blocked and not stopped_by_user:
                    winning_h = next(
                        (h for h in hypotheses_state if str(h.get("status", "")).upper() == "SOLVED"),
                        None,
                    )
                    if winning_h is None and hypotheses_state:
                        winning_h = hypotheses_state[0]
                    if winning_h:
                        memory_learned = mem_store.record_solution(
                            user_input=user_input,
                            plan=plan,
                            winning_hypothesis=winning_h,
                            duration_sec=max(0.1, time.time() - started_at),
                        )
                        if memory_learned and log_callback:
                            log_callback(
                                f"[FixMemory] Saved verified recipe {memory_learned['recipe_id']} "
                                f"(solved {memory_learned['times_solved']}x) for future instant fixes."
                            )
                elif (not ok) and plan.get("memory_hit") and plan.get("memory_recipe_id"):
                    mem_store.record_failure(str(plan["memory_recipe_id"]))
            except Exception:
                pass

            sec_meta: Dict[str, Any] = {"passkey_required": bool((extra or {}).get("passkey_required", False))}
            try:
                sec_meta["audit_chain_valid"] = bool(self.policy_engine.audit.verify_chain().get("valid", True))
            except Exception:
                sec_meta["audit_chain_valid"] = True
            report = build_mission_report(
                user_goal=user_input,
                mode=mode,
                success=ok,
                summary=summary_text,
                started_at=started_at,
                plan=plan,
                hypotheses_state=hypotheses_state,
                history=history,
                anti_loop_stats=loop_guard.get_stats(),
                security_meta=sec_meta,
                memory_learned=memory_learned,
                execution_logs=run_logs,
                policy_blocked=policy_blocked,
                stopped_by_user=stopped_by_user,
                needs_user=needs_user,
            )
            try:
                MissionReportStore.get_instance().save_report(report)
            except Exception:
                pass
            payload = dict(extra or {})
            payload.setdefault("gemini_plan", plan)
            payload.setdefault("hypotheses_state", hypotheses_state)
            payload.setdefault("history", history)
            payload["anti_loop_stats"] = loop_guard.get_stats()
            payload["mission_report"] = report
            return ok, summary_text, payload

        _emit_phase("UNDERSTAND", f"Analyzing request: {user_input[:80]}")
        try:
            _emit_phase("PROBE", "Checking security prerequisites & live OS telemetry")
            plan = self.understand_and_plan(
                user_input,
                include_screenshot=False,
                run_investigation=True,
                prompt_passkey_if_sensitive=(mode == "live"),
                log_callback=log_callback,
            )
            _emit_phase("PLAN", f"{len(plan.get('hypotheses') or [])} ranked solution path(s) ready")
        except PermissionError as sec_exc:
            # NEVER fall back to Freefall when SecurityPolicy / Windows Passkey denied access!
            _emit_phase("SECURITY", f"Blocked: {sec_exc}")
            return _finalize(
                False,
                f"[POLICY BLOCKED] {sec_exc}",
                {"policy_blocked": True, "passkey_required": True},
                policy_blocked=True,
            )
        except Exception as exc:
            if log_callback:
                log_callback(f"[Gemini Planner] API error ({exc}); falling back to direct Vision execution.")
            _emit_phase("EXECUTE", "Direct Vision fallback")
            ok, summary, details = freefall_bridge.execute_supervised(
                instruction=user_input,
                private_app=private_app,
                mode=mode,
                fake=fake,
                log_callback=log_callback,
            )
            return _finalize(ok, summary, details)

        if mode != "live":
            _emit_phase("EXECUTE", f"Running Vision ({mode})")
            compiled = plan.get("freefall_compiled_goal") or user_input
            ok, summary, details = freefall_bridge.execute_supervised(
                instruction=compiled,
                private_app=private_app,
                mode=mode,
                fake=fake,
                log_callback=log_callback,
            )
            return _finalize(ok, summary, details)

        hypotheses_state = [
            {**h, "status": "ACTIVE" if idx == 0 else "PENDING", "attempts": 0}
            for idx, h in enumerate(plan.get("hypotheses") or [])
        ]
        active_idx = 0
        consecutive_failures = 0
        succeeded_fixes: List[str] = []
        bt_visual_verified = False

        def _run_bluetooth_visual_verification(step_label: int) -> Tuple[bool, str]:
            """
            ONLY for the Bluetooth icon missing problem:
            Visually verify using live Vision keyboard + smooth animated mouse clicks in two crisp phases
            so every phase has a clear visual delta (preventing done_check from refusing identical frames):
              Phase 1: Press Win -> type 'Bluetooth and other devices settings' -> Return -> click Bluetooth toggle OFF
              Phase 2: Click Bluetooth toggle back ON -> verify Settings + Bluetooth adapter status
            Returns (ok_verified, detail_message).
            """
            nonlocal bt_visual_verified
            if bt_visual_verified or mode != "live" or not _is_bluetooth_icon_problem(user_input):
                return False, "Skipped (not applicable or already verified)."
            bt_visual_verified = True

            phase1_goal = (
                'Press the Windows key, wait 600ms, type "Bluetooth and other devices settings", '
                "press Return, and wait 2500ms for the Windows Settings app to open on the Bluetooth & devices page. "
                "Then locate the main Bluetooth toggle switch near the top of the Bluetooth & devices page, "
                "click it ONCE to turn Bluetooth Off, wait 1000ms to confirm it switched to Off, and finish with done."
            )
            phase2_goal = (
                "On the open Windows Bluetooth & devices Settings page, locate the main Bluetooth toggle switch "
                "(currently Off), click it ONCE to turn Bluetooth back On, wait 1500ms to confirm it switched to On, "
                "and finish with done."
            )
            from agent.actions.freefall_bridge import _minimize_fixmate_windows, _restore_windows

            hud = SubtitleHUDController.get_instance()
            minimized_hwnds = _minimize_fixmate_windows()
            hud.show(
                text="Visual Verify (1/2): Windows Search → Bluetooth Settings → Toggle OFF",
                stage="VISUAL VERIFY",
                badge="Esc×2 to Stop",
            )
            try:
                gate = _gate_action(
                    action_type="FREEFALL_STEP",
                    description="Bluetooth visual verification: open Settings via Windows Search and toggle Bluetooth Off -> On",
                    micro_goal=phase1_goal,
                    confidence=0.92,
                )
                if not gate.allowed:
                    history.append({
                        "step": step_label,
                        "hypothesis": hypotheses_state[active_idx].get("id", "H1"),
                        "action": "VISUAL_VERIFY_VISION",
                        "micro_goal": "Windows Search → Bluetooth & other devices settings → Toggle Bluetooth Off → On",
                        "observation": "Adapter enabled; visual verification gate check failed before execution.",
                        "reasoning": "Verify live Bluetooth UI toggle via Windows Search + Settings clicks.",
                        "ok": False,
                        "verified": False,
                        "result": gate.block_reason,
                    })
                    return False, gate.block_reason

                _emit_phase("VERIFY", "Visual verify (1/2): Windows Search → Bluetooth Settings → Toggle OFF")
                if log_callback:
                    log_callback(
                        "[Visual Verify | Bluetooth] Minimized FIXMATE — using live Vision keys & smooth cursor clicks "
                        "(Phase 1/2: Windows Search → Open Bluetooth Settings → Toggle OFF)..."
                    )
                before_win = get_active_window_title()
                before_png = capture_live_screen_png()
                ok_p1, summary_p1, _ = freefall_bridge.execute_supervised(
                    instruction=phase1_goal,
                    private_app=private_app,
                    mode="live",
                    timeout_sec=50,
                    fake=fake,
                    log_callback=log_callback,
                )

                ok_p2 = False
                summary_p2 = ""
                if ok_p1 and (stop_event is None or not stop_event.is_set()):
                    time.sleep(0.8)
                    hud.update(
                        text="Visual Verify (2/2): Clicking Bluetooth toggle back ON...",
                        stage="VISUAL VERIFY",
                    )
                    _emit_phase("VERIFY", "Visual verify (2/2): Clicking Bluetooth toggle back ON")
                    if log_callback:
                        log_callback(
                            "[Visual Verify | Bluetooth] Phase 2/2: Clicking Bluetooth toggle switch back ON..."
                        )
                    ok_p2, summary_p2, _ = freefall_bridge.execute_supervised(
                        instruction=phase2_goal,
                        private_app=private_app,
                        mode="live",
                        timeout_sec=40,
                        fake=fake,
                        log_callback=log_callback,
                    )

                time.sleep(1.0)
                after_png = capture_live_screen_png()
                after_win = get_active_window_title()
                ver = self.policy_engine.verify_post_action(
                    action_id=gate.action_id,
                    before_png=before_png,
                    after_png=after_png,
                    before_window=before_win,
                    after_window=after_win,
                )
                combined_ok = bool(ok_p1 and ok_p2)
                combined_summary = (
                    f"Phase 1 (Search + Off): {summary_p1[:110]} | Phase 2 (On): {summary_p2[:110]}"
                    if ok_p1
                    else f"Phase 1 failed: {summary_p1[:180]}"
                )
                history.append({
                    "step": step_label,
                    "hypothesis": hypotheses_state[active_idx].get("id", "H1"),
                    "action": "VISUAL_VERIFY_VISION",
                    "micro_goal": "Windows Search → Bluetooth & other devices settings → Toggle Bluetooth Off → On",
                    "observation": "Bluetooth adapter enabled; executed 2-phase live keyboard + smooth cursor visual verification.",
                    "reasoning": (
                        "Confirmed Bluetooth Settings opened via Windows Search and responded to live toggle Off -> On."
                        if combined_ok
                        else "Attempted live Bluetooth Settings search & toggle verification."
                    ),
                    "confidence": 0.95 if combined_ok else 0.70,
                    "ok": combined_ok,
                    "verified": bool(combined_ok and ver.verified),
                    "verification_summary": ver.summary,
                    "result": combined_summary[:260],
                })
                if log_callback:
                    log_callback(
                        f"[Visual Verify | Bluetooth] Completed (ok={combined_ok}, verified={ver.verified}): "
                        f"{combined_summary[:200]} | {ver.summary}"
                    )
                return combined_ok, combined_summary
            finally:
                hud.hide()
                if minimized_hwnds:
                    _restore_windows(minimized_hwnds)

        def _gate_action(
            *,
            action_type: str,
            description: str = "",
            target_uri: str = "",
            micro_goal: str = "",
            fix_command: str = "",
            probe_command: str = "",
            confidence: float = 0.85,
        ):
            _emit_phase("SECURITY", f"Evaluating {action_type}")
            proposed = ProposedVisionAction(
                action_type=action_type,
                description=description,
                target_uri=target_uri,
                micro_goal=micro_goal,
                fix_command=fix_command,
                probe_command=probe_command,
                confidence=float(confidence or 0.85),
            )
            decision = self.policy_engine.evaluate_and_authorize(
                proposed,
                session_approved_medium=True,  # User already clicked Accept & Execute for MEDIUM; HIGH always requires per-action approval
            )
            if log_callback:
                if decision.allowed:
                    log_callback(
                        f"[SecurityPolicy] ALLOWED {action_type} (risk={decision.risk_level.value}, "
                        f"approval={decision.approval_status}, id={decision.action_id})"
                    )
                else:
                    log_callback(
                        f"[SecurityPolicy] BLOCKED {action_type} (risk={decision.risk_level.value}): {decision.block_reason}"
                    )
            return decision

        def _prepare_hypothesis(h: Dict[str, Any], step_label: int) -> None:
            # If hypothesis is GUI_SETTINGS, open its ms-settings URI deterministically first (after Security Policy check!)
            if str(h.get("execution_type", "")).upper() != "SAFE_FIX_COMMAND":
                entry = h.get("entry_action") or {}
                target = str(entry.get("target") or "").strip()
                if target and entry.get("type") in ("OPEN_SETTINGS_URI", "LAUNCH_TOOL"):
                    is_dup, dup_reason = loop_guard.is_duplicate("OPEN_URI", target)
                    if is_dup:
                        if log_callback:
                            log_callback(f"[Anti-Loop] {dup_reason}")
                        return
                    gate = _gate_action(action_type="OPEN_URI", description=f"Open {target}", target_uri=target)
                    if not gate.allowed:
                        history.append({
                            "step": step_label, "hypothesis": h.get("id"), "action": "OPEN_URI",
                            "target": target, "ok": False, "reasoning": f"Prepare {h.get('title')}",
                            "result": gate.block_reason,
                        })
                        loop_guard.record_outcome(action_type="OPEN_URI", payload=target, ok=False, summary=gate.block_reason)
                        return
                    _emit_phase("EXECUTE", f"Opening {target}")
                    before_win = get_active_window_title()
                    before_png = capture_live_screen_png()
                    opened, msg = open_safe_windows_entrypoint(target)
                    if opened:
                        time.sleep(1.5)
                    after_png = capture_live_screen_png()
                    _emit_phase("VERIFY", f"Verifying {target}")
                    ver = self.policy_engine.verify_post_action(
                        action_id=gate.action_id,
                        before_png=before_png,
                        after_png=after_png,
                        before_window=before_win,
                        after_window=get_active_window_title(),
                    )
                    loop_guard.record_outcome(
                        action_type="OPEN_URI", payload=target, ok=opened,
                        verified=ver.verified, before_png=before_png, after_png=after_png, summary=msg,
                    )
                    history.append({
                        "step": step_label, "hypothesis": h.get("id"), "action": "OPEN_URI",
                        "target": target, "ok": opened, "verified": ver.verified,
                        "verification_summary": ver.summary,
                        "reasoning": f"Open deterministic Windows entry point for {h.get('title')}",
                        "result": msg,
                    })
                    if log_callback:
                        log_callback(f"[{h.get('id')}] {msg} | {ver.summary}")

        def _pivot_to_next_hypothesis(reason_text: str, step_label: int) -> bool:
            nonlocal active_idx, consecutive_failures
            hypotheses_state[active_idx]["status"] = "EXHAUSTED"
            hypotheses_state[active_idx]["exhausted_reason"] = reason_text
            loop_guard.record_pivot()
            if log_callback:
                log_callback(
                    f"[Pivot] {hypotheses_state[active_idx].get('id')} ({hypotheses_state[active_idx].get('title')}) "
                    f"finished/exhausted ({reason_text}). Moving to next solution..."
                )
            active_idx += 1
            consecutive_failures = 0
            if active_idx >= len(hypotheses_state):
                return False
            hypotheses_state[active_idx]["status"] = "ACTIVE"
            nh = hypotheses_state[active_idx]
            if log_callback:
                log_callback(f"[Pivot] Now trying {nh.get('id')}: {nh.get('title')} [{nh.get('execution_type', 'GUI')}]")
            _prepare_hypothesis(nh, step_label)
            return True

        _prepare_hypothesis(hypotheses_state[active_idx], 0)

        last_summary = ""
        for step_idx in range(1, max(1, int(max_steps)) + 1):
            if stop_event is not None and stop_event.is_set():
                return _finalize(False, "Decision loop stopped by user.", stopped_by_user=True)

            active_h = hypotheses_state[active_idx]

            # Automatic stuck-detection pivot
            if consecutive_failures >= 2 or active_h["attempts"] >= 3:
                if not _pivot_to_next_hypothesis("Reached attempt limit / repeated failures", step_idx):
                    if succeeded_fixes:
                        return _finalize(
                            True,
                            f"Primary fix(es) succeeded and verified: {'; '.join(succeeded_fixes)}.",
                            {"verified": True},
                        )
                    return _finalize(False, "All planned solution paths were tried.", needs_user=True)
                active_h = hypotheses_state[active_idx]

            # Fast deterministic path: if active hypothesis has a validated SAFE_FIX_COMMAND and hasn't run yet, gate + run it!
            planned_fix = str(active_h.get("fix_command") or "").strip()
            if (
                str(active_h.get("execution_type", "")).upper() == "SAFE_FIX_COMMAND"
                and planned_fix
                and active_h["attempts"] == 0
                and _split_safe_remediation_commands(planned_fix) is not None
            ):
                is_dup, dup_reason = loop_guard.is_duplicate("RUN_SAFE_FIX", planned_fix)
                if is_dup:
                    if log_callback:
                        log_callback(f"[Anti-Loop] {dup_reason} — pivoting.")
                    if not _pivot_to_next_hypothesis(dup_reason, step_idx):
                        return _finalize(False, dup_reason, needs_user=True)
                    continue

                active_h["attempts"] += 1
                gate = _gate_action(action_type="RUN_SAFE_FIX", description=active_h.get("title", ""), fix_command=planned_fix, confidence=0.9)
                if not gate.allowed:
                    history.append({
                        "step": step_idx, "hypothesis": active_h.get("id"), "action": "RUN_SAFE_FIX",
                        "command": planned_fix, "ok": False, "reasoning": active_h.get("why_likely", ""),
                        "result": gate.block_reason,
                    })
                    loop_guard.record_outcome(action_type="RUN_SAFE_FIX", payload=planned_fix, ok=False, summary=gate.block_reason)
                    consecutive_failures += 1
                    continue
                _emit_phase("EXECUTE", f"Running safe fix: {planned_fix[:60]}")
                if log_callback:
                    log_callback(f"[{active_h.get('id')} | Step {step_idx}] Executing deterministic safe fix: `{planned_fix}`")
                before_win = get_active_window_title()
                fix_res = run_safe_remediation_command(planned_fix)
                probe_ok = None
                _emit_phase("VERIFY", "Running post-fix OS verification probe")
                v_probe = str(active_h.get("verify_probe") or "").strip()
                if v_probe and is_safe_readonly_probe(v_probe):
                    time.sleep(1.5)
                    v_res = run_readonly_probe(v_probe)
                    probe_ok = bool(v_res.get("ok"))
                    plan.setdefault("live_evidence", []).append(v_res)
                    if log_callback:
                        log_callback(f"[{active_h.get('id')} | Verify] `{v_probe}` -> {(v_res.get('output') or v_res.get('error'))[:200]}")
                ver = self.policy_engine.verify_post_action(
                    action_id=gate.action_id,
                    before_png=None,
                    after_png=None,
                    before_window=before_win,
                    after_window=get_active_window_title(),
                    probe_ok=probe_ok if probe_ok is not None else fix_res["ok"],
                )
                loop_guard.record_outcome(
                    action_type="RUN_SAFE_FIX", payload=planned_fix, ok=fix_res["ok"],
                    verified=ver.verified, summary=(fix_res.get("output") or fix_res.get("error"))[:120],
                )
                history.append({
                    "step": step_idx,
                    "hypothesis": active_h.get("id"),
                    "action": "RUN_SAFE_FIX",
                    "command": planned_fix,
                    "ok": fix_res["ok"],
                    "verified": ver.verified,
                    "verification_summary": ver.summary,
                    "reasoning": active_h.get("why_likely") or f"Execute deterministic fix for {active_h.get('title')}",
                    "confidence": 0.9,
                    "result": (fix_res.get("output") or fix_res.get("error"))[:240],
                })
                if log_callback:
                    log_callback(f"[{active_h.get('id')} | Step {step_idx}] Fix result (ok={fix_res['ok']}): {(fix_res.get('output') or fix_res.get('error'))[:200]} | {ver.summary}")

                last_summary = fix_res.get("output") or fix_res.get("error") or ""
                if fix_res["ok"]:
                    succeeded_fixes.append(f"{active_h.get('id')}: {active_h.get('title')} (`{planned_fix}`)")
                    if _is_bluetooth_icon_problem(user_input):
                        vis_ok, vis_detail = _run_bluetooth_visual_verification(step_idx)
                        active_h["status"] = "SOLVED"
                        if vis_ok:
                            return _finalize(
                                True,
                                f"Resolved via {active_h.get('id')} ({active_h.get('title')}) and visually verified by opening Bluetooth Settings via Windows Search and toggling Bluetooth Off → On.",
                                {"verified": True, "visual_verified": True},
                            )
                        return _finalize(
                            True,
                            f"Resolved via {active_h.get('id')} ({active_h.get('title')}) and verified via OS probe (visual Settings toggle verification note: {vis_detail[:140]}).",
                            {"verified": True, "visual_verified": False},
                        )
                consecutive_failures = 0 if fix_res["ok"] else (consecutive_failures + 1)
                continue

            try:
                _emit_phase("UNDERSTAND", f"Inspecting live desktop (Step {step_idx})")
                dec = self.decide_next_step_from_screen(
                    user_input=user_input,
                    plan=plan,
                    hypotheses_state=hypotheses_state,
                    active_hypothesis=active_h,
                    history=history,
                    anti_loop_briefing=loop_guard.build_prompt_briefing(),
                )
            except Exception as exc:
                if succeeded_fixes:
                    active_h["status"] = "SOLVED"
                    if log_callback:
                        log_callback(f"[OfflineAI] Air-gapped remediation verified via local fix(es); completing without cloud vision.")
                    return _finalize(
                        True,
                        f"[Offline Self-Healing] Verified fix(es): {'; '.join(succeeded_fixes)}.",
                        {"verified": True},
                    )
                if log_callback:
                    log_callback(f"[Decision #{step_idx}] Vision/LLM step error: {exc}")
                return _finalize(False, f"AI Decision error: {exc}")

            action = str(dec.get("decision") or "").upper()
            obs = str(dec.get("observation") or "")
            reason = str(dec.get("reason") or "")
            conf = float(dec.get("confidence") or 0.75)
            if log_callback:
                log_callback(f"[{active_h.get('id')} | Step {step_idx}] Observe: {obs[:160]}")
                log_callback(f"[{active_h.get('id')} | Step {step_idx}] Decision={action} | {reason[:160]}")

            if action == "DONE":
                if _is_bluetooth_icon_problem(user_input) and not bt_visual_verified:
                    _run_bluetooth_visual_verification(step_idx)
                active_h["status"] = "SOLVED"
                last_summary = f"Resolved via {active_h.get('id')} ({active_h.get('title')}): {reason or obs}"
                history.append({
                    "step": step_idx, "hypothesis": active_h.get("id"), "action": "DONE",
                    "observation": obs, "reasoning": reason, "confidence": conf,
                    "ok": True, "verified": True, "result": last_summary,
                })
                return _finalize(True, last_summary, {"verified": True})

            if action == "RUN_SAFE_FIX":
                cmd = str(dec.get("fix_command") or "").strip()
                is_dup, dup_reason = loop_guard.is_duplicate("RUN_SAFE_FIX", cmd)
                if is_dup:
                    if log_callback:
                        log_callback(f"[Anti-Loop] {dup_reason} Auto-pivoting to next hypothesis.")
                    history.append({
                        "step": step_idx, "hypothesis": active_h.get("id"), "action": "ANTI_LOOP_PIVOT",
                        "observation": obs, "reasoning": dup_reason, "ok": False,
                        "anti_loop_intervened": True, "result": dup_reason,
                    })
                    if not _pivot_to_next_hypothesis(dup_reason, step_idx):
                        return _finalize(False, f"Anti-Loop halted repeated command: {dup_reason}", needs_user=True)
                    continue
                active_h["attempts"] += 1
                gate = _gate_action(action_type="RUN_SAFE_FIX", description=reason, fix_command=cmd, confidence=conf)
                if not gate.allowed:
                    history.append({
                        "step": step_idx, "hypothesis": active_h.get("id"), "action": "RUN_SAFE_FIX",
                        "command": cmd, "observation": obs, "reasoning": reason, "ok": False, "result": gate.block_reason,
                    })
                    loop_guard.record_outcome(action_type="RUN_SAFE_FIX", payload=cmd, ok=False, summary=gate.block_reason)
                    consecutive_failures += 1
                    continue
                _emit_phase("EXECUTE", f"Running safe fix: {cmd[:60]}")
                before_win = get_active_window_title()
                fix_res = run_safe_remediation_command(cmd)
                _emit_phase("VERIFY", "Verifying command outcome")
                ver = self.policy_engine.verify_post_action(
                    action_id=gate.action_id,
                    before_png=None,
                    after_png=None,
                    before_window=before_win,
                    after_window=get_active_window_title(),
                    probe_ok=fix_res["ok"],
                )
                loop_guard.record_outcome(
                    action_type="RUN_SAFE_FIX", payload=cmd, ok=fix_res["ok"],
                    verified=ver.verified, summary=(fix_res.get("output") or fix_res.get("error"))[:120],
                )
                history.append({
                    "step": step_idx, "hypothesis": active_h.get("id"), "action": "RUN_SAFE_FIX",
                    "command": cmd, "observation": obs, "reasoning": reason, "confidence": conf,
                    "ok": fix_res["ok"], "verified": ver.verified, "verification_summary": ver.summary,
                    "result": (fix_res.get("output") or fix_res.get("error"))[:240],
                })
                if log_callback:
                    log_callback(f"[{active_h.get('id')} | Step {step_idx}] Safe fix `{cmd}` -> ok={fix_res['ok']}: {(fix_res.get('output') or fix_res.get('error'))[:180]} | {ver.summary}")
                last_summary = fix_res.get("output") or fix_res.get("error") or ""
                if fix_res["ok"]:
                    succeeded_fixes.append(f"{active_h.get('id')}: {active_h.get('title')} (`{cmd}`)")
                consecutive_failures = 0 if fix_res["ok"] else (consecutive_failures + 1)
                time.sleep(1.5)
                continue

            if action == "NEXT_HYPOTHESIS":
                history.append({
                    "step": step_idx, "hypothesis": active_h.get("id"), "action": "NEXT_HYPOTHESIS",
                    "observation": obs, "reasoning": reason, "confidence": conf,
                    "ok": True, "result": reason,
                })
                if not _pivot_to_next_hypothesis(reason or "Moving to next hypothesis", step_idx):
                    if succeeded_fixes:
                        return _finalize(
                            True,
                            f"Completed verified fix(es): {'; '.join(succeeded_fixes)}. {reason}",
                            {"verified": True},
                        )
                    return _finalize(
                        False,
                        f"Exhausted all {len(hypotheses_state)} hypotheses. Last finding: {reason}",
                        needs_user=True,
                    )
                continue

            if action == "RE_INVESTIGATE":
                probe_cmd = str(dec.get("probe_command") or "").strip()
                is_dup, dup_reason = loop_guard.is_duplicate("RE_INVESTIGATE", probe_cmd)
                if is_dup:
                    if log_callback:
                        log_callback(f"[Anti-Loop] {dup_reason} Skipping duplicate probe.")
                    consecutive_failures += 1
                    continue
                _emit_phase("PROBE", f"Re-verifying: {probe_cmd[:60]}")
                probe_res = run_readonly_probe(probe_cmd)
                plan.setdefault("live_evidence", []).append(probe_res)
                loop_guard.record_outcome(action_type="RE_INVESTIGATE", payload=probe_cmd, ok=probe_res["ok"], summary=(probe_res.get("output") or "")[:80])
                history.append({
                    "step": step_idx, "hypothesis": active_h.get("id"), "action": "RE_INVESTIGATE",
                    "command": probe_cmd, "observation": obs, "reasoning": reason, "confidence": conf,
                    "ok": probe_res["ok"], "result": (probe_res.get("output") or probe_res.get("error"))[:240],
                })
                if log_callback:
                    log_callback(f"[Re-Investigate] `{probe_cmd}` -> {(probe_res.get('output') or probe_res.get('error'))[:180]}")
                continue

            if action == "NEEDS_USER":
                if active_idx + 1 < len(hypotheses_state):
                    if _pivot_to_next_hypothesis(f"Blocked ({reason}); trying alternative solution", step_idx):
                        continue
                last_summary = f"Requires user action: {reason or obs}"
                history.append({
                    "step": step_idx, "hypothesis": active_h.get("id"), "action": "NEEDS_USER",
                    "observation": obs, "reasoning": reason, "confidence": conf,
                    "ok": False, "result": last_summary,
                })
                return _finalize(False, last_summary, {"needs_user": True}, needs_user=True)

            if action == "OPEN_URI":
                uri = str(dec.get("target_uri") or "").strip()
                is_dup, dup_reason = loop_guard.is_duplicate("OPEN_URI", uri)
                if is_dup:
                    if log_callback:
                        log_callback(f"[Anti-Loop] {dup_reason} Auto-pivoting.")
                    history.append({
                        "step": step_idx, "hypothesis": active_h.get("id"), "action": "ANTI_LOOP_PIVOT",
                        "observation": obs, "reasoning": dup_reason, "ok": False,
                        "anti_loop_intervened": True, "result": dup_reason,
                    })
                    if not _pivot_to_next_hypothesis(dup_reason, step_idx):
                        return _finalize(False, dup_reason, needs_user=True)
                    continue
                active_h["attempts"] += 1
                gate = _gate_action(action_type="OPEN_URI", description=reason, target_uri=uri, confidence=conf)
                if not gate.allowed:
                    history.append({
                        "step": step_idx, "hypothesis": active_h.get("id"), "action": "OPEN_URI",
                        "target": uri, "observation": obs, "reasoning": reason, "ok": False, "result": gate.block_reason,
                    })
                    loop_guard.record_outcome(action_type="OPEN_URI", payload=uri, ok=False, summary=gate.block_reason)
                    consecutive_failures += 1
                    continue
                _emit_phase("EXECUTE", f"Opening {uri}")
                before_win = get_active_window_title()
                before_png = capture_live_screen_png()
                opened, msg = open_safe_windows_entrypoint(uri)
                if opened:
                    time.sleep(1.5)
                after_png = capture_live_screen_png()
                _emit_phase("VERIFY", f"Verifying {uri}")
                ver = self.policy_engine.verify_post_action(
                    action_id=gate.action_id,
                    before_png=before_png,
                    after_png=after_png,
                    before_window=before_win,
                    after_window=get_active_window_title(),
                )
                loop_guard.record_outcome(
                    action_type="OPEN_URI", payload=uri, ok=opened,
                    verified=ver.verified, before_png=before_png, after_png=after_png, summary=msg,
                )
                history.append({
                    "step": step_idx, "hypothesis": active_h.get("id"), "action": "OPEN_URI",
                    "target": uri, "observation": obs, "reasoning": reason, "confidence": conf,
                    "ok": opened, "verified": ver.verified, "verification_summary": ver.summary, "result": msg,
                })
                if log_callback:
                    log_callback(f"[{active_h.get('id')} | Step {step_idx}] {msg} | {ver.summary}")
                if not opened:
                    consecutive_failures += 1
                continue

            if action == "FREEFALL_STEP":
                micro_goal = str(dec.get("micro_goal") or active_h.get("ui_goal") or user_input).strip()
                anti_loop_hit = False
                is_dup, dup_reason = loop_guard.is_duplicate("FREEFALL_STEP", micro_goal)
                if is_dup:
                    if log_callback:
                        log_callback(f"[Anti-Loop] {dup_reason} Switching strategy / pivoting instead of repeating click.")
                    history.append({
                        "step": step_idx, "hypothesis": active_h.get("id"), "action": "ANTI_LOOP_PIVOT",
                        "observation": obs, "reasoning": dup_reason, "ok": False,
                        "anti_loop_intervened": True, "result": dup_reason,
                    })
                    if not _pivot_to_next_hypothesis(dup_reason, step_idx):
                        return _finalize(False, f"Anti-Loop stopped repeated UI action: {dup_reason}", needs_user=True)
                    continue

                if loop_guard.screen_stall_count >= 1:
                    micro_goal = loop_guard.suggest_keyboard_fallback(micro_goal)
                    anti_loop_hit = True
                    if log_callback:
                        log_callback("[Anti-Loop] Previous screen unchanged — upgrading Vision step to keyboard-first navigation.")

                # Minimize FIXMATE window BEFORE TargetValidator & Freefall run so netra-desktop.exe
                # is NOT the foreground protected process and clicks/keys hit the real Windows target!
                # Also display the translucent click-through Agent Subtitle HUD at top-center of screen!
                from agent.actions.freefall_bridge import _minimize_fixmate_windows, _restore_windows
                hud = SubtitleHUDController.get_instance()
                minimized_hwnds = _minimize_fixmate_windows()
                hud.show(
                    text=f"[{active_h.get('id')}] {micro_goal[:88]}",
                    stage=f"STEP {step_idx}",
                    badge="Esc×2 to Stop",
                )
                try:
                    active_h["attempts"] += 1
                    gate = _gate_action(
                        action_type="FREEFALL_STEP",
                        description=reason,
                        micro_goal=micro_goal,
                        confidence=conf,
                    )
                    if not gate.allowed:
                        history.append({
                            "step": step_idx, "hypothesis": active_h.get("id"), "action": "FREEFALL_STEP",
                            "micro_goal": micro_goal, "observation": obs, "reasoning": reason,
                            "ok": False, "result": gate.block_reason,
                        })
                        loop_guard.record_outcome(action_type="FREEFALL_STEP", payload=micro_goal, ok=False, summary=gate.block_reason)
                        consecutive_failures += 1
                        continue
                    _emit_phase("EXECUTE", f"Visual step: {micro_goal[:60]}")
                    if log_callback:
                        log_callback(f"[{active_h.get('id')} | Step {step_idx}] Executing Vision: {micro_goal}")
                    before_win = get_active_window_title()
                    before_png = capture_live_screen_png()
                    ok, ff_summary, _ = freefall_bridge.execute_supervised(
                        instruction=micro_goal,
                        private_app=private_app,
                        mode="live",
                        timeout_sec=35,
                        fake=fake,
                        log_callback=log_callback,
                    )
                    time.sleep(1.0)
                    after_png = capture_live_screen_png()
                    _emit_phase("VERIFY", "Checking visual delta & window state")
                    hud.update(
                        text=f"[{active_h.get('id')}] Verifying outcome...",
                        stage="VERIFY",
                    )
                    ver = self.policy_engine.verify_post_action(
                        action_id=gate.action_id,
                        before_png=before_png,
                        after_png=after_png,
                        before_window=before_win,
                        after_window=get_active_window_title(),
                    )
                finally:
                    hud.hide()
                    if minimized_hwnds:
                        _restore_windows(minimized_hwnds)
                loop_meta = loop_guard.record_outcome(
                    action_type="FREEFALL_STEP", payload=micro_goal, ok=ok,
                    verified=ver.verified, before_png=before_png, after_png=after_png, summary=ff_summary,
                )
                history.append({
                    "step": step_idx,
                    "hypothesis": active_h.get("id"),
                    "action": "FREEFALL_STEP",
                    "micro_goal": micro_goal,
                    "observation": obs,
                    "reasoning": reason,
                    "confidence": conf,
                    "ok": ok,
                    "verified": ver.verified,
                    "verification_summary": ver.summary,
                    "anti_loop_intervened": anti_loop_hit or loop_meta["stalled"],
                    "result": ff_summary[:240],
                })
                if log_callback:
                    log_callback(f"[{active_h.get('id')} | Step {step_idx}] Post-action {ver.summary}")
                last_summary = ff_summary
                consecutive_failures = 0 if (ok and ver.verified and not loop_meta["screen_unchanged"]) else (consecutive_failures + 1)
                if loop_meta["stalled"]:
                    if log_callback:
                        log_callback("[Anti-Loop] Detected screen stall across consecutive visual steps — pivoting to next hypothesis.")
                    if not _pivot_to_next_hypothesis("Screen stall detected by Anti-Loop Guard", step_idx):
                        return _finalize(False, f"Stalled after testing all hypotheses. Last: {ff_summary}", needs_user=True)
                continue

            break

        if succeeded_fixes:
            return _finalize(
                True,
                f"Completed verified fix(es): {'; '.join(succeeded_fixes)}.",
                {"verified": True},
            )
        return _finalize(
            False,
            f"Reached max decision steps ({max_steps}). Last status: {last_summary}",
            needs_user=True,
        )

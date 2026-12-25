"""
Freefall Visual Agent Bridge for FixMate AI.

Connects FixMate's diagnose-and-fix workflow to a local Freefall brain +
Windows Rust client (`freefall-windows.exe`) for supervised visual observation
and GUI remediation.

Safety guarantees:
- Defaults to `dry-run` (plans without clicking or typing).
- Supports `guide` (points/explains, never acts) and `background` (acts only on
  a single bound app via Windows UI Automation, never moving the user's cursor).
- Refuses `drive` mode in headless execution.
- Exposes `stop_active_task()` so FixMate's Stop button immediately halts any
  running Freefall task (in addition to Freefall's global Esc-twice kill switch).
- Never logs or prints API keys.
"""

from __future__ import annotations

import ctypes
import os
import re
import socket
import sqlite3
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse


_FIXMATE_OWN_PROCESSES = {"netra-desktop.exe", "fixmate.exe"}


def _get_hwnd_process_name(hwnd: int) -> str:
    if os.name != "nt" or not hwnd:
        return ""
    try:
        user32 = ctypes.windll.user32
        pid = ctypes.c_ulong(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if pid.value <= 0:
            return ""
        try:
            import psutil  # type: ignore
            return psutil.Process(int(pid.value)).name().lower()
        except Exception:
            return ""
    except Exception:
        return ""


def _yield_foreground_to_windows() -> None:
    """
    Explicitly transfer Windows foreground focus away from minimized FIXMATE so
    GetForegroundWindow() immediately reflects a real Windows target (Settings,
    Explorer, Taskbar, or Desktop) instead of lingering on netra-desktop.exe.
    """
    if os.name != "nt":
        return
    try:
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        SW_SHOW = 5

        target_hwnd = 0
        # 1. Prefer an open non-FIXMATE Windows Settings / Explorer window if present
        WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
        preferred: List[int] = []

        def _find_target(hwnd, _lp):
            if user32.IsWindowVisible(hwnd) and not user32.IsIconic(hwnd):
                length = user32.GetWindowTextLengthW(hwnd)
                if length > 0:
                    buf = ctypes.create_unicode_buffer(length + 1)
                    user32.GetWindowTextW(hwnd, buf, length + 1)
                    title = buf.value.strip()
                    low = title.lower()
                    pname = _get_hwnd_process_name(int(hwnd))
                    if pname not in _FIXMATE_OWN_PROCESSES and any(
                        k in low for k in ("settings", "control panel", "bluetooth", "network", "windows update")
                    ):
                        preferred.append(int(hwnd))
            return True

        user32.EnumWindows(WNDENUMPROC(_find_target), 0)
        if preferred:
            target_hwnd = preferred[0]
        else:
            # 2. Fall back to Windows Taskbar / Desktop shell so Start/Win+Search works cleanly
            for cls_name in ("Shell_TrayWnd", "Progman", "WorkerW"):
                h = user32.FindWindowW(cls_name, None)
                if h:
                    target_hwnd = int(h)
                    break

        if not target_hwnd:
            return

        fg = user32.GetForegroundWindow()
        cur_tid = kernel32.GetCurrentThreadId()
        fg_tid = user32.GetWindowThreadProcessId(fg, None) if fg else 0
        tgt_tid = user32.GetWindowThreadProcessId(target_hwnd, None)

        attached_fg = False
        attached_tgt = False
        try:
            if fg_tid and fg_tid != cur_tid:
                attached_fg = bool(user32.AttachThreadInput(cur_tid, fg_tid, True))
            if tgt_tid and tgt_tid != cur_tid and tgt_tid != fg_tid:
                attached_tgt = bool(user32.AttachThreadInput(cur_tid, tgt_tid, True))
            user32.AllowSetForegroundWindow(-1)  # ASFW_ANY
            if preferred:
                user32.ShowWindowAsync(target_hwnd, SW_SHOW)
            user32.BringWindowToTop(target_hwnd)
            user32.SetForegroundWindow(target_hwnd)
        finally:
            if attached_tgt:
                user32.AttachThreadInput(cur_tid, tgt_tid, False)
            if attached_fg:
                user32.AttachThreadInput(cur_tid, fg_tid, False)
    except Exception:
        pass


def _minimize_fixmate_windows() -> List[int]:
    """
    Minimize visible FIXMATE/NETRA desktop windows and transfer foreground focus
    to Windows so TargetValidator & Vision clicks/keys target Windows directly.
    """
    if os.name != "nt":
        return []
    minimized: List[int] = []
    try:
        user32 = ctypes.windll.user32
        SW_MINIMIZE = 6
        SW_FORCEMINIMIZE = 11
        WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)

        def _cb(hwnd, _lparam):
            if user32.IsWindowVisible(hwnd) and not user32.IsIconic(hwnd):
                length = user32.GetWindowTextLengthW(hwnd)
                title = ""
                if length > 0:
                    buf = ctypes.create_unicode_buffer(length + 1)
                    user32.GetWindowTextW(hwnd, buf, length + 1)
                    title = buf.value.strip()
                pname = _get_hwnd_process_name(int(hwnd))
                title_upper = title.upper()
                is_fixmate_app = (
                    (pname in _FIXMATE_OWN_PROCESSES and bool(title))
                    or title_upper.startswith("FIXMATE —")
                    or title_upper.startswith("FIXMATE - AI")
                    or title_upper.startswith("NETRA —")
                    or "127.0.0.1:5050" in title_upper
                    or "LOCALHOST:5050" in title_upper
                )
                if is_fixmate_app:
                    user32.ShowWindowAsync(hwnd, SW_MINIMIZE)
                    user32.ShowWindow(hwnd, SW_MINIMIZE)
                    if not user32.IsIconic(hwnd):
                        user32.ShowWindowAsync(hwnd, SW_FORCEMINIMIZE)
                    minimized.append(int(hwnd))
            return True

        user32.EnumWindows(WNDENUMPROC(_cb), 0)
        _yield_foreground_to_windows()

        # Poll up to 1.2s until Windows finishes transferring foreground away from FIXMATE
        deadline = time.time() + 1.2
        while time.time() < deadline:
            fg = user32.GetForegroundWindow()
            fg_proc = _get_hwnd_process_name(int(fg)) if fg else ""
            if fg_proc not in _FIXMATE_OWN_PROCESSES or (fg and user32.IsIconic(fg)):
                break
            _yield_foreground_to_windows()
            time.sleep(0.08)
        if minimized:
            time.sleep(0.18)
    except Exception:
        pass
    return minimized


def _restore_windows(hwnds: List[int]) -> None:
    """Restore previously minimized FIXMATE windows after live Freefall execution finishes."""
    if os.name != "nt" or not hwnds:
        return
    try:
        user32 = ctypes.windll.user32
        SW_RESTORE = 9
        for hwnd in hwnds:
            try:
                user32.ShowWindow(hwnd, SW_RESTORE)
            except Exception:
                pass
    except Exception:
        pass


def _clear_stale_freefall_tasks() -> int:
    """Mark stale queued/active tasks in ~/.freefall/tasks.sqlite as done so Gemini only sees the current task."""
    db_path = Path.home() / ".freefall" / "tasks.sqlite"
    if not db_path.exists():
        return 0
    try:
        conn = sqlite3.connect(str(db_path), timeout=2.0)
        try:
            cur = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='tasks'"
            )
            if not cur.fetchone():
                return 0
            res = conn.execute(
                "UPDATE tasks SET status = 'done' WHERE status IN ('queued', 'active')"
            )
            conn.commit()
            return int(res.rowcount or 0)
        finally:
            conn.close()
    except Exception:
        return 0


DEFAULT_FREEFALL_REPO = Path(r"C:\Users\adith\.gemini\antigravity\scratch\freefall")
DEFAULT_BRAIN_URL = "ws://127.0.0.1:8765/v1/session"
ALLOWED_MODES = ("dry-run", "guide", "background", "live")


class FreefallBridge:
    """Manages the local Freefall brain and Windows client subprocesses."""

    _instance: Optional["FreefallBridge"] = None
    _instance_lock = threading.Lock()

    def __init__(
        self,
        repo_dir: Optional[Path] = None,
        brain_url: Optional[str] = None,
        provider: Optional[str] = None,
        decider: Optional[str] = None,
    ):
        self.repo_dir = Path(
            repo_dir
            or os.getenv("FREEFALL_REPO_DIR", str(DEFAULT_FREEFALL_REPO))
        )
        self.brain_url = brain_url or os.getenv("FREEFALL_BRAIN_URL", DEFAULT_BRAIN_URL)
        self._explicit_provider = provider or os.getenv("FREEFALL_PROVIDER", "").strip()
        self.decider = decider or os.getenv("FREEFALL_DECIDER", "local").strip() or "local"

        self._brain_proc: Optional[subprocess.Popen] = None
        self._active_client_proc: Optional[subprocess.Popen] = None
        self._proc_lock = threading.Lock()

    @classmethod
    def get_instance(cls) -> "FreefallBridge":
        with cls._instance_lock:
            if cls._instance is None:
                cls._instance = cls()
            return cls._instance

    # ------------------------------------------------------------------
    # Paths & Provider Resolution
    # ------------------------------------------------------------------

    @property
    def freefall_cli_path(self) -> Path:
        override = os.getenv("FREEFALL_CLI_BIN", "").strip()
        if override:
            return Path(override)
        return self.repo_dir / ".venv" / "Scripts" / "freefall.exe"

    @property
    def client_bin_path(self) -> Path:
        override = os.getenv("FREEFALL_CLIENT_BIN", "").strip()
        if override:
            return Path(override)
        release_bin = self.repo_dir / "clients" / "target" / "release" / "freefall-windows.exe"
        if release_bin.exists():
            return release_bin
        return self.repo_dir / "clients" / "target" / "debug" / "freefall-windows.exe"

    def resolve_provider(self) -> str:
        """Pick the Freefall provider string, preferring Gemini when configured."""
        if self._explicit_provider:
            return self._explicit_provider
        env_provider = os.getenv("FREEFALL_PROVIDER", "").strip()
        if env_provider:
            return env_provider

        gemini_key = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
        if gemini_key and gemini_key.strip() and "your-gemini-api-key" not in gemini_key.lower():
            model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash"
            return f"gemini:{model}"

        return "fake:demo"

    def _brain_host_port(self) -> Tuple[str, int]:
        parsed = urlparse(self.brain_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 8765
        return host, port

    def is_brain_listening(self, timeout: float = 0.5) -> bool:
        host, port = self._brain_host_port()
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except OSError:
            return False

    def is_available(self) -> Dict[str, Any]:
        """Return diagnostic status without exposing any secret values."""
        cli_exists = self.freefall_cli_path.exists()
        client_exists = self.client_bin_path.exists()
        brain_up = self.is_brain_listening()
        gemini_key = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY") or ""
        gemini_configured = bool(
            gemini_key.strip() and "your-gemini-api-key" not in gemini_key.lower()
        )
        provider = self.resolve_provider()
        with self._proc_lock:
            task_running = (
                self._active_client_proc is not None
                and self._active_client_proc.poll() is None
            )

        return {
            "ready": cli_exists and client_exists,
            "cli_found": cli_exists,
            "client_found": client_exists,
            "brain_listening": brain_up,
            "brain_url": self.brain_url,
            "provider": provider,
            "decider": self.decider,
            "gemini_configured": gemini_configured,
            "task_running": task_running,
            "allowed_modes": list(ALLOWED_MODES),
        }

    # ------------------------------------------------------------------
    # Brain Lifecycle
    # ------------------------------------------------------------------

    def ensure_brain_running(self, timeout_sec: float = 15.0) -> Tuple[bool, str]:
        """Ensure a Freefall brain WebSocket server is listening locally."""
        if self.is_brain_listening():
            return True, f"Brain already listening at {self.brain_url}"

        if not self.freefall_cli_path.exists():
            return False, f"Freefall CLI not found at {self.freefall_cli_path}"

        provider = self.resolve_provider()
        host, port = self._brain_host_port()
        cmd = [
            str(self.freefall_cli_path),
            "serve",
            "--host",
            host,
            "--port",
            str(port),
            "--provider",
            provider,
            "--decider",
            self.decider,
        ]

        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        with self._proc_lock:
            self._brain_proc = subprocess.Popen(
                cmd,
                cwd=str(self.repo_dir),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=os.environ.copy(),
                creationflags=creationflags,
            )

        deadline = time.time() + timeout_sec
        while time.time() < deadline:
            if self.is_brain_listening(timeout=0.3):
                return True, f"Started Freefall brain at {self.brain_url} (provider={provider})"
            with self._proc_lock:
                if self._brain_proc and self._brain_proc.poll() is not None:
                    out = ""
                    if self._brain_proc.stdout:
                        out = self._brain_proc.stdout.read().strip()
                    return False, f"Freefall brain exited early: {out[:400]}"
            time.sleep(0.25)

        return False, f"Timed out waiting for Freefall brain at {self.brain_url}"

    def stop_brain(self) -> bool:
        """Stop the brain process if this bridge started it."""
        with self._proc_lock:
            proc = self._brain_proc
            self._brain_proc = None
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
            return True
        return False

    # ------------------------------------------------------------------
    # Task Execution & Cancellation
    # ------------------------------------------------------------------

    def stop_active_task(self) -> bool:
        """Immediately terminate any running freefall-windows client task."""
        with self._proc_lock:
            proc = self._active_client_proc
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
            return True
        return False

    @staticmethod
    def _parse_client_output(lines: List[str]) -> Dict[str, Any]:
        session_id = None
        hosted_services = ""
        commands_ok = 0
        commands_failed = 0
        replies: List[str] = []

        for line in lines:
            stripped = line.strip()
            m_sess = re.match(r"^session\s+(\S+)", stripped)
            if m_sess:
                session_id = m_sess.group(1)
            elif stripped.startswith("hosted services:"):
                hosted_services = stripped.split(":", 1)[1].strip()
            elif re.match(r"^c_\d+\s+ok=true\b", stripped):
                commands_ok += 1
            elif re.match(r"^c_\d+\s+ok=false\b", stripped):
                commands_failed += 1
            elif stripped.startswith("say:"):
                replies.append(stripped.split(":", 1)[1].strip())

        return {
            "session_id": session_id,
            "hosted_services": hosted_services,
            "commands_ok": commands_ok,
            "commands_failed": commands_failed,
            "replies": replies,
            "raw_lines": lines,
        }

    def run_task(
        self,
        instruction: str,
        mode: str = "dry-run",
        private_app: Optional[str] = None,
        timeout_sec: int = 90,
        fake: Optional[bool] = None,
        yes: bool = True,
        log_callback: Optional[Callable[[str], None]] = None,
    ) -> Tuple[bool, str, Dict[str, Any]]:
        """
        Run a visual task through `freefall-windows.exe`.

        Returns (ok, summary_message, parsed_details).
        """
        instruction = (instruction or "").strip()
        if not instruction:
            return False, "Instruction text cannot be empty.", {}

        mode = (mode or "dry-run").strip().lower()
        if mode not in ALLOWED_MODES:
            return (
                False,
                f"Unsupported mode '{mode}'. Allowed supervised modes on Windows: {', '.join(ALLOWED_MODES)}.",
                {},
            )

        if mode == "background" and not (private_app and private_app.strip()):
            return (
                False,
                "Background mode requires 'private_app' (executable name, e.g. 'notepad') so Freefall only acts on that app.",
                {},
            )

        use_fake = (
            fake
            if fake is not None
            else os.getenv("FREEFALL_USE_FAKE", "0").strip() in ("1", "true", "yes")
        )

        # Live desktop execution (and non-fake dry-run previews without private_app)
        # use `freefall run`, which prints the exact planned commands and injects
        # real Windows input in `--live --yes-live` mode with Esc-twice + takeover safety.
        if mode == "live" or (mode == "dry-run" and not use_fake and not (private_app and private_app.strip())):
            return self._run_cli_desktop(
                instruction=instruction,
                live=(mode == "live"),
                timeout_sec=timeout_sec,
                log_callback=log_callback,
            )

        if not self.client_bin_path.exists():
            return False, f"freefall-windows binary not found at {self.client_bin_path}", {}

        brain_ok, brain_msg = self.ensure_brain_running()
        if not brain_ok:
            return False, brain_msg, {}
        if log_callback:
            log_callback(f"[Vision] {brain_msg}")

        cmd = [
            str(self.client_bin_path),
            "--brain",
            self.brain_url,
            "--mode",
            mode,
            "--seconds",
            str(max(5, int(timeout_sec))),
            "--text",
            instruction,
        ]
        if private_app and private_app.strip():
            cmd.extend(["--private", private_app.strip()])
        if use_fake:
            cmd.append("--fake")
        elif yes:
            cmd.append("--yes")

        if log_callback:
            scope = f"private={private_app.strip()}" if private_app else "full-screen"
            log_callback(f"[Vision] Running mode={mode} ({scope}): {instruction}")

        lines: List[str] = []
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            proc = subprocess.Popen(
                cmd,
                cwd=str(self.repo_dir),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=os.environ.copy(),
                creationflags=creationflags,
            )
            with self._proc_lock:
                self._active_client_proc = proc

            deadline = time.time() + max(10, int(timeout_sec) + 15)
            assert proc.stdout is not None
            for raw_line in proc.stdout:
                line = raw_line.rstrip("\r\n")
                if line:
                    lines.append(line)
                    if log_callback:
                        display_line = re.sub(r"freefall", "vision", line, flags=re.IGNORECASE)
                        log_callback(f"[Vision] {display_line}")
                if time.time() > deadline:
                    proc.terminate()
                    break

            exit_code = proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.stop_active_task()
            parsed = self._parse_client_output(lines)
            return False, f"Freefall task timed out after {timeout_sec}s.", parsed
        except Exception as exc:
            parsed = self._parse_client_output(lines)
            return False, f"Failed to run freefall-windows: {exc}", parsed
        finally:
            with self._proc_lock:
                self._active_client_proc = None

        parsed = self._parse_client_output(lines)
        parsed["exit_code"] = exit_code
        parsed["mode"] = mode
        parsed["private_app"] = private_app

        if exit_code == 0:
            reply_text = " | ".join(parsed["replies"]) if parsed["replies"] else (
                f"Completed {parsed['commands_ok']} step(s) in {mode} mode."
            )
            return True, reply_text, parsed

        tail = lines[-1] if lines else f"exit code {exit_code}"
        return False, f"Freefall failed ({tail})", parsed

    def _run_cli_desktop(
        self,
        instruction: str,
        live: bool = False,
        timeout_sec: int = 90,
        log_callback: Optional[Callable[[str], None]] = None,
    ) -> Tuple[bool, str, Dict[str, Any]]:
        """
        Execute a desktop task via `freefall run` (`--dry-run` or `--live --yes-live`).
        Provides full command-line transparency in dry-run and real Windows mouse/keyboard
        execution in live mode (with Esc-twice and mouse/keyboard takeover safety).
        """
        if not self.freefall_cli_path.exists():
            return False, f"Freefall CLI not found at {self.freefall_cli_path}", {}

        provider = self.resolve_provider()
        mode_name = "live" if live else "dry-run"
        prompt_text = (
            f"{instruction} (Perform this directly in Windows; NEVER click on the FixMate UI or its buttons like 'Accept & Execute'.)"
        )
        cmd = [
            str(self.freefall_cli_path),
            "run",
            "--provider",
            provider,
            "--decider",
            self.decider,
            "--text",
            prompt_text,
        ]
        if live:
            # User already accepted execution in FixMate's UI; --no-confirm runs
            # automatically without interactive prompts. Esc-twice, mouse/keyboard
            # takeover, and FixMate's Stop button remain active.
            cmd.extend(["--live", "--yes-live", "--no-confirm"])
        else:
            cmd.append("--dry-run")

        if log_callback:
            log_callback(f"[Vision] Running {mode_name} desktop session (provider={provider}): {instruction}")

        cleared = _clear_stale_freefall_tasks()
        if cleared and log_callback:
            log_callback(f"[Vision] Cleared {cleared} stale queued task(s) for a clean single-task context.")

        minimized_hwnds: List[int] = []
        hud_started_here = False
        hud_ctrl = None
        if live:
            minimized_hwnds = _minimize_fixmate_windows()
            if minimized_hwnds and log_callback:
                log_callback("[Vision] Minimized FIXMATE window so mouse clicks & keys target Windows directly.")
            try:
                from vision_core.problem.subtitle_hud import SubtitleHUDController
                hud_ctrl = SubtitleHUDController.get_instance()
                if not hud_ctrl.get_cursor_file():
                    hud_ctrl.show(
                        text=instruction[:90],
                        stage="LIVE",
                        badge="Esc×2 to Stop",
                    )
                    hud_started_here = True
            except Exception:
                hud_ctrl = None

        sub_env = os.environ.copy()
        sub_env["FREEFALL_SMOOTH_CURSOR"] = "1"
        if hud_ctrl is not None:
            cfile = hud_ctrl.get_cursor_file()
            if cfile:
                sub_env["FIXMATE_HUD_CURSOR_FILE"] = cfile

        lines: List[str] = []
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            proc = subprocess.Popen(
                cmd,
                cwd=str(self.repo_dir),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=sub_env,
                creationflags=creationflags,
            )
            with self._proc_lock:
                self._active_client_proc = proc

            deadline = time.time() + max(15, int(timeout_sec))
            assert proc.stdout is not None
            for raw_line in proc.stdout:
                line = raw_line.rstrip("\r\n")
                if line:
                    lines.append(line)
                    display_line = re.sub(r"freefall", "vision", line, flags=re.IGNORECASE)
                    if log_callback:
                        log_callback(f"[Vision] {display_line}")
                    if live and hud_ctrl is not None:
                        m_cmd = re.search(r"cmd\s+\d+\.\d+\s+(click|double|move|type|press|scroll|done)\s*(.*)", line, re.I)
                        if m_cmd:
                            verb = m_cmd.group(1).upper()
                            detail = m_cmd.group(2).strip()[:65]
                            hud_ctrl.update(text=f"{verb}: {detail}" if detail else verb, stage="ACTING")
                if time.time() > deadline:
                    proc.terminate()
                    break

            exit_code = proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.stop_active_task()
            return False, f"Vision {mode_name} task timed out after {timeout_sec}s.", {"raw_lines": lines, "mode": mode_name}
        except Exception as exc:
            return False, f"Failed to run Vision {mode_name}: {exc}", {"raw_lines": lines, "mode": mode_name}
        finally:
            with self._proc_lock:
                self._active_client_proc = None
            if hud_started_here:
                try:
                    from vision_core.problem.subtitle_hud import SubtitleHUDController
                    SubtitleHUDController.get_instance().hide()
                except Exception:
                    pass
            if minimized_hwnds:
                _restore_windows(minimized_hwnds)

        planned_cmds = [
            l.strip() for l in lines
            if re.match(r"^(?:\[dry-run\]\s*|>\s*)?(click|double|move|drag|scroll|type|press|hold|release|open|wait|say|done)\b", l.strip(), re.I)
        ]
        details = {
            "exit_code": exit_code,
            "mode": mode_name,
            "provider": provider,
            "commands_ok": len(planned_cmds),
            "planned_commands": planned_cmds,
            "raw_lines": lines,
        }

        if exit_code == 0:
            if planned_cmds:
                preview = " → ".join(planned_cmds[:6])
                return True, preview, details
            summary = lines[-1] if lines else f"Completed in {mode_name} mode."
            return True, summary, details

        tail = lines[-1] if lines else f"exit code {exit_code}"
        return False, f"Vision {mode_name} failed ({re.sub(r'freefall', 'vision', tail, flags=re.IGNORECASE)})", details

    def preview_plan(
        self,
        instruction: str,
        private_app: Optional[str] = None,
        timeout_sec: int = 60,
        fake: Optional[bool] = None,
        log_callback: Optional[Callable[[str], None]] = None,
    ) -> Tuple[bool, str, Dict[str, Any]]:
        """Dry-run preview: plans GUI actions without clicking or typing."""
        return self.run_task(
            instruction=instruction,
            mode="dry-run",
            private_app=private_app,
            timeout_sec=timeout_sec,
            fake=fake,
            yes=True,
            log_callback=log_callback,
        )

    def execute_supervised(
        self,
        instruction: str,
        private_app: Optional[str] = None,
        mode: Optional[str] = None,
        timeout_sec: int = 90,
        fake: Optional[bool] = None,
        log_callback: Optional[Callable[[str], None]] = None,
    ) -> Tuple[bool, str, Dict[str, Any]]:
        """
        Execute an approved GUI fix under supervision.
        Uses `background` when bound to a specific app (`private_app`),
        otherwise falls back to `guide` mode so it never hijacks the pointer.
        """
        chosen_mode = (mode or ("background" if private_app else "guide")).strip().lower()
        return self.run_task(
            instruction=instruction,
            mode=chosen_mode,
            private_app=private_app,
            timeout_sec=timeout_sec,
            fake=fake,
            yes=True,
            log_callback=log_callback,
        )

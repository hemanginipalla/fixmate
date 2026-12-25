"""
FIXMATE Live On-Screen "Agent Subtitle & Spotlight" Overlay (Transparent HUD).

Displays a compact, click-through, non-activating translucent narration pill
at the top-center of the primary Windows display while FIXMATE minimizes
itself to execute live desktop actions.

Key Windows Guarantees:
- WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE
  so it NEVER steals window focus and NEVER blocks mouse clicks or keystrokes.
- Runs in its own lightweight subprocess communicating via a JSON state file
  so Tkinter never conflicts with Flask/Waitress worker threads.
- Auto-exits cleanly when `active` is set to False or when the parent PID exits.
"""

from __future__ import annotations

import ctypes
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Optional


class SubtitleHUDController:
    """Thread-safe controller for spawning, updating, and hiding the live desktop subtitle pill."""

    _instance: Optional["SubtitleHUDController"] = None
    _lock = threading.Lock()

    def __init__(self) -> None:
        self._proc: Optional[subprocess.Popen] = None
        self._state_path: Optional[Path] = None
        self._cursor_path: Optional[Path] = None
        self._ctrl_lock = threading.Lock()
        self._last_stage: str = "EXEC"
        self._last_text: str = ""

    def get_cursor_file(self) -> str:
        """Return path to the cursor-ripple IPC file while HUD is active, else empty string."""
        with self._ctrl_lock:
            return str(self._cursor_path) if self._cursor_path is not None else ""

    @classmethod
    def get_instance(cls) -> "SubtitleHUDController":
        with cls._lock:
            if cls._instance is None:
                cls._instance = cls()
            return cls._instance

    def _write_state(self, *, active: bool, stage: str, text: str, badge: str = "") -> None:
        if not self._state_path:
            return
        payload = {
            "active": active,
            "stage": str(stage or "LIVE")[:24],
            "text": str(text or "")[:110],
            "badge": str(badge or "")[:36],
            "parent_pid": os.getpid(),
            "updated_at": time.time(),
        }
        try:
            tmp = self._state_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(payload, ensure_ascii=True), encoding="utf-8")
            tmp.replace(self._state_path)
        except Exception:
            try:
                self._state_path.write_text(json.dumps(payload, ensure_ascii=True), encoding="utf-8")
            except Exception:
                pass

    def show(self, text: str, stage: str = "LIVE", badge: str = "") -> bool:
        """Show or update the translucent click-through desktop subtitle overlay."""
        if os.name != "nt" or os.getenv("FIXMATE_DISABLE_HUD", "0").strip() in ("1", "true", "yes"):
            return False
        with self._ctrl_lock:
            self._last_stage = stage
            self._last_text = text
            if self._state_path is None:
                fd, p = tempfile.mkstemp(prefix="fixmate_hud_", suffix=".json")
                os.close(fd)
                self._state_path = Path(p)
            if self._cursor_path is None:
                fd2, p2 = tempfile.mkstemp(prefix="fixmate_cursor_", suffix=".json")
                os.close(fd2)
                self._cursor_path = Path(p2)

            self._write_state(active=True, stage=stage, text=text, badge=badge)

            if self._proc is None or self._proc.poll() is not None:
                creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
                script_file = str(Path(__file__).resolve())
                try:
                    self._proc = subprocess.Popen(
                        [sys.executable, script_file, str(self._state_path), str(self._cursor_path)],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        creationflags=creationflags,
                    )
                except Exception:
                    self._proc = None
                    return False
            return True

    def update(self, text: str, stage: Optional[str] = None, badge: str = "") -> None:
        """Update the subtitle text if the overlay is currently active."""
        with self._ctrl_lock:
            if self._proc is None or self._proc.poll() is not None or self._state_path is None:
                return
            st = stage or self._last_stage
            self._last_stage = st
            self._last_text = text
            self._write_state(active=True, stage=st, text=text, badge=badge)

    def hide(self) -> None:
        """Gracefully close the desktop subtitle overlay and clean up its temp state file."""
        with self._ctrl_lock:
            if self._state_path is not None:
                self._write_state(active=False, stage="DONE", text="")
            proc = self._proc
            self._proc = None
            state_path = self._state_path
            self._state_path = None
            cursor_path = self._cursor_path
            self._cursor_path = None

        if proc is not None and proc.poll() is None:
            try:
                proc.wait(timeout=1.2)
            except Exception:
                try:
                    proc.terminate()
                except Exception:
                    pass
        for fpath in (state_path, cursor_path):
            if fpath is not None:
                try:
                    fpath.unlink(missing_ok=True)
                except Exception:
                    pass


def _pid_alive(pid: int) -> bool:
    if pid <= 0 or os.name != "nt":
        return True
    try:
        SYNCHRONIZE = 0x00100000
        handle = ctypes.windll.kernel32.OpenProcess(SYNCHRONIZE, False, int(pid))
        if not handle:
            return False
        ctypes.windll.kernel32.CloseHandle(handle)
        return True
    except Exception:
        return True


def _apply_clickthrough_win32(hwnd: int) -> None:
    """Make the overlay click-through, non-activating, topmost, and hidden from Alt-Tab/taskbar."""
    if os.name != "nt" or not hwnd:
        return
    try:
        user32 = ctypes.windll.user32
        GWL_EXSTYLE = -20
        WS_EX_LAYERED = 0x00080000
        WS_EX_TRANSPARENT = 0x00000020
        WS_EX_TOOLWINDOW = 0x00000080
        WS_EX_NOACTIVATE = 0x08000000
        WS_EX_TOPMOST = 0x00000008

        ex = user32.GetWindowLongW(hwnd, GWL_EXSTYLE)
        ex |= (WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TOPMOST)
        user32.SetWindowLongW(hwnd, GWL_EXSTYLE, ex)

        HWND_TOPMOST = -1
        SWP_NOMOVE = 0x0002
        SWP_NOSIZE = 0x0001
        SWP_NOACTIVATE = 0x0010
        user32.SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE)
    except Exception:
        pass


def _run_overlay_process(state_file: str, cursor_file: str = "") -> None:
    """Entry point for the standalone translucent click-through desktop subtitle + animated cursor halo overlay."""
    import tkinter as tk
    from ctypes import wintypes

    path = Path(state_file)
    cpath = Path(cursor_file) if cursor_file else None
    root = tk.Tk()
    root.title("AgentSubtitleHUD")  # Distinct from FIXMATE/NETRA so auto-minimize ignores it
    root.overrideredirect(True)
    root.attributes("-topmost", True)
    root.attributes("-alpha", 0.92)
    root.configure(bg="#F59E0B")

    inner = tk.Frame(root, bg="#0B0F17", padx=14, pady=7)
    inner.pack(padx=1.5, pady=1.5)

    dot_lbl = tk.Label(inner, text="●", fg="#F59E0B", bg="#0B0F17", font=("Segoe UI", 10, "bold"))
    dot_lbl.pack(side="left", padx=(0, 6))

    brand_lbl = tk.Label(inner, text="FIXMATE", fg="#F59E0B", bg="#0B0F17", font=("Segoe UI", 9, "bold"))
    brand_lbl.pack(side="left", padx=(0, 8))

    stage_lbl = tk.Label(
        inner,
        text="LIVE",
        fg="#0B0F17",
        bg="#F59E0B",
        font=("Consolas", 8, "bold"),
        padx=6,
        pady=1,
    )
    stage_lbl.pack(side="left", padx=(0, 10))

    msg_lbl = tk.Label(
        inner,
        text="Starting live visual execution...",
        fg="#F8FAFC",
        bg="#0B0F17",
        font=("Segoe UI", 9, "bold"),
    )
    msg_lbl.pack(side="left", padx=(0, 12))

    hint_lbl = tk.Label(
        inner,
        text="Esc×2 to Stop",
        fg="#94A3B8",
        bg="#101622",
        font=("Consolas", 8),
        padx=7,
        pady=2,
    )
    hint_lbl.pack(side="left")

    def _center_top() -> None:
        root.update_idletasks()
        w = root.winfo_reqwidth()
        h = root.winfo_reqheight()
        sw = root.winfo_screenwidth()
        x = max(12, (sw - w) // 2)
        root.geometry(f"{w}x{h}+{x}+14")

    _center_top()
    hwnd = ctypes.windll.user32.GetParent(root.winfo_id()) or root.winfo_id()
    _apply_clickthrough_win32(hwnd)

    # Secondary click-through Cursor Spotlight & Animated Click Ripple window
    CHROMA = "#010203"
    RING_SIZE = 72
    HALF = RING_SIZE // 2
    cursor_win = tk.Toplevel(root)
    cursor_win.title("AgentCursorHalo")
    cursor_win.overrideredirect(True)
    cursor_win.attributes("-topmost", True)
    cursor_win.attributes("-transparentcolor", CHROMA)
    cursor_win.attributes("-alpha", 0.90)
    cursor_win.configure(bg=CHROMA)
    canvas = tk.Canvas(
        cursor_win,
        width=RING_SIZE,
        height=RING_SIZE,
        bg=CHROMA,
        highlightthickness=0,
        bd=0,
    )
    canvas.pack()
    cursor_win.update_idletasks()
    c_hwnd = ctypes.windll.user32.GetParent(cursor_win.winfo_id()) or cursor_win.winfo_id()
    _apply_clickthrough_win32(c_hwnd)

    user32 = ctypes.windll.user32
    ripple_state = {"last_ts": 0.0, "frame": 0, "active": False}
    pt = wintypes.POINT()

    def _animate_cursor() -> None:
        try:
            if not root.winfo_exists():
                return
            # Check for click ripple trigger from Freefall WindowsBackend
            if cpath is not None and cpath.exists():
                try:
                    raw = cpath.read_text(encoding="utf-8").strip()
                    if raw:
                        ev = json.loads(raw)
                        ts = float(ev.get("ts") or 0.0)
                        if ev.get("event") == "click" and ts > ripple_state["last_ts"]:
                            ripple_state["last_ts"] = ts
                            ripple_state["frame"] = 1
                            ripple_state["active"] = True
                except Exception:
                    pass

            if user32.GetCursorPos(ctypes.byref(pt)):
                cx = int(pt.x) - HALF
                cy = int(pt.y) - HALF
                cursor_win.geometry(f"{RING_SIZE}x{RING_SIZE}+{cx}+{cy}")

            canvas.delete("all")
            # Steady glowing Gold Amber spotlight ring around active cursor
            canvas.create_oval(
                HALF - 14, HALF - 14, HALF + 14, HALF + 14,
                outline="#F59E0B", width=2.5,
            )
            # Expanding Emerald + Amber click ripple when a click fires
            if ripple_state["active"]:
                f = ripple_state["frame"]
                r = 12 + f * 3
                color = "#10B981" if f <= 5 else "#F59E0B"
                w = max(1, 4 - f // 3)
                canvas.create_oval(HALF - r, HALF - r, HALF + r, HALF + r, outline=color, width=w)
                ripple_state["frame"] = f + 1
                if ripple_state["frame"] > 8:
                    ripple_state["active"] = False
            _apply_clickthrough_win32(c_hwnd)
        except Exception:
            pass
        if root.winfo_exists():
            root.after(24, _animate_cursor)

    pulse_state = {"on": True}
    start_ts = time.time()

    def _poll() -> None:
        pulse_state["on"] = not pulse_state["on"]
        dot_lbl.configure(fg="#F59E0B" if pulse_state["on"] else "#10B981")

        # Hard failsafe: never linger longer than 5 minutes orphaned
        if time.time() - start_ts > 300:
            root.destroy()
            return

        if not path.exists():
            root.destroy()
            return

        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            root.after(220, _poll)
            return

        if not data.get("active", False):
            root.destroy()
            return

        parent_pid = int(data.get("parent_pid") or 0)
        if parent_pid and not _pid_alive(parent_pid):
            root.destroy()
            return

        stage = str(data.get("stage") or "LIVE")
        text = str(data.get("text") or "Executing supervised Windows step...")
        badge = str(data.get("badge") or "")
        stage_lbl.configure(text=stage)
        msg_lbl.configure(text=text)
        hint_lbl.configure(text=badge if badge else "Esc×2 to Stop")
        _center_top()
        _apply_clickthrough_win32(hwnd)
        root.after(240, _poll)

    root.after(40, _animate_cursor)
    root.after(180, _poll)
    root.mainloop()


if __name__ == "__main__":
    if len(sys.argv) >= 2:
        _run_overlay_process(sys.argv[1], sys.argv[2] if len(sys.argv) >= 3 else "")

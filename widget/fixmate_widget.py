"""
FIXMATE Windows Desktop Overlay Widget.

Note: Implemented as a standalone compact Windows desktop overlay (tkinter) communicating
with FIXMATE over its controlled local HTTP API (http://127.0.0.1:5050/api/monitor/*).
Closing this widget NEVER stops the background monitoring agent.
(Not a native Windows 11 Widgets Board provider.)
"""

from __future__ import annotations

import ctypes
import json
import os
import subprocess
import sys
import threading
import tkinter as tk
import webbrowser
from pathlib import Path
from typing import Any, Callable, Dict, Optional

# Ensure netra root is importable when launched directly
_NETRA_ROOT = str(Path(__file__).resolve().parent.parent)
if _NETRA_ROOT not in sys.path:
    sys.path.insert(0, _NETRA_ROOT)

try:
    import requests  # type: ignore
except ImportError:
    requests = None


class WidgetDataClient:
    """
    Fetches monitoring metrics and dispatches widget actions via FIXMATE local API.
    Automatically falls back to an in-process BackgroundMonitoringAgent if the Flask
    server is offline or hasn't been restarted yet, so the widget ALWAYS works live.
    """

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:5050",
        fetcher: Optional[Callable[[str], Dict[str, Any]]] = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._fetcher = fetcher
        self._csrf = ""
        self._session = requests.Session() if requests is not None else None
        self._local_agent = None

    def _get_local_agent(self):
        if self._local_agent is None:
            from monitoring.agent import BackgroundMonitoringAgent
            agent = BackgroundMonitoringAgent.get_instance()
            if agent.status == "STOPPED":
                agent.start()
                agent.run_scan(full=False)
            self._local_agent = agent
        return self._local_agent

    def fetch_status(self) -> Dict[str, Any]:
        if self._fetcher is not None:
            return self._fetcher(f"{self.base_url}/api/monitor/status")
        if self._session is not None:
            try:
                r = self._session.get(f"{self.base_url}/api/monitor/status", timeout=2)
                if r.ok:
                    data = r.json()
                    if data.get("status") == "STOPPED" and not data.get("last_scan_at"):
                        self.post_action("/api/monitor/start", {})
                        r2 = self._session.get(f"{self.base_url}/api/monitor/status", timeout=2)
                        if r2.ok:
                            return r2.json()
                    return data
            except Exception:
                pass
        # Seamless local fallback when Flask server is offline or running an older build
        return self._get_local_agent().get_status()

    def _ensure_csrf(self) -> str:
        if self._csrf or self._session is None:
            return self._csrf
        try:
            r = self._session.get(f"{self.base_url}/csrf-token", timeout=2)
            if r.ok:
                self._csrf = r.json().get("csrf_token", "")
        except Exception:
            pass
        return self._csrf

    def post_action(self, path: str, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        if self._session is not None:
            try:
                token = self._ensure_csrf()
                r = self._session.post(
                    f"{self.base_url}{path}",
                    json=payload or {},
                    headers={"X-CSRF-Token": token},
                    timeout=4,
                )
                if r.ok:
                    return r.json()
            except Exception:
                pass

        # Local fallback dispatch so Scan / Pause / Resume always work immediately
        agent = self._get_local_agent()
        if path.endswith("/scan"):
            return {"success": True, **agent.run_scan(full=bool((payload or {}).get("full", False)))}
        if path.endswith("/pause"):
            return {"success": True, **agent.pause()}
        if path.endswith("/resume"):
            return {"success": True, **agent.resume()}
        if path.endswith("/start"):
            return {"success": True, **agent.start()}
        return {"success": False}


def format_widget_snapshot(status_payload: Dict[str, Any]) -> Dict[str, Any]:
    """Pure transformation from API status JSON into widget display strings (unit-testable)."""
    metrics = status_payload.get("metrics") or {}
    sys_m = metrics.get("system") or {}
    net_m = metrics.get("network") or {}
    sec_m = metrics.get("security") or {}
    events = status_payload.get("recent_events") or []

    cpu = float(sys_m.get("cpu_percent", 0.0))
    ram = float(sys_m.get("memory_percent", 0.0))
    disk = float(sys_m.get("disk_percent", 0.0))
    online = bool(net_m.get("online", False))
    rt_on = bool(sec_m.get("defender_realtime_enabled", True))

    return {
        "monitor_status": str(status_payload.get("status", "STOPPED")),
        "cpu_text": f"{cpu:.0f}%",
        "cpu_state": "High" if cpu >= 90 else "Normal",
        "ram_text": f"{ram:.0f}%",
        "ram_state": "High" if ram >= 90 else "Normal",
        "disk_text": f"{disk:.0f}%",
        "disk_state": "Low" if disk >= 90 else "Healthy",
        "net_text": "Online" if online else "Offline",
        "security_text": "Protected" if rt_on else "Real-Time OFF",
        "active_incidents": int(status_payload.get("active_incidents", 0)),
        "last_scan": str(status_payload.get("last_scan_at") or "Never")[:19].replace("T", " "),
        "notifications": [
            f"[{e.get('severity', 'INFO')}] {str(e.get('title', ''))[:44]}"
            for e in events[:3]
        ] or ["System health scan completed — No critical issues"],
    }


class FixMateDesktopWidget:
    """
    Frameless Windows Desktop Widget:
    - No Windows title bar (overrideredirect)
    - Hidden from Windows Taskbar & Alt+Tab (WS_EX_TOOLWINDOW)
    - Draggable anywhere on the desktop
    - Optional Desktop-Pinned or Always-on-Top mode + right-click context menu
    """

    def __init__(self, base_url: str = "http://127.0.0.1:5050", poll_ms: int = 4000) -> None:
        self.base_url = base_url
        self.poll_ms = poll_ms
        self.client = WidgetDataClient(base_url=base_url)
        self.always_on_top = False  # Default: sits cleanly on desktop like a real widget
        self.opacity = 0.92
        self._drag_x = 0
        self._drag_y = 0

        self.root = tk.Tk()
        self.root.title("FIXMATE Widget")
        # Frameless widget positioned at top-right of primary monitor
        sw = self.root.winfo_screenwidth()
        w, h = 340, 415
        self.root.geometry(f"{w}x{h}+{max(20, sw - w - 24)}+24")
        self.root.overrideredirect(True)
        self.root.configure(bg="#0B0F17", highlightthickness=1, highlightbackground="#1E293B")
        self.root.attributes("-alpha", self.opacity)
        self.root.attributes("-topmost", self.always_on_top)

        self._apply_toolwindow_style()
        self._build_ui()
        self._bind_drag_and_menu()

    def _apply_toolwindow_style(self) -> None:
        """
        Configure as a true Desktop-Only Widget:
        - WS_EX_TOOLWINDOW: hides from Taskbar and Alt+Tab
        - HWND_BOTTOM: pins strictly behind all opened applications (visible ONLY on Desktop)
        """
        if os.name != "nt":
            return
        try:
            self.root.update_idletasks()
            hwnd = ctypes.windll.user32.GetParent(self.root.winfo_id()) or self.root.winfo_id()
            self._hwnd = hwnd
            GWL_EXSTYLE = -20
            WS_EX_TOOLWINDOW = 0x00000080
            WS_EX_APPWINDOW = 0x00040000
            style = ctypes.windll.user32.GetWindowLongW(hwnd, GWL_EXSTYLE)
            style = (style | WS_EX_TOOLWINDOW) & ~WS_EX_APPWINDOW
            ctypes.windll.user32.SetWindowLongW(hwnd, GWL_EXSTYLE, style)
            self._send_to_desktop_layer()
            self.root.bind("<FocusIn>", lambda e: self._send_to_desktop_layer())
            self.root.bind("<Map>", lambda e: self._send_to_desktop_layer())
        except Exception:
            pass

    def _send_to_desktop_layer(self) -> None:
        """Keep widget strictly on the Desktop behind all normal open applications."""
        if os.name != "nt" or self.always_on_top:
            return
        try:
            hwnd = getattr(self, "_hwnd", None) or ctypes.windll.user32.GetParent(self.root.winfo_id()) or self.root.winfo_id()
            HWND_BOTTOM = 1
            SWP_NOSIZE = 0x0001
            SWP_NOMOVE = 0x0002
            SWP_NOACTIVATE = 0x0010
            ctypes.windll.user32.SetWindowPos(hwnd, HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE)
        except Exception:
            pass

    def _bind_drag_and_menu(self) -> None:
        def start_drag(evt):
            self._drag_x = evt.x_root - self.root.winfo_x()
            self._drag_y = evt.y_root - self.root.winfo_y()

        def on_drag(evt):
            x = evt.x_root - self._drag_x
            y = evt.y_root - self._drag_y
            self.root.geometry(f"+{x}+{y}")

        self.header_frame.bind("<ButtonPress-1>", start_drag)
        self.header_frame.bind("<B1-Motion>", on_drag)

        self.ctx_menu = tk.Menu(self.root, tearoff=0, bg="#1E293B", fg="#F8FAFC")
        self.ctx_menu.add_command(label="Quick Scan", command=lambda: self._bg_post("/api/monitor/scan", {"full": False}))
        self.ctx_menu.add_command(label="Pause / Resume Monitoring", command=self._toggle_pause)
        self.ctx_menu.add_command(label="Toggle Always-on-Top", command=self._toggle_pin)
        self.ctx_menu.add_command(label="Open FIXMATE", command=self._open_fixmate_tauri)
        self.ctx_menu.add_separator()
        self.ctx_menu.add_command(label="Close Widget (Monitoring Continues)", command=self.root.destroy)

        self.root.bind("<Button-3>", lambda e: self.ctx_menu.tk_popup(e.x_root, e.y_root))

    def _build_ui(self) -> None:
        bg, card, hi, dim = "#0B0F17", "#101622", "#F1F5F9", "#94A3B8"

        self.header_frame = tk.Frame(self.root, bg=bg, cursor="fleur")
        self.header_frame.pack(fill="x", padx=12, pady=(10, 4))
        tk.Label(self.header_frame, text="FIXMATE", bg=bg, fg="#F59E0B", font=("Segoe UI", 10, "bold")).pack(side="left")
        tk.Label(self.header_frame, text=" LIVE", bg=bg, fg=dim, font=("Segoe UI", 8, "bold")).pack(side="left")

        close_btn = tk.Label(self.header_frame, text="✕", bg=bg, fg=dim, font=("Segoe UI", 9, "bold"), cursor="hand2", padx=4)
        close_btn.pack(side="right")
        close_btn.bind("<Button-1>", lambda e: self.root.destroy())

        self.status_badge = tk.Label(self.header_frame, text="● CONNECTING", bg="#064E3B", fg="#34D399", font=("Segoe UI", 7, "bold"), padx=6, pady=1)
        self.status_badge.pack(side="right", padx=(0, 6))

        grid = tk.Frame(self.root, bg=bg)
        grid.pack(fill="x", padx=10, pady=4)
        self.cards: Dict[str, tk.Label] = {}
        for idx, (key, title) in enumerate([("cpu", "CPU"), ("ram", "Memory"), ("disk", "Disk"), ("net", "Network")]):
            f = tk.Frame(grid, bg=card, padx=10, pady=7, highlightthickness=1, highlightbackground="#1E293B")
            f.grid(row=idx // 2, column=idx % 2, sticky="nsew", padx=4, pady=4)
            grid.grid_columnconfigure(idx % 2, weight=1)
            tk.Label(f, text=title, bg=card, fg=dim, font=("Segoe UI", 8)).pack(anchor="w")
            val = tk.Label(f, text="--", bg=card, fg=hi, font=("Segoe UI", 12, "bold"))
            val.pack(anchor="w")
            self.cards[key] = val

        # Pack bottom action bar & footer FIRST (side="bottom") so buttons are NEVER clipped
        btns = tk.Frame(self.root, bg=bg)
        btns.pack(side="bottom", fill="x", padx=12, pady=(4, 12))
        self.scan_btn = tk.Button(btns, text="Scan", bg="#F59E0B", fg="#0B0F17", relief="flat", font=("Segoe UI", 8, "bold"), padx=10, pady=4, cursor="hand2", command=self._trigger_scan)
        self.scan_btn.pack(side="left", padx=2)
        self.pause_btn = tk.Button(btns, text="Pause", bg=card, fg=hi, relief="flat", font=("Segoe UI", 8), padx=8, pady=4, cursor="hand2", command=self._toggle_pause)
        self.pause_btn.pack(side="left", padx=2)
        self.pin_btn = tk.Button(btns, text="Pin", bg=card, fg=hi, relief="flat", font=("Segoe UI", 8), padx=8, pady=4, cursor="hand2", command=self._toggle_pin)
        self.pin_btn.pack(side="left", padx=2)
        tk.Button(btns, text="Open FIXMATE →", bg="#15803D", fg="white", relief="flat", font=("Segoe UI", 8, "bold"), padx=10, pady=4, cursor="hand2", command=self._open_fixmate_tauri).pack(side="right", padx=2)

        self.last_scan_lbl = tk.Label(self.root, text="Last scan: --", bg=bg, fg=dim, font=("Segoe UI", 7))
        self.last_scan_lbl.pack(side="bottom", anchor="w", padx=14, pady=(2, 2))

        self.notif_frame = tk.Frame(self.root, bg=card, padx=10, pady=8, highlightthickness=1, highlightbackground="#1E293B")
        self.notif_frame.pack(fill="both", expand=True, padx=14, pady=(4, 4))
        tk.Label(self.notif_frame, text="Security & System Alerts", bg=card, fg=dim, font=("Segoe UI", 8, "bold")).pack(anchor="w")
        self.notif_label = tk.Label(self.notif_frame, text="Monitoring system health...", bg=card, fg=hi, justify="left", wraplength=290, font=("Segoe UI", 8))
        self.notif_label.pack(anchor="w", pady=(4, 0))

    def _open_fixmate_tauri(self) -> None:
        """Launch the FIXMATE Tauri desktop application (netra-desktop.exe) instead of a browser."""
        root_dir = Path(_NETRA_ROOT)
        candidates = [
            root_dir / "desktop" / "src-tauri" / "target" / "release" / "netra-desktop.exe",
            root_dir / "desktop" / "src-tauri" / "target" / "debug" / "netra-desktop.exe",
        ]
        for exe in candidates:
            if exe.exists():
                try:
                    subprocess.Popen([str(exe)], cwd=str(root_dir), shell=False)
                    return
                except Exception:
                    pass
        bat = root_dir / "run_desktop.bat"
        if bat.exists() and os.name == "nt":
            try:
                os.startfile(str(bat))  # type: ignore[attr-defined]
                return
            except Exception:
                pass
        webbrowser.open(self.base_url)

    def _bg_post(self, path: str, payload: Dict[str, Any]) -> None:
        def job():
            self.client.post_action(path, payload)
            raw = self.client.fetch_status()
            snap = format_widget_snapshot(raw)
            self.root.after(0, lambda: self._apply_snapshot(snap))
        threading.Thread(target=job, daemon=True).start()

    def _trigger_scan(self) -> None:
        self.status_badge.config(text="● SCANNING", bg="#1E3A8A", fg="#93C5FD")
        self._bg_post("/api/monitor/scan", {"full": False})

    def _toggle_pause(self) -> None:
        curr = self.status_badge.cget("text")
        if "PAUSED" in curr:
            self._bg_post("/api/monitor/resume", {})
        else:
            self._bg_post("/api/monitor/pause", {})

    def _toggle_pin(self) -> None:
        self.always_on_top = not self.always_on_top
        self.root.attributes("-topmost", self.always_on_top)
        self.pin_btn.config(text="Pinned" if self.always_on_top else "Pin", bg="#2563EB" if self.always_on_top else "#162032")
        if not self.always_on_top:
            self._send_to_desktop_layer()

    def _refresh(self) -> None:
        if not self.always_on_top:
            self._send_to_desktop_layer()
        def worker():
            raw = self.client.fetch_status()
            snap = format_widget_snapshot(raw)
            self.root.after(0, lambda: self._apply_snapshot(snap))
        threading.Thread(target=worker, daemon=True).start()
        self.root.after(self.poll_ms, self._refresh)

    def _apply_snapshot(self, snap: Dict[str, Any]) -> None:
        st = snap["monitor_status"]
        is_paused = st == "PAUSED"
        self.status_badge.config(
            text=f"● {st}",
            bg="#78350F" if is_paused else "#064E3B",
            fg="#FCD34D" if is_paused else "#34D399",
        )
        self.pause_btn.config(text="Resume" if is_paused else "Pause")
        self.cards["cpu"].config(text=f"{snap['cpu_text']} ({snap['cpu_state']})")
        self.cards["ram"].config(text=f"{snap['ram_text']} ({snap['ram_state']})")
        self.cards["disk"].config(text=f"{snap['disk_text']} ({snap['disk_state']})")
        self.cards["net"].config(text=snap["net_text"])
        self.notif_label.config(text="\n".join(snap["notifications"]))
        self.last_scan_lbl.config(text=f"Last scan: {snap['last_scan']} | Active: {snap['active_incidents']} | {snap['security_text']}")

    def run(self) -> None:
        self._refresh()
        self.root.mainloop()


if __name__ == "__main__":
    FixMateDesktopWidget().run()

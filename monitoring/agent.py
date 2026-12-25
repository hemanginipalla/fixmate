"""
FIXMATE Independent Background Monitoring Agent.

Architecture:
- Runs independently of Flask request threads (and can run standalone via `python -m monitoring.agent`).
- Single-instance lockfile prevents duplicate monitoring agent instances.
- Supports states: RUNNING, PAUSED, STOPPED, RECOVERING, ERROR.
- Maintains a live heartbeat in SQLite, bounded worker loop, graceful shutdown,
  collector error isolation, and automatic recovery from transient failures.
"""

from __future__ import annotations

import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

try:
    import psutil  # type: ignore
except ImportError:
    psutil = None

from monitoring.collectors import (
    collect_network_metrics,
    collect_security_indicators,
    collect_system_metrics,
    collect_windows_health,
    evaluate_anomalies,
)
from monitoring.events import EventManager
from monitoring.migrations import get_monitor_conn, run_monitor_migrations
from monitoring.notifications import WindowsNotificationDispatcher


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if psutil is not None:
        return psutil.pid_exists(pid)
    return False


class SingleInstanceGuard:
    """Prevents duplicate background monitoring agent instances using a PID lockfile."""

    def __init__(self, lock_path: Path) -> None:
        self.lock_path = lock_path
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        self._acquired = False

    def acquire(self) -> bool:
        if self.lock_path.exists():
            try:
                existing_pid = int(self.lock_path.read_text(encoding="ascii").strip())
                if existing_pid != os.getpid() and _pid_alive(existing_pid):
                    return False
            except Exception:
                pass
        self.lock_path.write_text(str(os.getpid()), encoding="ascii")
        self._acquired = True
        return True

    def release(self) -> None:
        if self._acquired:
            try:
                self.lock_path.unlink(missing_ok=True)
            except Exception:
                pass
            self._acquired = False


class BackgroundMonitoringAgent:
    """Continuous Windows background monitor isolated from UI/Flask failures."""

    _singleton: Optional["BackgroundMonitoringAgent"] = None
    _singleton_lock = threading.Lock()

    def __init__(
        self,
        *,
        db_path: Optional[Path | str] = None,
        lock_path: Optional[Path | str] = None,
        scan_interval_sec: float = 30.0,
        notifier: Optional[WindowsNotificationDispatcher] = None,
        collectors_override: Optional[Dict[str, Callable[[], Dict[str, Any]]]] = None,
    ) -> None:
        self.db_path = db_path
        run_monitor_migrations(self.db_path)
        default_lock = Path(__file__).resolve().parent.parent / "agent" / "monitor_agent.lock"
        self.instance_guard = SingleInstanceGuard(Path(lock_path) if lock_path else default_lock)
        self.scan_interval_sec = max(1.0, float(scan_interval_sec))
        self.events = EventManager(db_path=self.db_path)
        self.notifier = notifier or WindowsNotificationDispatcher()
        self._collectors = collectors_override or {
            "system": collect_system_metrics,
            "network": collect_network_metrics,
            "windows": collect_windows_health,
            "security": collect_security_indicators,
        }

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._pause_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.status = "STOPPED"
        self.last_scan_at = ""
        self.heartbeat_at = ""
        self.error_count = 0
        self.last_error = ""
        self.latest_metrics: Dict[str, Any] = {}

    @classmethod
    def get_instance(cls) -> "BackgroundMonitoringAgent":
        with cls._singleton_lock:
            if cls._singleton is None:
                cls._singleton = cls()
            return cls._singleton

    def _persist_state(self) -> None:
        now = _utc_now()
        conn = get_monitor_conn(self.db_path)
        try:
            conn.execute(
                """
                UPDATE monitor_agent_state
                SET status = ?, pid = ?, heartbeat_at = ?, last_scan_at = ?,
                    scan_interval_sec = ?, error_count = ?, last_error = ?,
                    latest_metrics_json = ?, updated_at = ?
                WHERE id = 1
                """,
                (
                    self.status,
                    os.getpid(),
                    self.heartbeat_at,
                    self.last_scan_at,
                    int(self.scan_interval_sec),
                    self.error_count,
                    self.last_error[:400],
                    json.dumps(self.latest_metrics, default=str),
                    now,
                ),
            )
            conn.commit()
        finally:
            conn.close()

    def start(self) -> Dict[str, Any]:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return {"started": False, "already_running": True, "status": self.status}
            if not self.instance_guard.acquire():
                return {"started": False, "duplicate_prevented": True, "status": "DUPLICATE_BLOCKED"}

            self._stop_event.clear()
            self._pause_event.clear()
            self.status = "RUNNING"
            self.heartbeat_at = _utc_now()
            self._persist_state()
            self._thread = threading.Thread(target=self._run_loop, name="FixMateMonitorAgent", daemon=True)
            self._thread.start()
            return {"started": True, "status": self.status, "pid": os.getpid()}

    def pause(self) -> Dict[str, Any]:
        with self._lock:
            if self.status == "STOPPED":
                return {"paused": False, "status": self.status}
            self._pause_event.set()
            self.status = "PAUSED"
            self._persist_state()
            return {"paused": True, "status": self.status}

    def resume(self) -> Dict[str, Any]:
        with self._lock:
            if self.status == "STOPPED":
                return self.start()
            self._pause_event.clear()
            self.status = "RUNNING"
            self.heartbeat_at = _utc_now()
            self._persist_state()
            return {"resumed": True, "status": self.status}

    def stop(self) -> Dict[str, Any]:
        with self._lock:
            self._stop_event.set()
            self._pause_event.clear()
            t = self._thread
        if t is not None and t.is_alive():
            t.join(timeout=5.0)
        with self._lock:
            self._thread = None
            self.status = "STOPPED"
            self.instance_guard.release()
            self._persist_state()
            return {"stopped": True, "status": self.status}

    def run_scan(self, full: bool = False) -> Dict[str, Any]:
        """Execute one error-isolated monitoring sweep across all collectors."""
        t0 = time.monotonic()
        collected: Dict[str, Any] = {}
        collector_errors: Dict[str, str] = {}

        for name, fn in self._collectors.items():
            try:
                collected[name] = fn()
            except Exception as exc:
                collector_errors[name] = str(exc)[:300]
                collected[name] = {"available": False, "error": str(exc)[:200]}

        if collector_errors:
            self.error_count += len(collector_errors)
            self.last_error = "; ".join(f"{k}: {v}" for k, v in collector_errors.items())
            if self.status == "RUNNING":
                self.status = "RECOVERING"
        elif self.status == "RECOVERING":
            self.status = "RUNNING"

        anomalies = evaluate_anomalies(
            system=collected.get("system", {}),
            network=collected.get("network", {}),
            windows=collected.get("windows", {}),
            security=collected.get("security", {}),
        )

        recorded_events = []
        for anom in anomalies:
            ev_res = self.events.record_event(
                source=anom["source"],
                component=anom["component"],
                category=anom["category"],
                severity=anom["severity"],
                title=anom["title"],
                description=anom["description"],
                dedup_key=anom["dedup_key"],
                evidence=anom["evidence"],
            )
            recorded_events.append(ev_res)
            if ev_res["should_notify"] and anom["severity"] in ("WARNING", "HIGH", "CRITICAL", "SECURITY"):
                self.notifier.notify_incident(
                    title=anom["title"],
                    severity=anom["severity"],
                    short_explanation=anom["description"],
                    action_required="Open FIXMATE to review",
                    event_uid=ev_res["event"]["event_uid"],
                )

        duration_ms = round((time.monotonic() - t0) * 1000.0, 1)
        now = _utc_now()
        self.last_scan_at = now
        self.heartbeat_at = now
        self.latest_metrics = {
            "system": collected.get("system", {}),
            "network": collected.get("network", {}),
            "windows": collected.get("windows", {}),
            "security": collected.get("security", {}),
            "collector_errors": collector_errors,
            "scan_duration_ms": duration_ms,
            "full_scan": full,
            "scanned_at": now,
        }
        self._persist_state()
        return {
            "metrics": self.latest_metrics,
            "anomalies_detected": len(anomalies),
            "events": recorded_events,
            "collector_errors": collector_errors,
        }

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            self.heartbeat_at = _utc_now()
            if not self._pause_event.is_set():
                try:
                    self.run_scan(full=False)
                except Exception as exc:
                    self.error_count += 1
                    self.last_error = str(exc)[:300]
                    self.status = "RECOVERING"
                    self._persist_state()
            else:
                self._persist_state()
            self._stop_event.wait(timeout=self.scan_interval_sec)

    def get_status(self) -> Dict[str, Any]:
        recent_events = self.events.list_events(limit=15)
        active_incidents = sum(1 for e in recent_events if e.get("detection_status") != "RESOLVED")
        return {
            "status": self.status,
            "pid": os.getpid(),
            "heartbeat_at": self.heartbeat_at,
            "last_scan_at": self.last_scan_at,
            "scan_interval_sec": self.scan_interval_sec,
            "error_count": self.error_count,
            "last_error": self.last_error,
            "active_incidents": active_incidents,
            "metrics": self.latest_metrics,
            "recent_events": recent_events[:10],
        }


if __name__ == "__main__":
    agent = BackgroundMonitoringAgent()
    res = agent.start()
    print("FIXMATE Background Monitoring Agent:", res)
    try:
        while True:
            time.sleep(5)
    except KeyboardInterrupt:
        agent.stop()

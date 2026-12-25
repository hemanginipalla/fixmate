"""
Central Event Correlation, Alert Deduplication & Cooldown Manager.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from monitoring.migrations import get_monitor_conn, run_monitor_migrations


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class EventManager:
    def __init__(self, db_path: Optional[Path | str] = None, default_cooldown_sec: int = 300) -> None:
        self.db_path = db_path
        self.default_cooldown_sec = max(10, int(default_cooldown_sec))
        run_monitor_migrations(self.db_path)

    def record_event(
        self,
        *,
        source: str,
        component: str,
        category: str,
        severity: str,
        title: str,
        description: str,
        dedup_key: str,
        evidence: Optional[Dict[str, Any]] = None,
        cooldown_sec: Optional[int] = None,
        correlation_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Record an event with deduplication and cooldown enforcement.
        Returns {'event': dict, 'deduplicated': bool, 'should_notify': bool}.
        """
        now = _utc_now()
        now_iso = now.isoformat()
        cd = self.default_cooldown_sec if cooldown_sec is None else max(0, int(cooldown_sec))
        sev = (severity or "INFO").strip().upper()

        conn = get_monitor_conn(self.db_path)
        try:
            existing = conn.execute(
                "SELECT * FROM monitor_events WHERE dedup_key = ? AND detection_status != 'RESOLVED' ORDER BY id DESC LIMIT 1",
                (dedup_key,),
            ).fetchone()

            if existing:
                # Deduplicate continuing incident
                last_notif = existing["notified_at"] or ""
                should_notify = False
                if not last_notif:
                    should_notify = True
                else:
                    try:
                        prev_dt = datetime.fromisoformat(last_notif)
                        if prev_dt.tzinfo is None:
                            prev_dt = prev_dt.replace(tzinfo=timezone.utc)
                        should_notify = (now - prev_dt) >= timedelta(seconds=cd)
                    except Exception:
                        should_notify = False

                conn.execute(
                    """
                    UPDATE monitor_events
                    SET occurrence_count = occurrence_count + 1,
                        last_seen_at = ?,
                        evidence_json = ?,
                        notified_at = CASE WHEN ? = 1 THEN ? ELSE notified_at END
                    WHERE id = ?
                    """,
                    (now_iso, json.dumps(evidence or {}, default=str), 1 if should_notify else 0, now_iso, existing["id"]),
                )
                conn.commit()
                updated = dict(conn.execute("SELECT * FROM monitor_events WHERE id = ?", (existing["id"],)).fetchone())
                updated["evidence"] = json.loads(updated.pop("evidence_json") or "{}")
                return {"event": updated, "deduplicated": True, "should_notify": should_notify}

            event_uid = f"EVT-{uuid.uuid4().hex[:10].upper()}"
            corr_id = correlation_id or f"CORR-{uuid.uuid4().hex[:8].upper()}"
            cur = conn.execute(
                """
                INSERT INTO monitor_events
                (event_uid, correlation_id, dedup_key, timestamp, source, component, category,
                 severity, title, description, evidence_json, detection_status,
                 investigation_status, occurrence_count, last_seen_at, notified_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'DETECTED', 'PENDING', 1, ?, ?)
                """,
                (
                    event_uid, corr_id, dedup_key, now_iso, source, component, category.upper(),
                    sev, title[:200], description[:1000], json.dumps(evidence or {}, default=str),
                    now_iso, now_iso,
                ),
            )
            eid = int(cur.lastrowid or 0)
            conn.commit()
            created = dict(conn.execute("SELECT * FROM monitor_events WHERE id = ?", (eid,)).fetchone())
            created["evidence"] = json.loads(created.pop("evidence_json") or "{}")
            return {"event": created, "deduplicated": False, "should_notify": True}
        finally:
            conn.close()

    def list_events(self, severity: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
        conn = get_monitor_conn(self.db_path)
        try:
            if severity:
                rows = conn.execute(
                    "SELECT * FROM monitor_events WHERE severity = ? ORDER BY id DESC LIMIT ?",
                    (severity.upper(), max(1, min(int(limit), 300))),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM monitor_events ORDER BY id DESC LIMIT ?",
                    (max(1, min(int(limit), 300)),),
                ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["evidence"] = json.loads(d.pop("evidence_json") or "{}")
                out.append(d)
            return out
        finally:
            conn.close()

    def mark_investigated(self, event_uid: str, status: str = "INVESTIGATED") -> bool:
        conn = get_monitor_conn(self.db_path)
        try:
            cur = conn.execute(
                "UPDATE monitor_events SET investigation_status = ? WHERE event_uid = ?",
                (status.upper(), event_uid),
            )
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()

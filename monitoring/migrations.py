"""
Idempotent SQLite migrations for FIXMATE Background Monitoring, Events,
Incident Reports, and Secure Gmail Delivery Tracking.
Preserves all existing FIXMATE tables untouched.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from db import DB_PATH


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def get_monitor_conn(db_path: Optional[Path | str] = None) -> sqlite3.Connection:
    target = Path(db_path) if db_path is not None else DB_PATH
    conn = sqlite3.connect(str(target))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


MONITOR_MIGRATIONS_SQL = """
CREATE TABLE IF NOT EXISTS monitor_agent_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    status TEXT NOT NULL DEFAULT 'STOPPED',
    pid INTEGER DEFAULT 0,
    heartbeat_at TEXT DEFAULT '',
    last_scan_at TEXT DEFAULT '',
    scan_interval_sec INTEGER NOT NULL DEFAULT 30,
    startup_consent_enabled INTEGER NOT NULL DEFAULT 0,
    error_count INTEGER NOT NULL DEFAULT 0,
    last_error TEXT DEFAULT '',
    latest_metrics_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS monitor_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_uid TEXT NOT NULL UNIQUE,
    correlation_id TEXT NOT NULL,
    dedup_key TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    source TEXT NOT NULL,
    component TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    evidence_json TEXT NOT NULL DEFAULT '{}',
    detection_status TEXT NOT NULL DEFAULT 'DETECTED',
    investigation_status TEXT NOT NULL DEFAULT 'PENDING',
    occurrence_count INTEGER NOT NULL DEFAULT 1,
    last_seen_at TEXT NOT NULL,
    notified_at TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS monitor_incident_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_uid TEXT NOT NULL UNIQUE,
    event_uid TEXT DEFAULT '',
    computer_id TEXT NOT NULL DEFAULT 'FIXMATE-WORKSTATION',
    affected_component TEXT NOT NULL,
    severity TEXT NOT NULL,
    problem_description TEXT NOT NULL,
    report_json TEXT NOT NULL DEFAULT '{}',
    encrypted_attachment_path TEXT DEFAULT '',
    encryption_algorithm TEXT NOT NULL DEFAULT 'AES-256-GCM',
    key_fingerprint_sha256 TEXT DEFAULT '',
    approval_status TEXT NOT NULL DEFAULT 'PENDING',
    repair_status TEXT NOT NULL DEFAULT 'NOT_STARTED',
    verification_status TEXT NOT NULL DEFAULT 'PENDING',
    incident_status TEXT NOT NULL DEFAULT 'OPEN',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS gmail_reporting_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    enabled INTEGER NOT NULL DEFAULT 0,
    oauth_connected INTEGER NOT NULL DEFAULT 0,
    connected_email TEXT DEFAULT '',
    recipients_json TEXT NOT NULL DEFAULT '[]',
    auto_send_critical INTEGER NOT NULL DEFAULT 0,
    auto_send_high INTEGER NOT NULL DEFAULT 0,
    digest_medium INTEGER NOT NULL DEFAULT 0,
    require_manual_approval INTEGER NOT NULL DEFAULT 1,
    encrypt_attachments INTEGER NOT NULL DEFAULT 1,
    computer_identifier TEXT NOT NULL DEFAULT 'FIXMATE-WORKSTATION',
    retention_days INTEGER NOT NULL DEFAULT 30,
    notifications_enabled INTEGER NOT NULL DEFAULT 1,
    cooldown_seconds INTEGER NOT NULL DEFAULT 300,
    max_emails_per_hour INTEGER NOT NULL DEFAULT 10,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS gmail_delivery_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_uid TEXT NOT NULL,
    recipient TEXT NOT NULL,
    subject TEXT NOT NULL,
    attachment_name TEXT DEFAULT '',
    encrypted INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'PENDING',
    attempts INTEGER NOT NULL DEFAULT 0,
    gmail_message_id TEXT DEFAULT '',
    error_message TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    sent_at TEXT DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_mon_events_dedup ON monitor_events (dedup_key, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_mon_events_ts ON monitor_events (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_mon_reports_ts ON monitor_incident_reports (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_gmail_deliv_inc ON gmail_delivery_history (incident_uid, recipient, status);
"""


def run_monitor_migrations(db_path: Optional[Path | str] = None) -> None:
    conn = get_monitor_conn(db_path)
    try:
        conn.executescript(MONITOR_MIGRATIONS_SQL)
        now = _utc_now()
        if not conn.execute("SELECT id FROM monitor_agent_state WHERE id = 1").fetchone():
            conn.execute(
                "INSERT INTO monitor_agent_state (id, status, updated_at) VALUES (1, 'STOPPED', ?)",
                (now,),
            )
        if not conn.execute("SELECT id FROM gmail_reporting_settings WHERE id = 1").fetchone():
            conn.execute(
                "INSERT INTO gmail_reporting_settings (id, updated_at) VALUES (1, ?)",
                (now,),
            )
        conn.commit()
    finally:
        conn.close()

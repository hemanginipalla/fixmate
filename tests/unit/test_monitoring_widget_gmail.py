"""
Phase 12 Automated Test Suite (All 21 Requirements) for FIXMATE:
Background Monitoring Agent, Desktop Widget, Windows Notifications,
Redacted Incident Reports, AES-256-GCM Encryption, and Gmail OAuth 2.0 Reporting.

Uses isolated SQLite DBs and mocked external services (zero dependency on real Gmail account).
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from flask import Flask

from monitor_api import create_monitor_reporting_blueprint
from monitoring.agent import BackgroundMonitoringAgent, SingleInstanceGuard
from monitoring.events import EventManager
from monitoring.migrations import get_monitor_conn
from monitoring.notifications import WindowsNotificationDispatcher
from reporting.encryption import decrypt_incident_attachment, encrypt_incident_attachment
from reporting.gmail_service import DPAPITokenStore, GmailReportingService
from reporting.incident_report import IncidentReportManager
from vision_core.security.csrf_guard import generate_csrf_token
from widget.fixmate_widget import WidgetDataClient, format_widget_snapshot


def _mock_resp(status_code: int, payload: dict):
    return SimpleNamespace(status_code=status_code, json=lambda: payload, text=json.dumps(payload))


# Tests 1, 2, 3, 4, 21: Agent startup, shutdown, restart, pause/resume & UI-independent operation
def test_1_to_4_and_21_agent_lifecycle_and_ui_independence(tmp_path):
    db = tmp_path / "mon.db"
    lock = tmp_path / "agent.lock"
    notifier = WindowsNotificationDispatcher(enabled=True, sender_fn=lambda t, b: True)
    collectors = {
        "system": lambda: {"available": True, "cpu_percent": 32.0, "memory_percent": 55.0, "disk_percent": 60.0},
        "network": lambda: {"online": True, "dns_ok": True, "latency_ms": 12.0},
        "windows": lambda: {"available": True, "stopped_services": []},
        "security": lambda: {"defender_realtime_enabled": True},
    }
    agent = BackgroundMonitoringAgent(db_path=db, lock_path=lock, scan_interval_sec=1.0, notifier=notifier, collectors_override=collectors)

    # 1. Startup
    r_start = agent.start()
    assert r_start["started"] is True
    assert agent.status == "RUNNING"

    # 4. Pause & Resume
    assert agent.pause()["status"] == "PAUSED"
    assert agent.resume()["status"] == "RUNNING"

    # 21. Closing/destroying widget client does NOT stop background monitoring
    client = WidgetDataClient(fetcher=lambda url: agent.get_status())
    snap = format_widget_snapshot(client.fetch_status())
    assert snap["monitor_status"] == "RUNNING"
    del client
    assert agent.status == "RUNNING"

    # 2. Shutdown
    assert agent.stop()["status"] == "STOPPED"
    assert not lock.exists()

    # 3. Restart
    assert agent.start()["started"] is True
    assert agent.status == "RUNNING"
    agent.stop()


# Test 5: Duplicate agent prevention
def test_5_duplicate_agent_prevention(tmp_path):
    lock = tmp_path / "dup.lock"
    # Simulate another live process PID (current process is alive, use fake different PID check by subclassing or writing current pid)
    g1 = SingleInstanceGuard(lock)
    assert g1.acquire() is True
    # Write a different live PID (e.g. parent PID) to simulate another running instance
    ppid = os.getppid()
    if ppid and ppid != os.getpid():
        lock.write_text(str(ppid), encoding="ascii")
        g2 = SingleInstanceGuard(lock)
        assert g2.acquire() is False
    g1.release()


# Test 6: Monitoring collector failure isolation & recovery
def test_6_collector_failure_isolation_and_recovery(tmp_path):
    db = tmp_path / "fail.db"
    failing = {"boom": True}

    def flaky_sys():
        if failing["boom"]:
            raise RuntimeError("Simulated sensor timeout")
        return {"available": True, "cpu_percent": 25.0, "memory_percent": 40.0, "disk_percent": 50.0}

    agent = BackgroundMonitoringAgent(
        db_path=db,
        lock_path=tmp_path / "f.lock",
        notifier=WindowsNotificationDispatcher(enabled=False),
        collectors_override={
            "system": flaky_sys,
            "network": lambda: {"online": True, "dns_ok": True},
            "windows": lambda: {"available": True, "stopped_services": []},
            "security": lambda: {"defender_realtime_enabled": True},
        },
    )
    agent.status = "RUNNING"
    res1 = agent.run_scan()
    assert "system" in res1["collector_errors"]
    assert agent.status == "RECOVERING"

    # Recovers cleanly on next successful scan
    failing["boom"] = False
    res2 = agent.run_scan()
    assert res2["collector_errors"] == {}
    assert agent.status == "RUNNING"


# Tests 7, 8, 9, 10: Event deduplication, alert cooldown, widget updates & Windows notifications
def test_7_to_10_dedup_cooldown_widget_and_notifications(tmp_path):
    db = tmp_path / "evt.db"
    em = EventManager(db_path=db, default_cooldown_sec=300)

    # First occurrence -> notifies
    r1 = em.record_event(
        source="system_collector", component="CPU", category="PERFORMANCE",
        severity="WARNING", title="High CPU", description="CPU at 94%", dedup_key="cpu:94",
    )
    assert r1["deduplicated"] is False
    assert r1["should_notify"] is True

    # Immediate duplicate within cooldown -> deduplicated, NO notification flood
    r2 = em.record_event(
        source="system_collector", component="CPU", category="PERFORMANCE",
        severity="WARNING", title="High CPU", description="CPU at 95%", dedup_key="cpu:94",
    )
    assert r2["deduplicated"] is True
    assert r2["should_notify"] is False
    assert r2["event"]["occurrence_count"] == 2

    # Cooldown expired -> notifies again
    conn = get_monitor_conn(db)
    try:
        old = (datetime.now(timezone.utc) - timedelta(seconds=600)).isoformat()
        conn.execute("UPDATE monitor_events SET notified_at = ? WHERE id = ?", (old, r1["event"]["id"]))
        conn.commit()
    finally:
        conn.close()
    r3 = em.record_event(
        source="system_collector", component="CPU", category="PERFORMANCE",
        severity="WARNING", title="High CPU", description="CPU still 95%", dedup_key="cpu:94",
    )
    assert r3["should_notify"] is True

    # 10. Windows notification delivery
    sent = []
    notifier = WindowsNotificationDispatcher(enabled=True, sender_fn=lambda t, b: (sent.append((t, b)) or True))
    nres = notifier.notify_incident(title="High CPU", severity="WARNING", short_explanation="Sustained 95% CPU")
    assert nres["delivered"] is True
    assert len(sent) == 1

    # 9. Widget data formatting
    snap = format_widget_snapshot(
        {
            "status": "RUNNING",
            "last_scan_at": "2026-12-18T19:00:00+00:00",
            "active_incidents": 1,
            "metrics": {
                "system": {"cpu_percent": 32.0, "memory_percent": 68.0, "disk_percent": 74.0},
                "network": {"online": True},
                "security": {"defender_realtime_enabled": True},
            },
            "recent_events": [r3["event"]],
        }
    )
    assert snap["cpu_text"] == "32%"
    assert snap["ram_text"] == "68%"
    assert snap["disk_text"] == "74%"
    assert snap["net_text"] == "Online"


# Tests 13, 14, 15, 19: Report generation (JSON & PDF), redaction, AES-256-GCM encrypt/decrypt & wrong key
def test_13_to_15_and_19_report_redaction_and_aes256gcm(tmp_path):
    mgr = IncidentReportManager(db_path=tmp_path / "rep.db", archive_dir=tmp_path / "arch")

    # 13 & 19. JSON report with sensitive secrets & user paths -> redacted
    rep = mgr.create_incident_report(
        affected_component="Network",
        severity="HIGH",
        problem_description="Failed auth using password=SuperSecret123! and api_key=AKIAIOSFODNN7EXAMPLE in C:\\Users\\adith\\secret.txt",
        diagnostic_evidence={"bearer": "Bearer eyJhbGciOiJIUzI1NiJ9.abc.def", "cookie": "sessionid=xyz999"},
        report_format="JSON",
    )
    preview_str = json.dumps(rep["report_preview"])
    assert "SuperSecret123!" not in preview_str
    assert "AKIAIOSFODNN7EXAMPLE" not in preview_str
    assert "C:\\Users\\adith\\" not in preview_str
    assert "[REDACTED" in preview_str

    # 14. AES-256-GCM decryption succeeds with separate-channel key
    enc_bytes = Path(rep["encrypted_attachment_path"]).read_bytes()
    assert b"Failed auth" not in enc_bytes
    dec_bytes = decrypt_incident_attachment(enc_bytes, rep["decryption_key_b64_separate_channel_only"])
    dec_obj = json.loads(dec_bytes.decode("utf-8"))
    assert dec_obj["incident_id"] == rep["incident_uid"]

    # 15. Incorrect decryption key MUST fail
    _, wrong_key, _ = encrypt_incident_attachment(incident_uid="OTHER", report_format="JSON", plaintext_bytes=b"x")
    with pytest.raises(PermissionError):
        decrypt_incident_attachment(enc_bytes, wrong_key)

    # 13. PDF report generation + decryption produces valid %PDF-
    rep_pdf = mgr.create_incident_report(
        affected_component="Bluetooth",
        severity="MEDIUM",
        problem_description="Bluetooth adapter disabled",
        report_format="PDF",
    )
    pdf_bytes = decrypt_incident_attachment(
        Path(rep_pdf["encrypted_attachment_path"]).read_bytes(),
        rep_pdf["decryption_key_b64_separate_channel_only"],
    )
    assert pdf_bytes.startswith(b"%PDF-")


# Tests 11, 12, 16, 17, 18: Gmail OAuth success/failure, expired token, delivery failure, retry limit, duplicate prevention
def test_11_12_16_17_18_gmail_oauth_retries_and_dedup(tmp_path):
    db = tmp_path / "gmail.db"
    tok_store = DPAPITokenStore(token_path=tmp_path / "tok.dpapi")
    att = tmp_path / "INC-TEST1.fxinc.enc.json"
    att.write_text('{"algorithm":"AES-256-GCM"}', encoding="utf-8")

    # 11. OAuth failure
    svc_fail_auth = GmailReportingService(
        db_path=db, token_store=tok_store, http_post=lambda *a, **kw: _mock_resp(400, {"error": "invalid_grant"})
    )
    assert svc_fail_auth.complete_oauth_exchange(code="bad", client_id="cid", client_secret="cs", redirect_uri="http://localhost")["connected"] is False

    # 11. OAuth success
    call_log = {"send_calls": 0, "fail_send": False}

    def fake_post(url, **kw):
        if "oauth2.googleapis.com/token" in url:
            if kw.get("data", {}).get("grant_type") == "refresh_token":
                return _mock_resp(401, {"error": "invalid_grant"})
            return _mock_resp(200, {"access_token": "tok_live_123", "refresh_token": "ref_123", "expires_in": 3600})
        if "gmail.googleapis.com" in url:
            call_log["send_calls"] += 1
            if call_log["fail_send"]:
                return _mock_resp(503, {"error": "service unavailable"})
            return _mock_resp(200, {"id": "gmail-msg-001"})
        return _mock_resp(200, {})

    svc = GmailReportingService(db_path=db, token_store=tok_store, http_post=fake_post, max_retries=3)
    assert svc.complete_oauth_exchange(code="ok", client_id="cid", client_secret="cs", redirect_uri="http://localhost", connected_email="ops@test.local")["connected"] is True

    # 16 & 17. Email delivery failure respects retry limit (3 attempts)
    call_log["fail_send"] = True
    r_fail = svc.send_encrypted_incident_email(
        incident_uid="INC-RETRY1", recipient="sec@test.local", severity="CRITICAL",
        summary="Test failure", encrypted_attachment_path=att, manual_approved=True,
    )
    assert r_fail["sent"] is False
    assert r_fail["attempts"] == 3

    # Success send + 18. Duplicate email prevention
    call_log["fail_send"] = False
    r_ok = svc.send_encrypted_incident_email(
        incident_uid="INC-OK1", recipient="sec@test.local", severity="CRITICAL",
        summary="Test ok", encrypted_attachment_path=att, manual_approved=True,
    )
    assert r_ok["sent"] is True
    assert r_ok["decryption_key_included_in_email"] is False

    r_dup = svc.send_encrypted_incident_email(
        incident_uid="INC-OK1", recipient="sec@test.local", severity="CRITICAL",
        summary="Test dup", encrypted_attachment_path=att, manual_approved=True,
    )
    assert r_dup["sent"] is False
    assert r_dup["duplicate_prevented"] is True

    # 12. Expired OAuth token handled gracefully
    tok = tok_store.load()
    tok["expires_at"] = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    tok_store.save(tok)
    r_exp = svc.send_encrypted_incident_email(
        incident_uid="INC-EXP1", recipient="sec@test.local", severity="CRITICAL",
        summary="Test exp", encrypted_attachment_path=att, manual_approved=True,
    )
    assert r_exp["sent"] is False
    assert "expired" in r_exp["error"].lower()


# Test 20: Incident-to-repair integration via Flask API
def test_20_incident_to_repair_flask_api(tmp_path):
    db = tmp_path / "api.db"
    app = Flask(__name__)
    app.secret_key = "mon-test-secret"

    @app.route("/csrf")
    def csrf_ep():
        return {"token": generate_csrf_token()}

    app.register_blueprint(create_monitor_reporting_blueprint(db_path=db))
    client = app.test_client()
    csrf = client.get("/csrf").get_json()["token"]
    h = {"X-CSRF-Token": csrf}

    r_inc = client.post(
        "/api/monitor/incidents/generate",
        headers=h,
        json={"affected_component": "Bluetooth", "severity": "HIGH", "problem_description": "BT adapter disabled"},
    )
    assert r_inc.status_code == 201
    uid = r_inc.get_json()["incident_uid"]

    r_rep = client.post(
        f"/api/monitor/incidents/{uid}/repair-status",
        headers=h,
        json={"approval_status": "APPROVED", "repair_status": "COMPLETED", "verification_status": "VERIFIED", "incident_status": "RESOLVED"},
    )
    assert r_rep.status_code == 200
    incidents = client.get("/api/monitor/incidents").get_json()["incidents"]
    assert incidents[0]["incident_status"] == "RESOLVED"

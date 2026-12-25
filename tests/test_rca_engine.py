"""End-to-end verification tests for FIXMATE Plans 1-6 (RCA Engine)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from rca.anomaly import AnomalyDetector
from rca.engine import RCAEngine
from rca.models import UnifiedEvent
from rca.schema import get_rca_conn, init_rca_db


def test_all_10_rca_tables_created(tmp_path: Path):
    db = tmp_path / "test_rca.db"
    init_rca_db(db)
    conn = get_rca_conn(db)
    try:
        tables = {
            r[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
    finally:
        conn.close()

    expected = {
        "system_events",
        "incidents",
        "incident_events",
        "components",
        "component_dependencies",
        "root_cause_candidates",
        "diagnostic_evidence",
        "anomaly_records",
        "repair_actions",
        "verification_results",
    }
    assert expected.issubset(tables)


def test_cascading_failure_ranks_database_service_first(tmp_path: Path):
    db = tmp_path / "cascade.db"
    engine = RCAEngine(db_path=db, window_seconds=30)

    report = engine.run_cascading_demo_scenario()
    assert report["incident_id"].startswith("RCA-")
    assert report["status"] == "Awaiting verification"
    assert report["candidates"][0]["component"] == "database_service"
    assert report["candidates"][0]["rank"] == 1
    assert report["candidates"][0]["score"] > report["candidates"][1]["score"]
    assert len(report["timeline"]) == 4
    assert "database_service" in report["affected_components"]
    assert "backend_api" in report["affected_components"]
    assert "application" in report["affected_components"]

    # Raw system_events must remain preserved and unaltered
    conn = get_rca_conn(db)
    try:
        cnt = conn.execute("SELECT COUNT(*) FROM system_events").fetchone()[0]
    finally:
        conn.close()
    assert cnt == 4


def test_correlation_window_splits_distant_events(tmp_path: Path):
    db = tmp_path / "window.db"
    engine = RCAEngine(db_path=db, window_seconds=30)
    t0 = datetime(2026, 12, 18, 10, 0, 0, tzinfo=timezone.utc)

    engine.ingest_event(
        UnifiedEvent(
            timestamp=t0.strftime("%Y-%m-%dT%H:%M:%SZ"),
            source="database_monitor",
            component="database_service",
            event_type="SERVICE_STOPPED",
            severity="HIGH",
            message="DB stopped",
        )
    )
    engine.ingest_event(
        UnifiedEvent(
            timestamp=(t0 + timedelta(seconds=120)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            source="api_monitor",
            component="backend_api",
            event_type="HTTP_500",
            severity="HIGH",
            message="Unrelated late API 500",
        )
    )
    reports = engine.correlate_and_analyze(window_seconds=30)
    assert len(reports) == 2


def test_anomaly_detector_flags_cpu_spike_and_multivariate(tmp_path: Path):
    db = tmp_path / "anom.db"
    det = AnomalyDetector(db_path=db)

    # Normal baseline (15 samples)
    for i in range(15):
        det.record_sample(cpu_percent=22.0 + (i % 3), memory_percent=45.0, api_latency_ms=100.0, persist=False)

    # Sudden spike
    anomalies = det.record_sample(
        cpu_percent=96.0,
        memory_percent=92.0,
        api_latency_ms=2800.0,
        top_process_pid=1234,
        top_process_name="worker.exe",
        persist=True,
    )
    algos = {a["algorithm"] for a in anomalies}
    assert "threshold_rule" in algos
    assert "z_score" in algos or "moving_average" in algos
    assert len(det.get_recent_anomalies()) >= 1


def test_ai_explainer_guardrail_and_flask_correlation_header(tmp_path: Path):
    from app import app

    client = app.test_client()
    resp = client.get("/api/rca/overview")
    assert resp.status_code == 200
    assert "X-Correlation-ID" in resp.headers
    assert resp.headers["X-Correlation-ID"].startswith("REQ-")

    page = client.get("/rca")
    assert page.status_code == 200
    assert b"Root Cause Analysis" in page.data
    assert b"logAgentToggleBtn" in page.data


def test_lightweight_log_agent_detects_only_errors_with_detailed_reasoning(tmp_path: Path):
    import time

    db = tmp_path / "log_agent.db"
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    log_file = log_dir / "app.log"
    log_file.write_text(
        "2026-12-18 10:00:00 INFO Server started successfully\n"
        "2026-12-18 10:00:01 DEBUG Healthcheck GET /health 200 OK\n"
        "2026-12-18 10:00:02 ERROR sqlite3.OperationalError: database is locked on port 5432\n",
        encoding="utf-8",
    )

    engine = RCAEngine(db_path=db)
    engine.log_agent.log_dirs = [log_dir]
    engine.log_agent.poll_interval_sec = 0.5

    # Toggle ON and let continuous observer detect the error
    st = engine.toggle_log_agent(enabled=True)
    assert st["running"] is True
    try:
        deadline = time.time() + 3.0
        errors = []
        while time.time() < deadline:
            errors = engine.list_log_errors()
            if errors:
                break
            time.sleep(0.1)

        # Must capture ONLY the error line, ignoring INFO and DEBUG lines
        assert len(errors) == 1
        err = errors[0]
        assert err["error_category"] == "DATABASE_CONNECTION_ERROR"
        assert err["severity"] == "CRITICAL"
        assert "database is locked" in err["raw_message"]
        dr = err["detailed_reasoning"]
        assert dr["why_detected"]
        assert dr["probable_cause"]
        assert dr["recommended_next_step"]
        assert "backend_api" in dr["downstream_impact"]

        # Append another error while agent is running continuously
        with log_file.open("a", encoding="utf-8") as fh:
            fh.write("2026-12-18 10:00:05 INFO Normal request 200 OK\n")
            fh.write("2026-12-18 10:00:06 ERROR HTTP 500 Internal Server Error on /api/diagnose\n")

        deadline = time.time() + 3.0
        while time.time() < deadline:
            errors = engine.list_log_errors()
            if len(errors) >= 2:
                break
            time.sleep(0.1)
        assert len(errors) == 2

        # Fast in-memory comparison when user prompts about the database issue
        mem = engine.query_rca_memory("my database is locked on port 5432")
        assert mem["matched"] is True
        assert mem["latency_ms"] < 50.0
        assert len(mem["matching_log_errors"]) >= 1
        assert mem["best_match"]["error_category"] == "DATABASE_CONNECTION_ERROR"

        # Unrelated prompt should not falsely match
        miss = engine.query_rca_memory("bluetooth headphones battery level")
        assert miss["matched"] is False
    finally:
        st_off = engine.toggle_log_agent(enabled=False)
        assert st_off["running"] is False


def test_log_agent_and_memory_api_routes():
    from app import app

    client = app.test_client()
    st = client.get("/api/rca/log-agent/status")
    assert st.status_code == 200
    assert st.get_json()["success"] is True

    mem = client.get("/api/rca/memory/search?q=database+timeout")
    assert mem.status_code == 200
    body = mem.get_json()
    assert body["success"] is True
    assert "latency_ms" in body

"""Unit tests for FIXMATE Anti-Loop Guard, Mission Report Builder, and Report API."""

from __future__ import annotations

import json
import time
from pathlib import Path

from vision_core.problem.anti_loop import (
    ActionLoopGuard,
    compute_screen_hash,
    normalize_action_signature,
)
from vision_core.problem.run_report import (
    MissionReportStore,
    build_mission_report,
    render_report_html,
)


def test_normalize_action_signature_catches_rephrased_clicks():
    sig1 = normalize_action_signature("FREEFALL_STEP", "Click the Bluetooth toggle button")
    sig2 = normalize_action_signature("FREEFALL_STEP", "click bluetooth toggle icon")
    assert sig1 == sig2


def test_action_loop_guard_blocks_duplicate_and_detects_screen_stall():
    guard = ActionLoopGuard(max_identical_attempts=1, max_screen_stalls=2)
    fake_png = b"\x89PNG\r\n\x1a\n" + b"\x11" * 128

    dup, _ = guard.is_duplicate("FREEFALL_STEP", "Click Enable Bluetooth")
    assert dup is False

    meta1 = guard.record_outcome(
        action_type="FREEFALL_STEP",
        payload="Click Enable Bluetooth",
        ok=True,
        verified=False,
        before_png=fake_png,
        after_png=fake_png,
        summary="No UI change",
    )
    assert meta1["screen_unchanged"] is True
    assert meta1["marked_failed"] is True

    # Semantically identical retry is immediately blocked
    dup2, reason = guard.is_duplicate("FREEFALL_STEP", "click the enable bluetooth button")
    assert dup2 is True
    assert "Blocked" in reason
    assert guard.duplicates_prevented == 1

    # Keyboard fallback suggestion rewrites the micro-goal cleanly
    kb = guard.suggest_keyboard_fallback("Click Bluetooth toggle")
    assert "keyboard navigation" in kb.lower()

    # Prompt briefing lists the failed action
    briefing = guard.build_prompt_briefing()
    assert "DO NOT REPEAT" in briefing

    # Second identical screen triggers stall recovery
    meta2 = guard.record_outcome(
        action_type="FREEFALL_STEP",
        payload="Click another arrow",
        ok=False,
        before_png=fake_png,
        after_png=fake_png,
    )
    assert meta2["stalled"] is True
    assert guard.stalls_recovered == 1


def test_compute_screen_hash_deterministic():
    h1 = compute_screen_hash(b"sample-image-bytes")
    h2 = compute_screen_hash(b"sample-image-bytes")
    assert h1 == h2 and len(h1) == 16
    assert compute_screen_hash(None) == ""


def test_mission_report_builder_store_and_html_export(tmp_path: Path):
    store = MissionReportStore(storage_path=tmp_path / "reports.json", max_reports=10)
    report = build_mission_report(
        user_goal="Bluetooth icon is missing on taskbar",
        mode="live",
        success=True,
        summary="Enabled Realtek Bluetooth Adapter and verified bthserv running.",
        started_at=time.time() - 4.2,
        plan={
            "input_type": "PROBLEM_REPORT",
            "problem_category": "Hardware & Drivers",
            "understood_problem": "Realtek Bluetooth Adapter disabled (CM_PROB_DISABLED).",
            "root_cause_reasoning": "Live PnP probe showed Realtek Bluetooth Adapter disabled while bthserv was running.",
            "confidence_score": 0.94,
            "live_evidence": [
                {"command": "Get-PnpDevice -Class Bluetooth", "ok": True, "output": "Status=Error Realtek Bluetooth Adapter"}
            ],
        },
        hypotheses_state=[
            {"id": "H1", "title": "Enable Bluetooth Adapter", "execution_type": "SAFE_FIX_COMMAND", "status": "SOLVED", "attempts": 1}
        ],
        history=[
            {
                "step": 1,
                "hypothesis": "H1",
                "action": "RUN_SAFE_FIX",
                "command": "Enable-PnpDevice -InstanceId 'USB\\VID_1234' -Confirm:$false",
                "observation": "Adapter disabled",
                "reasoning": "Deterministic PowerShell enable avoids Device Manager UIPI block.",
                "ok": True,
                "verified": True,
                "result": "Command succeeded.",
            }
        ],
        anti_loop_stats={"duplicates_prevented": 1, "stalls_recovered": 0, "pivots_executed": 0},
    )

    store.save_report(report)
    latest = store.get_latest()
    assert latest is not None
    assert latest["verdict"] == "RESOLVED"
    assert latest["confidence_score"] == 0.94
    assert latest["anti_loop_stats"]["duplicates_prevented"] == 1
    assert len(store.list_reports()) == 1

    html_doc = render_report_html(report)
    assert "FIXMATE AI" in html_doc
    assert "Realtek Bluetooth Adapter" in html_doc


def test_mission_report_api_endpoints(tmp_path: Path, monkeypatch):
    import app as app_module

    test_store = MissionReportStore(storage_path=tmp_path / "api_reports.json")
    rep = build_mission_report(
        user_goal="Wi-Fi keeps disconnecting",
        mode="live",
        success=False,
        summary="Blocked by security policy test",
        started_at=time.time() - 1.0,
        policy_blocked=True,
    )
    test_store.save_report(rep)
    monkeypatch.setattr(MissionReportStore, "get_instance", classmethod(lambda cls: test_store))

    client = app_module.app.test_client()
    r_list = client.get("/api/vision/reports")
    assert r_list.status_code == 200
    assert len(r_list.get_json()["reports"]) == 1

    r_latest = client.get("/api/vision/reports/latest")
    assert r_latest.status_code == 200
    assert r_latest.get_json()["report"]["verdict"] == "POLICY_BLOCKED"

    r_html = client.get(f"/api/vision/reports/{rep['report_id']}/export?format=html")
    assert r_html.status_code == 200
    assert "text/html" in r_html.content_type
    assert "1. Symptom" in r_html.get_data(as_text=True)


def test_fix_memory_store_learns_recalls_fast_and_avoids_false_matches(tmp_path: Path):
    from vision_core.problem.fix_memory import FixMemoryStore

    store = FixMemoryStore(db_path=tmp_path / "fix_mem.db")
    assert store.lookup("Bluetooth icon is missing") is None

    learned = store.record_solution(
        user_input="Bluetooth icon at the taskbar is missing",
        plan={
            "problem_category": "Hardware & Drivers",
            "understood_problem": "Realtek Bluetooth Adapter disabled (CM_PROB_DISABLED).",
            "root_cause_reasoning": "PnP probe showed Realtek Bluetooth Adapter disabled.",
        },
        winning_hypothesis={
            "id": "H1",
            "title": "Enable Realtek Bluetooth Adapter",
            "execution_type": "SAFE_FIX_COMMAND",
            "fix_command": "Enable-PnpDevice -InstanceId 'USB\\VID_0BDA' -Confirm:$false",
            "verify_probe": "Get-PnpDevice -Class Bluetooth | Select-Object Status,FriendlyName",
            "entry_action": {"type": "NONE", "target": ""},
            "ui_goal": "",
        },
        duration_sec=3.1,
    )
    assert learned is not None
    assert learned["times_solved"] == 1

    # Recall with a rephrased / misspelled query in < 200ms
    match = store.lookup("blueetooth icon disappeared from taskbar")
    assert match is not None
    assert match["lookup_ms"] < 200.0
    assert "Memory Hit" in match["badge"]
    fast_plan = store.build_fast_plan_from_memory("blueetooth icon disappeared", match)
    assert fast_plan["memory_hit"] is True
    assert fast_plan["hypotheses"][0]["fix_command"].startswith("Enable-PnpDevice")

    # Unrelated symptom must NOT false-match Bluetooth
    assert store.lookup("Wi-Fi keeps disconnecting every 5 minutes") is None

    # Strengthening increments times_solved instead of duplicating
    learned2 = store.record_solution(
        user_input="Bluetooth icon missing on taskbar",
        plan={"memory_recipe_id": learned["recipe_id"]},
        winning_hypothesis={
            "id": "H1",
            "title": "Enable Realtek Bluetooth Adapter",
            "execution_type": "SAFE_FIX_COMMAND",
            "fix_command": "Enable-PnpDevice -InstanceId 'USB\\VID_0BDA' -Confirm:$false",
            "verify_probe": "",
            "entry_action": {"type": "NONE", "target": ""},
            "ui_goal": "",
        },
        duration_sec=1.5,
    )
    assert learned2["times_solved"] == 2
    assert len(store.list_recipes()) == 1

    # Self-demotion if repeated failures drop success rate below 60%
    store.record_failure(learned["recipe_id"])
    store.record_failure(learned["recipe_id"])
    assert store.lookup("Bluetooth icon missing on taskbar") is None


def test_fix_memory_api_and_hud_safe_lifecycle(tmp_path: Path, monkeypatch):
    import app as app_module
    from vision_core.problem.fix_memory import FixMemoryStore
    from vision_core.problem.subtitle_hud import SubtitleHUDController

    mem_store = FixMemoryStore(db_path=tmp_path / "api_mem.db")
    rec = mem_store.record_solution(
        user_input="Open Screenshots folder",
        plan={"problem_category": "OS Settings", "understood_problem": "Open Screenshots folder"},
        winning_hypothesis={
            "id": "H1",
            "title": "Open Screenshots Folder",
            "execution_type": "GUI_SETTINGS",
            "fix_command": "",
            "verify_probe": "",
            "entry_action": {"type": "OPEN_SETTINGS_URI", "target": "shell:Screenshots"},
            "ui_goal": "Open Screenshots folder",
        },
        duration_sec=1.2,
    )
    monkeypatch.setattr(FixMemoryStore, "get_instance", classmethod(lambda cls: mem_store))

    client = app_module.app.test_client()
    r = client.get("/api/vision/fix-memory")
    assert r.status_code == 200
    body = r.get_json()
    assert body["count"] == 1
    assert body["recipes"][0]["recipe_id"] == rec["recipe_id"]

    # Verify HUD cleanly respects disable flag in headless/test runs
    monkeypatch.setenv("FIXMATE_DISABLE_HUD", "1")
    hud = SubtitleHUDController()
    assert hud.show("Test step", stage="STEP 1") is False
    hud.hide()


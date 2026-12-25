"""Unit tests for FIXMATE System Intelligence Lab (Crash Forensics, Startup Optimizer, Disk/RAM Treemap)."""

from __future__ import annotations

from pathlib import Path

from system_tools.crash_forensics import (
    _lookup_driver_info,
    _lookup_stop_code,
    scan_minidumps,
)
from system_tools.startup_optimizer import StartupOptimizer, _extract_exe_name, _is_protected
from system_tools.storage_ram_analyzer import (
    analyze_storage_and_ram,
    clean_safe_bucket,
)


def test_crash_forensics_minidump_driver_and_stopcode_detection(tmp_path: Path):
    dmp = tmp_path / "011926-12345-01.dmp"
    # Synthetic MDMP header + embedded UTF-16LE nvlddmkm.sys driver string for parser testing
    dmp.write_bytes(b"MDMP\x93\xa7\x00\x00" + "nvlddmkm.sys".encode("utf-16le") + b"\x00\x00ntoskrnl.exe")

    res = scan_minidumps(minidump_dir=tmp_path)
    assert res["exists"] is True
    assert len(res["dumps"]) == 1
    d0 = res["dumps"][0]
    assert d0["header_valid"] is True
    assert "nvlddmkm.sys" in d0["suspected_drivers"]
    assert d0["culprit"]["vendor"] == "NVIDIA"

    stop = _lookup_stop_code("The computer has rebooted from a bugcheck: 0x00000116 (0xffff)")
    assert stop is not None
    assert stop["name"] == "VIDEO_TDR_FAILURE"
    assert _lookup_driver_info("C:\\Windows\\System32\\drivers\\rtwlane.sys")["vendor"] == "Realtek"


def test_startup_optimizer_safety_and_live_scan(tmp_path: Path):
    assert _extract_exe_name('"C:\\Program Files\\Discord\\Update.exe" --processStart Discord.exe') == "update.exe"
    assert _is_protected("SecurityHealth", "C:\\Windows\\System32\\SecurityHealthSystray.exe") is True
    assert _is_protected("FixMateMonitor", "python fixmate.py") is True
    assert _is_protected("SteamClient", "C:\\Program Files\\Steam\\steam.exe") is False

    opt = StartupOptimizer(backup_path=tmp_path / "startup_backup.json")
    scan = opt.scan_startup_items()
    assert "items" in scan
    assert scan["total_items"] >= 0
    assert opt.disable_item("ST-DOESNOTEXIST")["success"] is False


def test_storage_ram_treemap_and_cleanup_allowlist():
    data = analyze_storage_and_ram()
    assert data["ram"]["total_gb"] > 0
    assert len(data["ram"]["top_apps"]) > 0
    assert data["disk"]["total_gb"] > 0
    bucket_ids = {b["id"] for b in data["buckets"]}
    assert {"user_temp", "browser_cache", "dev_caches", "recycle_bin"}.issubset(bucket_ids)

    # Arbitrary/personal bucket IDs MUST be rejected by strict allowlist
    rejected = clean_safe_bucket("user_documents")
    assert rejected["success"] is False
    assert "allowlist" in rejected["error"].lower()


def test_system_intelligence_lab_api_endpoints():
    import app as app_module

    c = app_module.app.test_client()
    r1 = c.get("/api/system/storage-ram")
    assert r1.status_code == 200
    assert r1.get_json()["success"] is True

    r2 = c.get("/api/system/startup")
    assert r2.status_code == 200
    assert r2.get_json()["success"] is True

    r3 = c.get("/api/system/crash-forensics")
    assert r3.status_code == 200
    assert r3.get_json()["success"] is True

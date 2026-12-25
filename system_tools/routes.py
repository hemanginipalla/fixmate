"""Flask Blueprint for FIXMATE System Intelligence Lab (Crash Forensics, Startup Optimizer, Disk/RAM Treemap)."""

from __future__ import annotations

from flask import Blueprint, jsonify, request

from system_tools.crash_forensics import analyze_crash_forensics, explain_crashes_with_gemini
from system_tools.startup_optimizer import StartupOptimizer
from system_tools.storage_ram_analyzer import analyze_storage_and_ram, clean_safe_bucket
from vision_core.security.csrf_guard import csrf_protect


def create_system_tools_blueprint() -> Blueprint:
    bp = Blueprint("system_tools_bp", __name__)
    optimizer = StartupOptimizer()

    # ── 1. Live Disk & RAM Treemap + Safe Cleanup ──
    @bp.route("/api/system/storage-ram", methods=["GET"])
    def api_storage_ram():
        data = analyze_storage_and_ram()
        return jsonify({"success": True, **data})

    @bp.route("/api/system/storage-ram/clean", methods=["POST"])
    @csrf_protect
    def api_storage_ram_clean():
        body = request.get_json(silent=True) or {}
        bucket_ids = body.get("bucket_ids")
        if isinstance(bucket_ids, str):
            bucket_ids = [bucket_ids]
        if not bucket_ids and body.get("bucket_id"):
            bucket_ids = [str(body["bucket_id"])]
        if not bucket_ids or not isinstance(bucket_ids, list):
            return jsonify({"success": False, "error": "Provide 'bucket_id' or 'bucket_ids'."}), 400

        results = []
        total_freed = 0.0
        total_deleted = 0
        for bid in bucket_ids[:8]:
            res = clean_safe_bucket(str(bid))
            results.append(res)
            if res.get("success"):
                total_freed += float(res.get("freed_mb") or 0.0)
                total_deleted += int(res.get("files_deleted") or 0)

        return jsonify({
            "success": any(r.get("success") for r in results),
            "total_freed_mb": round(total_freed, 2),
            "total_files_deleted": total_deleted,
            "results": results,
        })

    # ── 2. Smart Startup & Background Bloat Optimizer ──
    @bp.route("/api/system/startup", methods=["GET"])
    def api_startup_list():
        data = optimizer.scan_startup_items()
        return jsonify({"success": True, **data})

    @bp.route("/api/system/startup/toggle", methods=["POST"])
    @csrf_protect
    def api_startup_toggle():
        body = request.get_json(silent=True) or {}
        item_id = str(body.get("item_id") or "").strip()
        action = str(body.get("action") or "").strip().lower()
        if not item_id or action not in ("disable", "enable"):
            return jsonify({"success": False, "error": "item_id and action ('disable'|'enable') are required."}), 400
        res = optimizer.disable_item(item_id) if action == "disable" else optimizer.enable_item(item_id)
        return jsonify(res), (200 if res.get("success") else 400)

    # ── 3. BSOD & App-Crash Forensics Analyzer ──
    @bp.route("/api/system/crash-forensics", methods=["GET"])
    def api_crash_forensics():
        report = analyze_crash_forensics()
        return jsonify({"success": True, **report})

    @bp.route("/api/system/crash-forensics/explain", methods=["POST"])
    @csrf_protect
    def api_crash_forensics_explain():
        body = request.get_json(silent=True) or {}
        report = body.get("report")
        if not isinstance(report, dict) or not report.get("counts"):
            report = analyze_crash_forensics()
        try:
            res = explain_crashes_with_gemini(report)
            return jsonify(res)
        except Exception as exc:
            return jsonify({"success": False, "error": f"Gemini explanation unavailable: {exc}"}), 500

    return bp

"""
FIXMATE Monitoring, Desktop Widget & Secure Gmail Reporting Flask API Blueprint.
"""

from __future__ import annotations

import os
import secrets
import subprocess
import sys
from pathlib import Path
from typing import Optional

from flask import Blueprint, jsonify, request

from monitoring.agent import BackgroundMonitoringAgent
from reporting.gmail_service import GmailReportingService
from reporting.incident_report import IncidentReportManager
from vision_core.security.csrf_guard import csrf_protect


def create_monitor_reporting_blueprint(
    *,
    db_path: Optional[Path | str] = None,
    agent: Optional[BackgroundMonitoringAgent] = None,
    reports: Optional[IncidentReportManager] = None,
    gmail: Optional[GmailReportingService] = None,
) -> Blueprint:
    bp = Blueprint("monitor_reporting", __name__)
    mon = agent or (BackgroundMonitoringAgent(db_path=db_path) if db_path else BackgroundMonitoringAgent.get_instance())
    rep_mgr = reports or IncidentReportManager(db_path=db_path)
    gmail_svc = gmail or GmailReportingService(db_path=db_path)

    # ── Background Monitoring Agent Endpoints ──
    @bp.route("/api/monitor/status", methods=["GET"])
    def monitor_status():
        return jsonify({"success": True, **mon.get_status()})

    @bp.route("/api/monitor/start", methods=["POST"])
    @csrf_protect
    def monitor_start():
        return jsonify({"success": True, **mon.start()})

    @bp.route("/api/monitor/stop", methods=["POST"])
    @csrf_protect
    def monitor_stop():
        return jsonify({"success": True, **mon.stop()})

    @bp.route("/api/monitor/pause", methods=["POST"])
    @csrf_protect
    def monitor_pause():
        return jsonify({"success": True, **mon.pause()})

    @bp.route("/api/monitor/resume", methods=["POST"])
    @csrf_protect
    def monitor_resume():
        return jsonify({"success": True, **mon.resume()})

    @bp.route("/api/monitor/scan", methods=["POST"])
    @csrf_protect
    def monitor_scan():
        data = request.get_json(silent=True) or {}
        res = mon.run_scan(full=bool(data.get("full", False)))
        return jsonify({"success": True, **res})

    @bp.route("/api/monitor/events", methods=["GET"])
    def monitor_events():
        sev = request.args.get("severity")
        limit = int(request.args.get("limit", 50))
        return jsonify({"success": True, "events": mon.events.list_events(severity=sev, limit=limit)})

    @bp.route("/api/monitor/widget/launch", methods=["POST"])
    @csrf_protect
    def monitor_widget_launch():
        widget_script = Path(__file__).resolve().parent / "widget" / "fixmate_widget.py"
        if not widget_script.exists():
            return jsonify({"success": False, "error": "Widget script not found."}), 404
        try:
            subprocess.Popen([sys.executable, str(widget_script)], shell=False)
            return jsonify({"success": True, "message": "Launched FIXMATE Desktop Overlay Widget."})
        except Exception as exc:
            return jsonify({"success": False, "error": str(exc)}), 500

    # ── Incident Reports & Self-Healing Integration ──
    @bp.route("/api/monitor/incidents", methods=["GET"])
    def monitor_incidents_list():
        limit = int(request.args.get("limit", 50))
        return jsonify({"success": True, "incidents": rep_mgr.list_incidents(limit=limit)})

    @bp.route("/api/monitor/incidents/generate", methods=["POST"])
    @csrf_protect
    def monitor_incidents_generate():
        data = request.get_json(silent=True) or {}
        settings = gmail_svc.get_settings()
        res = rep_mgr.create_incident_report(
            affected_component=str(data.get("affected_component") or "System"),
            severity=str(data.get("severity") or "HIGH"),
            problem_description=str(data.get("problem_description") or "Detected system anomaly"),
            diagnostic_evidence=data.get("diagnostic_evidence") or {},
            root_cause_candidates=list(data.get("root_cause_candidates") or []),
            confidence_explanation=str(data.get("confidence_explanation") or ""),
            impact_assessment=str(data.get("impact_assessment") or ""),
            recommended_repair=str(data.get("recommended_repair") or ""),
            computer_identifier=str(data.get("computer_identifier") or settings.get("computer_identifier", "FIXMATE-WORKSTATION")),
            event_uid=str(data.get("event_uid") or ""),
            report_format=str(data.get("report_format") or "JSON"),
        )
        return jsonify({"success": True, **res}), 201

    @bp.route("/api/monitor/incidents/<incident_uid>/repair-status", methods=["POST"])
    @csrf_protect
    def monitor_incident_repair_update(incident_uid: str):
        data = request.get_json(silent=True) or {}
        ok = rep_mgr.update_repair_outcome(
            incident_uid,
            approval_status=str(data.get("approval_status") or "APPROVED"),
            repair_status=str(data.get("repair_status") or "COMPLETED"),
            verification_status=str(data.get("verification_status") or "VERIFIED"),
            incident_status=str(data.get("incident_status") or "RESOLVED"),
        )
        if not ok:
            return jsonify({"success": False, "error": "Incident not found."}), 404
        return jsonify({"success": True, "incident_uid": incident_uid})

    # ── Gmail OAuth 2.0 & Reporting Endpoints ──
    @bp.route("/api/reporting/gmail/settings", methods=["GET", "POST"])
    def gmail_settings():
        if request.method == "GET":
            return jsonify({"success": True, "settings": gmail_svc.get_settings()})
        # Enforce CSRF on POST manually or via decorator
        from vision_core.security.csrf_guard import validate_csrf_token
        token = request.headers.get("X-CSRF-Token") or (request.get_json(silent=True) or {}).get("csrf_token", "")
        if not validate_csrf_token(token):
            return jsonify({"success": False, "error": "CSRF validation failed"}), 403
        data = request.get_json(silent=True) or {}
        try:
            updated = gmail_svc.update_settings(data)
            return jsonify({"success": True, "settings": updated})
        except ValueError as exc:
            return jsonify({"success": False, "error": str(exc)}), 400

    @bp.route("/api/reporting/gmail/oauth/url", methods=["GET"])
    def gmail_oauth_url():
        client_id = (os.environ.get("GOOGLE_OAUTH_CLIENT_ID") or "").strip()
        redirect_uri = (os.environ.get("GOOGLE_OAUTH_REDIRECT_URI") or "http://127.0.0.1:5050/api/reporting/gmail/oauth/callback").strip()
        if not client_id:
            return jsonify({"success": False, "error": "Set GOOGLE_OAUTH_CLIENT_ID in .env to enable Google OAuth 2.0."}), 400
        url = gmail_svc.build_oauth_authorization_url(client_id, redirect_uri, state=secrets.token_hex(16))
        return jsonify({"success": True, "auth_url": url})

    @bp.route("/api/reporting/gmail/disconnect", methods=["POST"])
    @csrf_protect
    def gmail_disconnect():
        return jsonify({"success": True, **gmail_svc.disconnect_and_revoke()})

    @bp.route("/api/reporting/gmail/send", methods=["POST"])
    @csrf_protect
    def gmail_send_report():
        data = request.get_json(silent=True) or {}
        res = gmail_svc.send_encrypted_incident_email(
            incident_uid=str(data.get("incident_uid") or ""),
            recipient=str(data.get("recipient") or ""),
            severity=str(data.get("severity") or "HIGH"),
            summary=str(data.get("summary") or "FIXMATE Incident Report"),
            encrypted_attachment_path=str(data.get("encrypted_attachment_path") or ""),
            manual_approved=bool(data.get("manual_approved", False)),
        )
        return jsonify({"success": bool(res.get("sent")), **res}), (200 if res.get("sent") else 400)

    @bp.route("/api/reporting/gmail/history", methods=["GET"])
    def gmail_history():
        return jsonify({"success": True, "deliveries": gmail_svc.list_delivery_history(limit=50)})

    return bp

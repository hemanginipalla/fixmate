"""
FIXMATE Structured Incident Report Generator (JSON & PDF with Automatic Redaction).
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from monitoring.migrations import get_monitor_conn, run_monitor_migrations
from reporting.encryption import encrypt_incident_attachment
from reporting.redaction import redact_object


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def render_incident_pdf(report: Dict[str, Any]) -> bytes:
    """Render redacted incident report to PDF (ReportLab with minimal pure-Python PDF fallback)."""
    try:
        from io import BytesIO
        from reportlab.lib.pagesizes import letter
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

        buf = BytesIO()
        doc = SimpleDocTemplate(buf, pagesize=letter)
        styles = getSampleStyleSheet()
        story = [
            Paragraph("<b>FIXMATE INCIDENT REPORT</b>", styles["Title"]),
            Paragraph(f"Incident ID: {report.get('incident_id')}", styles["Normal"]),
            Paragraph(f"Detection Time: {report.get('detection_time')}", styles["Normal"]),
            Paragraph(f"Computer: {report.get('computer_identifier')} | Component: {report.get('affected_component')}", styles["Normal"]),
            Paragraph(f"Severity: {report.get('severity')} | Status: {report.get('current_incident_status')}", styles["Normal"]),
            Spacer(1, 10),
            Paragraph("<b>Problem Description</b>", styles["Heading2"]),
            Paragraph(str(report.get("problem_description", "")), styles["Normal"]),
            Paragraph("<b>Recommended Repair</b>", styles["Heading2"]),
            Paragraph(str(report.get("recommended_repair", "")), styles["Normal"]),
        ]
        doc.build(story)
        return buf.getvalue()
    except Exception:
        uid = str(report.get("incident_id", "")).replace("(", "[").replace(")", "]")
        comp = str(report.get("affected_component", "")).replace("(", "[").replace(")", "]")
        sev = str(report.get("severity", ""))
        stream = f"BT /F1 12 Tf 50 750 Td (FIXMATE INCIDENT REPORT) Tj 0 -20 Td (ID: {uid} | {comp} | {sev}) Tj ET".encode("latin-1", errors="replace")
        return (
            b"%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
            b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
            b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n"
            b"4 0 obj << /Length " + str(len(stream)).encode("ascii") + b" >> stream\n" + stream + b"\nendstream endobj\n"
            b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\nxref\n0 6\n0000000000 65535 f \ntrailer << /Size 6 /Root 1 0 R >>\nstartxref\n0\n%%EOF\n"
        )


class IncidentReportManager:
    def __init__(self, db_path: Optional[Path | str] = None, archive_dir: Optional[Path | str] = None) -> None:
        self.db_path = db_path
        run_monitor_migrations(self.db_path)
        default_dir = Path(__file__).resolve().parent.parent / "agent" / "encrypted_incidents"
        self.archive_dir = Path(archive_dir) if archive_dir else default_dir
        self.archive_dir.mkdir(parents=True, exist_ok=True)

    def create_incident_report(
        self,
        *,
        affected_component: str,
        severity: str,
        problem_description: str,
        diagnostic_evidence: Optional[Dict[str, Any]] = None,
        root_cause_candidates: Optional[List[str]] = None,
        confidence_explanation: str = "",
        impact_assessment: str = "",
        recommended_repair: str = "",
        approval_status: str = "PENDING",
        repair_history: Optional[List[Dict[str, Any]]] = None,
        verification_results: str = "PENDING",
        computer_identifier: str = "FIXMATE-WORKSTATION",
        event_uid: str = "",
        report_format: str = "JSON",
    ) -> Dict[str, Any]:
        """Generate a redacted incident report and its AES-256-GCM encrypted attachment."""
        now = _utc_now()
        incident_uid = f"INC-{uuid.uuid4().hex[:10].upper()}"
        fmt = (report_format or "JSON").strip().upper()
        if fmt not in ("JSON", "PDF"):
            fmt = "JSON"

        raw_report = {
            "incident_id": incident_uid,
            "event_uid": event_uid,
            "detection_time": now,
            "computer_identifier": computer_identifier,
            "affected_component": affected_component,
            "severity": severity.upper(),
            "problem_description": problem_description,
            "collected_diagnostic_evidence": diagnostic_evidence or {},
            "root_cause_candidates": root_cause_candidates or [],
            "confidence_explanation": confidence_explanation,
            "impact_assessment": impact_assessment,
            "recommended_repair": recommended_repair,
            "approval_status": approval_status,
            "repair_execution_history": repair_history or [],
            "verification_results": verification_results,
            "current_incident_status": "OPEN",
        }
        redacted_report = redact_object(raw_report)

        if fmt == "PDF":
            plaintext_bytes = render_incident_pdf(redacted_report)
        else:
            plaintext_bytes = json.dumps(redacted_report, indent=2, ensure_ascii=True).encode("utf-8")

        enc_bytes, key_b64, key_fp = encrypt_incident_attachment(
            incident_uid=incident_uid,
            report_format=fmt,
            plaintext_bytes=plaintext_bytes,
        )
        enc_path = self.archive_dir / f"{incident_uid}.fxinc.enc.json"
        enc_path.write_bytes(enc_bytes)

        conn = get_monitor_conn(self.db_path)
        try:
            conn.execute(
                """
                INSERT INTO monitor_incident_reports
                (incident_uid, event_uid, computer_id, affected_component, severity,
                 problem_description, report_json, encrypted_attachment_path,
                 encryption_algorithm, key_fingerprint_sha256, approval_status,
                 repair_status, verification_status, incident_status, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'AES-256-GCM', ?, ?, 'NOT_STARTED', ?, 'OPEN', ?, ?)
                """,
                (
                    incident_uid, event_uid, computer_identifier, affected_component,
                    severity.upper(), redacted_report["problem_description"][:1000],
                    json.dumps(redacted_report), str(enc_path), key_fp,
                    approval_status, verification_results, now, now,
                ),
            )
            conn.commit()
        finally:
            conn.close()

        return {
            "incident_uid": incident_uid,
            "report_format": fmt,
            "report_preview": redacted_report,
            "encrypted_attachment_path": str(enc_path),
            "encryption_algorithm": "AES-256-GCM",
            "key_fingerprint_sha256": key_fp,
            # Returned ONLY once to the local admin for separate secure-channel delivery (NEVER emailed!)
            "decryption_key_b64_separate_channel_only": key_b64,
        }

    def list_incidents(self, limit: int = 50) -> List[Dict[str, Any]]:
        conn = get_monitor_conn(self.db_path)
        try:
            rows = conn.execute(
                "SELECT * FROM monitor_incident_reports ORDER BY id DESC LIMIT ?",
                (max(1, min(int(limit), 200)),),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["report"] = json.loads(d.pop("report_json") or "{}")
                out.append(d)
            return out
        finally:
            conn.close()

    def update_repair_outcome(
        self,
        incident_uid: str,
        *,
        approval_status: str,
        repair_status: str,
        verification_status: str,
        incident_status: str,
    ) -> bool:
        conn = get_monitor_conn(self.db_path)
        try:
            cur = conn.execute(
                """
                UPDATE monitor_incident_reports
                SET approval_status = ?, repair_status = ?, verification_status = ?,
                    incident_status = ?, updated_at = ?
                WHERE incident_uid = ?
                """,
                (approval_status, repair_status, verification_status, incident_status, _utc_now(), incident_uid),
            )
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()

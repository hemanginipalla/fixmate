# FIXMATE Continuous Monitoring, Desktop Widget & Secure Gmail Reporting — Architecture Plan

## 1. Component Separation (Fault Isolation)
- **Background Monitoring Agent (`monitoring/agent.py`):** Runs independently of Flask request threads (and can run as a standalone user-level background process via Task Scheduler `scripts/install_monitor_startup.ps1`). Closing the main FIXMATE UI or the Desktop Widget never stops monitoring.
- **Desktop Overlay Widget (`widget/fixmate_widget.py`):** Compact `tkinter` Windows desktop overlay communicating with FIXMATE over local HTTP (`http://127.0.0.1:5050/api/monitor/*`). Explicitly documented as a standalone desktop overlay (not native Windows Widgets panel).
- **Secure Reporting & Gmail Subsystem (`reporting/`):** Generates redacted JSON/PDF incident reports, encrypts attachments with per-report **AES-256-GCM** keys, and delivers encrypted attachments via **Google OAuth 2.0 Gmail API** without ever sending the decryption key in the same email.
- **Existing FIXMATE Core (Preserved Intact):** `app.py`, `db.py`, `vision_agent.py`, `rca/`, `vision_core/security/` remain untouched and are composed cleanly via `monitor_api.py` Blueprint and idempotent SQLite migrations.

## 2. Security & Privacy Threat Model
- **OAuth Tokens:** Protected at rest using Windows DPAPI (`CryptProtectData`); Gmail passwords are never requested or stored; tokens are never logged.
- **Report Encryption:** Unique 256-bit AES-256-GCM key + 96-bit nonce per report. Decryption key is never included in the Gmail message or email body; recipients obtain it via a separate secure channel and decrypt offline with `scripts/decrypt_incident_report.py`.
- **Notifications:** Deduplicated with configurable cooldowns; lock-screen-safe (no sensitive report contents or secrets in toast notifications).
- **Repair Safety:** Monitoring anomalies feed into FIXMATE's existing approval-gated diagnostic/repair flow; notifications never auto-approve high-impact repairs.

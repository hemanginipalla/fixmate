# FIXMATE Continuous Monitoring, Desktop Widget & Secure Gmail Reporting — Operations & Judge Demo Guide

## 1. User-Level Windows Startup Installation & Removal
- **Enable startup (requires explicit consent):**
  ```powershell
  .\scripts\install_monitor_startup.ps1 -Consent
  ```
- **Uninstall startup:**
  ```powershell
  .\scripts\uninstall_monitor_startup.ps1
  ```
- **Launch Desktop Overlay Widget independently:**
  ```powershell
  python widget\fixmate_widget.py
  ```
  Closing the widget does NOT stop the background monitoring agent.

## 2. Gmail OAuth 2.0 Configuration
1. Create a Desktop/Web OAuth 2.0 Client in Google Cloud Console with scope `https://www.googleapis.com/auth/gmail.send`.
2. Add to `.env`:
   - `GOOGLE_OAUTH_CLIENT_ID=<your-client-id>`
   - `GOOGLE_OAUTH_CLIENT_SECRET=<your-client-secret>`
   - `GOOGLE_OAUTH_REDIRECT_URI=http://127.0.0.1:5050/api/reporting/gmail/oauth/callback`
3. Tokens are stored encrypted via Windows **DPAPI** (`agent/keystore/gmail_oauth_token.dpapi`). Gmail passwords are never requested or stored.

## 3. Encrypted Attachment Threat Model & Offline Recipient Decryption
- Each incident report attachment is encrypted with a fresh random **AES-256-GCM** 256-bit key and 96-bit nonce.
- **Key Separation Rule:** The decryption key is NEVER included in the email containing the encrypted attachment. Share the base64 key over a separate authorized channel.
- **Recipient Decryption:**
  ```powershell
  python scripts\decrypt_incident_report.py --file INC-XXXX.fxinc.enc.json --key <BASE64_KEY> --out report.json
  ```

## 4. Reproducible Judge Demonstration Flow
1. Start FIXMATE (`run_desktop.bat`), then call `POST /api/monitor/start`.
2. Minimize FIXMATE and launch `python widget\fixmate_widget.py` — observe live CPU, RAM, Disk, Network, and Security status updating independently.
3. Trigger a controlled scan (`POST /api/monitor/scan`) or generate a synthetic incident (`POST /api/monitor/incidents/generate`).
4. Inspect redacted report preview, approve repair (`POST /api/monitor/incidents/<uid>/repair-status`), send encrypted report via Gmail (`POST /api/reporting/gmail/send`), and decrypt offline using `scripts/decrypt_incident_report.py` with the separate-channel key.

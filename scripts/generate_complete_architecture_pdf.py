"""
Generate the comprehensive FIXMATE Technical Architecture, Working Guide & Diagrams PDF.
Produces razor-sharp vector diagrams using ReportLab Graphics with proper multi-line
box text and cleanly wrapped Paragraph tables (zero overlaps, zero orphan pages).
Output: docs/FixMate_Complete_Architecture_and_Working_Guide.pdf
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import List, Sequence

from reportlab.graphics.shapes import Drawing, Line, Polygon, Rect, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

# Midnight Obsidian & Gold Amber Brand Palette
OBSIDIAN = colors.HexColor("#0B0F17")
NAVY_CARD = colors.HexColor("#101622")
SLATE_BORDER = colors.HexColor("#1E293B")
AMBER = colors.HexColor("#F59E0B")
AMBER_SOFT = colors.HexColor("#FEF3C7")
EMERALD = colors.HexColor("#10B981")
SKY = colors.HexColor("#0284C7")
CRIMSON = colors.HexColor("#DC2626")
TEXT_DARK = colors.HexColor("#0F172A")
TEXT_MUTED = colors.HexColor("#475569")
LIGHT_BG = colors.HexColor("#F8FAFC")
WHITE = colors.white


def _box(
    d: Drawing,
    x: float,
    y: float,
    w: float,
    h: float,
    title: str,
    subtitle: str = "",
    fill=NAVY_CARD,
    stroke=AMBER,
    title_color=WHITE,
    sub_color=colors.HexColor("#CBD5E1"),
    radius: float = 5,
    title_size: float = 7.8,
    sub_size: float = 6.1,
) -> None:
    """Draw a rounded vector box with properly stacked multi-line subtitle text."""
    d.add(Rect(x, y, w, h, rx=radius, ry=radius, fillColor=fill, strokeColor=stroke, strokeWidth=1.1))
    sub_lines = [ln.strip() for ln in (subtitle or "").split("\n") if ln.strip()]
    if not sub_lines:
        d.add(String(x + w / 2, y + h * 0.42, title, textAnchor="middle", fontName="Helvetica-Bold", fontSize=title_size, fillColor=title_color))
        return

    line_step = sub_size + 2.2
    total_h = title_size + 3.5 + len(sub_lines) * line_step
    top_y = y + (h + total_h) / 2.0 - title_size
    d.add(String(x + w / 2, top_y, title, textAnchor="middle", fontName="Helvetica-Bold", fontSize=title_size, fillColor=title_color))
    cur_y = top_y - (sub_size + 4.0)
    for ln in sub_lines:
        d.add(String(x + w / 2, cur_y, ln, textAnchor="middle", fontName="Helvetica", fontSize=sub_size, fillColor=sub_color))
        cur_y -= line_step


def _arrow(d: Drawing, x1: float, y1: float, x2: float, y2: float, color=AMBER) -> None:
    d.add(Line(x1, y1, x2, y2, strokeColor=color, strokeWidth=1.25))
    dx, dy = x2 - x1, y2 - y1
    length = (dx * dx + dy * dy) ** 0.5 or 1.0
    ux, uy = dx / length, dy / length
    px, py = -uy, ux
    size = 4.8
    p1 = (x2, y2)
    p2 = (x2 - ux * size + px * (size * 0.55), y2 - uy * size + py * (size * 0.55))
    p3 = (x2 - ux * size - px * (size * 0.55), y2 - uy * size - py * (size * 0.55))
    d.add(Polygon([p1[0], p1[1], p2[0], p2[1], p3[0], p3[1]], fillColor=color, strokeColor=color))


# ==============================================================================
# VECTOR DIAGRAM 1: FULL SYSTEM ARCHITECTURE
# ==============================================================================
def diagram_system_architecture() -> Drawing:
    W, H = 490, 275
    d = Drawing(W, H)
    d.add(Rect(0, 0, W, H, rx=8, ry=8, fillColor=OBSIDIAN, strokeColor=SLATE_BORDER, strokeWidth=1))
    d.add(String(W / 2, H - 15, "DIAGRAM 1: FIXMATE UNIFIED MULTI-LAYER SYSTEM ARCHITECTURE", textAnchor="middle", fontName="Helvetica-Bold", fontSize=8.5, fillColor=AMBER))

    # Layer 1: Presentation
    _box(d, 14, 214, 224, 38, "Tauri v2 Native Desktop Shell (FIXMATE)", "Midnight Obsidian UI · Mission Report Popup\nSystem Intelligence Lab · RCA Dashboard", fill=NAVY_CARD, stroke=AMBER, title_size=7.6, sub_size=6.0)
    _box(d, 252, 214, 224, 38, "Wallpaper Widget & Live Subtitle HUD", "HWND_BOTTOM Live Monitor Widget\nClick-Through Top-Center Narration Pill", fill=NAVY_CARD, stroke=EMERALD, title_size=7.6, sub_size=6.0)

    # Layer 2: API Gateway
    _box(d, 14, 162, 462, 34, "Flask Local Backend API (127.0.0.1) + CSRF Guard + Correlation-ID Middleware", "/vision/* · /api/vision/* · /api/ai/offline/* · /api/system/* · /api/rca/* · /api/monitor/*", fill=colors.HexColor("#141C2B"), stroke=SKY, title_size=7.6, sub_size=6.0)
    _arrow(d, 126, 214, 126, 196, AMBER)
    _arrow(d, 364, 214, 364, 196, EMERALD)

    # Layer 3: Core Intelligence Engines (4 columns)
    _box(d, 14, 100, 109, 44, "Decision Engine", "3-Tier Cloud/Offline AI\nAnti-Loop + Fix Memory", fill=NAVY_CARD, stroke=AMBER, title_size=7.3, sub_size=5.8)
    _box(d, 131, 100, 110, 44, "System Intel Lab", "BSOD Crash Forensics\nStartup + Disk/RAM", fill=NAVY_CARD, stroke=SKY, title_size=7.3, sub_size=5.8)
    _box(d, 249, 100, 110, 44, "RCA & Monitor", "NetworkX Graph Ranker\nAnomalies + Daemon", fill=NAVY_CARD, stroke=EMERALD, title_size=7.3, sub_size=5.8)
    _box(d, 367, 100, 109, 44, "Secure Reports", "AES-256-GCM Gmail\nMission JSON / HTML", fill=NAVY_CARD, stroke=AMBER, title_size=7.3, sub_size=5.8)

    for cx in (68, 186, 304, 421):
        _arrow(d, cx, 162, cx, 144, SKY)

    # Layer 4: 7-Layer Security Policy Gate
    _box(d, 14, 54, 462, 30, "7-LAYER ZERO-TRUST SECURITY POLICY ENGINE (MANDATORY GATE)", "Real-Time AV (<1ms) · Prompt Guard · Windows Hello Passkey · Allowlist · Sandbox · Hash-Chained Audit", fill=colors.HexColor("#241118"), stroke=CRIMSON, title_size=7.4, sub_size=5.9)
    for cx in (68, 186, 304, 421):
        _arrow(d, cx, 100, cx, 84, CRIMSON)

    # Layer 5: Windows Execution & Storage
    _box(d, 14, 10, 146, 30, "Safe PowerShell & UAC", "Enable-PnpDevice · Start-Service", fill=NAVY_CARD, stroke=EMERALD, title_size=7.1, sub_size=5.8)
    _box(d, 172, 10, 146, 30, "Freefall Visual Engine", "DPI-Aware SendInput + Esc×2 Stop", fill=NAVY_CARD, stroke=AMBER, title_size=7.1, sub_size=5.8)
    _box(d, 330, 10, 146, 30, "SQLite + Win32 / WMI", "Fix Memory · Audit · OS Telemetry", fill=NAVY_CARD, stroke=SKY, title_size=7.1, sub_size=5.8)
    for cx in (87, 245, 403):
        _arrow(d, cx, 54, cx, 40, AMBER)

    return d


# ==============================================================================
# VECTOR DIAGRAM 2: 6-STAGE AUTONOMOUS TROUBLESHOOTING & ANTI-LOOP WORKFLOW
# ==============================================================================
def diagram_agent_workflow() -> Drawing:
    W, H = 490, 232
    d = Drawing(W, H)
    d.add(Rect(0, 0, W, H, rx=8, ry=8, fillColor=OBSIDIAN, strokeColor=SLATE_BORDER, strokeWidth=1))
    d.add(String(W / 2, H - 15, "DIAGRAM 2: AUTONOMOUS 6-STAGE DECISION, ANTI-LOOP & SELF-LEARNING LOOP", textAnchor="middle", fontName="Helvetica-Bold", fontSize=8.2, fillColor=AMBER))

    # Row 1 (left -> right)
    _box(d, 14, 158, 96, 44, "1. User Goal", "Problem or Task\n(Text / Voice)", fill=NAVY_CARD, stroke=AMBER, title_size=7.2, sub_size=5.7)
    _box(d, 128, 158, 114, 44, "2. Pre-Flight Gates", "RTP ON · Prompt Guard\nWindows Hello Passkey", fill=colors.HexColor("#241118"), stroke=CRIMSON, title_size=7.1, sub_size=5.7)
    _box(d, 260, 158, 102, 44, "3. Fix Memory", "SQLite Lookup <10ms\nHit -> Fast-Track H1", fill=colors.HexColor("#0D2620"), stroke=EMERALD, title_size=7.2, sub_size=5.7)
    _box(d, 380, 158, 96, 44, "4. Live Probes", "Read-Only Get-*\nOS Telemetry", fill=NAVY_CARD, stroke=SKY, title_size=7.2, sub_size=5.7)

    _arrow(d, 110, 180, 128, 180, AMBER)
    _arrow(d, 242, 180, 260, 180, CRIMSON)
    _arrow(d, 362, 180, 380, 180, EMERALD)
    _arrow(d, 428, 158, 428, 134, SKY)

    # Row 2 (right -> left)
    _box(d, 354, 90, 122, 44, "5. Multi-Hypothesis", "Ranked H1 -> H2 -> H3\nSafe Fix vs GUI Plan", fill=NAVY_CARD, stroke=AMBER, title_size=7.1, sub_size=5.7)
    _box(d, 198, 90, 138, 44, "6. Anti-Loop + Policy", "Block Duplicate Clicks\n64x36 Perceptual Hash", fill=NAVY_CARD, stroke=AMBER, title_size=7.1, sub_size=5.7)
    _box(d, 14, 90, 166, 44, "7. Hybrid Execution + HUD", "Safe PowerShell OR Minimize +\nFreefall + Click-Through HUD", fill=colors.HexColor("#141C2B"), stroke=SKY, title_size=7.1, sub_size=5.7)

    _arrow(d, 354, 112, 336, 112, AMBER)
    _arrow(d, 198, 112, 180, 112, AMBER)
    _arrow(d, 97, 90, 97, 66, SKY)

    # Row 3 (bottom)
    _box(d, 14, 22, 166, 44, "8. Post-Action Verify", "Re-Probe OS + Screen Delta\nConfirm Actual Resolution", fill=NAVY_CARD, stroke=EMERALD, title_size=7.1, sub_size=5.7)
    _box(d, 202, 22, 130, 44, "Stall / Fail? Pivot!", "Keyboard-First Escalation\nor Advance H1 -> H2", fill=colors.HexColor("#261B0A"), stroke=AMBER, title_size=7.1, sub_size=5.7)
    _box(d, 354, 22, 122, 44, "9. Report & Learn", "Causal Graph Popup +\nSave to Fix Memory DB", fill=colors.HexColor("#0D2620"), stroke=EMERALD, title_size=7.1, sub_size=5.7)

    _arrow(d, 180, 44, 202, 44, AMBER)
    _arrow(d, 267, 66, 267, 90, AMBER)

    d.add(Line(97, 22, 97, 9, strokeColor=EMERALD, strokeWidth=1.2))
    d.add(Line(97, 9, 415, 9, strokeColor=EMERALD, strokeWidth=1.2))
    _arrow(d, 415, 9, 415, 22, EMERALD)
    d.add(String(256, 11.5, "VERIFIED RESOLVED", textAnchor="middle", fontName="Helvetica-Bold", fontSize=5.8, fillColor=EMERALD))

    return d


# ==============================================================================
# VECTOR DIAGRAM 3: 3-TIER ZERO-INTERNET OFFLINE AI ARCHITECTURE
# ==============================================================================
def diagram_offline_ai() -> Drawing:
    W, H = 490, 178
    d = Drawing(W, H)
    d.add(Rect(0, 0, W, H, rx=8, ry=8, fillColor=OBSIDIAN, strokeColor=SLATE_BORDER, strokeWidth=1))
    d.add(String(W / 2, H - 15, "DIAGRAM 3: 3-TIER ZERO-INTERNET / AIR-GAPPED AI FAILOVER ARCHITECTURE", textAnchor="middle", fontName="Helvetica-Bold", fontSize=8.2, fillColor=AMBER))

    _box(d, 14, 58, 120, 68, "OfflineResilientProvider", "Monitors Internet Health\n& Air-Gapped Toggle\nAutomatic Failover", fill=NAVY_CARD, stroke=AMBER, title_size=7.1, sub_size=5.8)

    _box(d, 166, 116, 146, 38, "TIER 1: Cloud Gemini 2.5", "Primary Online Vision + Chat\n(Lowest Cloud Latency)", fill=colors.HexColor("#0E2335"), stroke=SKY, title_size=7.1, sub_size=5.7)
    _box(d, 166, 68, 146, 38, "TIER 2: Local Ollama LLM", "On-Device mistral:latest\nAuto-Starts `ollama serve`", fill=colors.HexColor("#261B0A"), stroke=AMBER, title_size=7.1, sub_size=5.7)
    _box(d, 166, 20, 146, 38, "TIER 3: Air-Gapped Rules", "Zero-LLM Deterministic Plan\nHeals Wi-Fi, DNS, BT, Audio", fill=colors.HexColor("#0D2620"), stroke=EMERALD, title_size=7.1, sub_size=5.7)

    _box(d, 344, 52, 132, 74, "Windows Self-Healing", "Enable-NetAdapter\nStart-Service WlanSvc\nClear-DnsClientCache\n(Restores Internet Offline!)", fill=NAVY_CARD, stroke=EMERALD, title_size=7.2, sub_size=5.8)

    _arrow(d, 134, 108, 166, 135, SKY)
    _arrow(d, 134, 92, 166, 87, AMBER)
    _arrow(d, 134, 76, 166, 39, EMERALD)

    _arrow(d, 312, 135, 344, 105, SKY)
    _arrow(d, 312, 87, 344, 89, AMBER)
    _arrow(d, 312, 39, 344, 72, EMERALD)

    return d


# ==============================================================================
# VECTOR DIAGRAM 4: 7-LAYER ZERO-TRUST SECURITY PIPELINE
# ==============================================================================
def diagram_security_layers() -> Drawing:
    W, H = 490, 175
    d = Drawing(W, H)
    d.add(Rect(0, 0, W, H, rx=8, ry=8, fillColor=OBSIDIAN, strokeColor=SLATE_BORDER, strokeWidth=1))
    d.add(String(W / 2, H - 15, "DIAGRAM 4: DEFENSE-IN-DEPTH 7-LAYER ZERO-TRUST SECURITY PIPELINE", textAnchor="middle", fontName="Helvetica-Bold", fontSize=8.2, fillColor=AMBER))

    layers = [
        ("L0: AV Gate", "WinDefend\n<1ms Check\nFail-Closed", CRIMSON),
        ("L1: Prompt", "Direct &\nIndirect\nInjection", CRIMSON),
        ("L2: Passkey", "Win Hello\nPIN / Bio\nAuth Gate", AMBER),
        ("L3: Allowlist", "Reversible\nSafe Cmds\nOnly", AMBER),
        ("L4: Risk", "LOW / MED\nHIGH + HITL\nApproval", SKY),
        ("L5: Sandbox", "Block .ssh,\nDocs & App\nSelf-Clicks", SKY),
        ("L6-7: Audit", "Esc×2 Stop\nSHA-256 +\nEd25519", EMERALD),
    ]
    bw = 60
    gap = 7
    start_x = 14
    for idx, (t, s, col) in enumerate(layers):
        x = start_x + idx * (bw + gap)
        _box(d, x, 64, bw, 80, t, s, fill=NAVY_CARD, stroke=col, title_size=6.5, sub_size=5.5)
        if idx < len(layers) - 1:
            _arrow(d, x + bw, 104, x + bw + gap, 104, col)

    _box(d, 14, 14, 462, 34, "TAMPER-EVIDENT AUDIT LEDGER (vision_security_audit.jsonl) + REDACTION ENGINE", "Every ALLOW / BLOCK / PASSKEY / VERIFY event is SHA-256 hash-chained & exportable as an Ed25519-signed bundle", fill=colors.HexColor("#0D2620"), stroke=EMERALD, title_size=7.0, sub_size=5.8)
    _arrow(d, 245, 64, 245, 48, EMERALD)

    return d


# ==============================================================================
# VECTOR DIAGRAM 5: CONTINUOUS MONITORING, WIDGET & ENCRYPTED GMAIL FLOW
# ==============================================================================
def diagram_monitoring_reporting() -> Drawing:
    W, H = 490, 172
    d = Drawing(W, H)
    d.add(Rect(0, 0, W, H, rx=8, ry=8, fillColor=OBSIDIAN, strokeColor=SLATE_BORDER, strokeWidth=1))
    d.add(String(W / 2, H - 15, "DIAGRAM 5: CONTINUOUS MONITORING, DESKTOP WIDGET & ENCRYPTED GMAIL REPORTING", textAnchor="middle", fontName="Helvetica-Bold", fontSize=7.9, fillColor=AMBER))

    _box(d, 14, 44, 104, 88, "Background Agent", "Independent Thread\nCPU · RAM · Disk\nNetwork · Services\nDefender Status", fill=NAVY_CARD, stroke=SKY, title_size=7.1, sub_size=5.7)
    _box(d, 138, 44, 100, 88, "Event Correlator", "Alert Deduplication\nCooldown Windows\nSeverity Scoring\nSQLite Event Store", fill=NAVY_CARD, stroke=AMBER, title_size=7.1, sub_size=5.7)
    _box(d, 258, 92, 102, 44, "Desktop Widget", "Wallpaper-Only HUD\nHWND_BOTTOM Live", fill=NAVY_CARD, stroke=EMERALD, title_size=7.0, sub_size=5.6)
    _box(d, 258, 36, 102, 44, "AES-256-GCM", "Redacted Report\nRandom 256-bit Key", fill=colors.HexColor("#241118"), stroke=CRIMSON, title_size=7.0, sub_size=5.6)
    _box(d, 380, 92, 96, 44, "Tauri App Launch", "Open FIXMATE ->\nFull War Room UI", fill=NAVY_CARD, stroke=AMBER, title_size=7.0, sub_size=5.6)
    _box(d, 380, 36, 96, 44, "Gmail OAuth2", "Encrypted Attach\nOut-of-Band Key", fill=colors.HexColor("#0D2620"), stroke=EMERALD, title_size=7.0, sub_size=5.6)

    _arrow(d, 118, 88, 138, 88, SKY)
    _arrow(d, 238, 104, 258, 114, EMERALD)
    _arrow(d, 238, 72, 258, 58, CRIMSON)
    _arrow(d, 360, 114, 380, 114, AMBER)
    _arrow(d, 360, 58, 380, 58, EMERALD)

    d.add(String(W / 2, 14, "Security Rule: Plaintext secrets are redacted before packaging; decryption keys are NEVER sent in the same email.", textAnchor="middle", fontName="Helvetica-Oblique", fontSize=6.4, fillColor=colors.HexColor("#94A3B8")))
    return d


def _header_footer(canvas, doc) -> None:
    canvas.saveState()
    page_num = canvas.getPageNumber()
    if page_num > 1:
        w, h = A4
        canvas.setStrokeColor(SLATE_BORDER)
        canvas.setLineWidth(0.6)
        canvas.line(17 * mm, h - 13 * mm, w - 17 * mm, h - 13 * mm)
        canvas.setFont("Helvetica-Bold", 8)
        canvas.setFillColor(AMBER)
        canvas.drawString(17 * mm, h - 10.5 * mm, "FIXMATE")
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(TEXT_MUTED)
        canvas.drawString(35 * mm, h - 10.5 * mm, "— Autonomous Windows AI Diagnostic, Self-Healing & Zero-Trust Platform")

        canvas.line(17 * mm, 13 * mm, w - 17 * mm, 13 * mm)
        canvas.drawString(17 * mm, 9 * mm, f"Technical Architecture & Working Guide · Generated {datetime.now().strftime('%Y-%m-%d')}")
        canvas.drawRightString(w - 17 * mm, 9 * mm, f"Page {page_num}")
    canvas.restoreState()


def _make_wrapped_table(
    headers: Sequence[str],
    rows: Sequence[Sequence[str]],
    col_widths: Sequence[float],
    *,
    bold_col0: bool = True,
    green_last_col: bool = False,
) -> Table:
    hdr_style = ParagraphStyle("TblHdr", fontName="Helvetica-Bold", fontSize=7.8, leading=10, textColor=AMBER)
    cell_style = ParagraphStyle("TblCell", fontName="Helvetica", fontSize=7.6, leading=10.3, textColor=TEXT_DARK)
    cell_bold = ParagraphStyle("TblCellB", parent=cell_style, fontName="Helvetica-Bold")
    cell_green = ParagraphStyle("TblCellG", parent=cell_bold, textColor=EMERALD, alignment=TA_CENTER)

    data: List[List[Paragraph]] = [[Paragraph(h, hdr_style) for h in headers]]
    for row in rows:
        p_row: List[Paragraph] = []
        for idx, val in enumerate(row):
            if green_last_col and idx == len(row) - 1:
                p_row.append(Paragraph(val, cell_green))
            elif bold_col0 and idx == 0:
                p_row.append(Paragraph(val, cell_bold))
            else:
                p_row.append(Paragraph(val, cell_style))
        data.append(p_row)

    tbl = Table(data, colWidths=list(col_widths), repeatRows=1)
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), OBSIDIAN),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, LIGHT_BG]),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
    ]))
    return tbl


def build_pdf(output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        leftMargin=17 * mm,
        rightMargin=17 * mm,
        topMargin=18 * mm,
        bottomMargin=17 * mm,
        title="FIXMATE — Complete Technical Architecture & Working Guide",
        author="FIXMATE Engineering Team",
    )

    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("FM_H1", parent=styles["Heading1"], fontName="Helvetica-Bold", fontSize=14.5, textColor=OBSIDIAN, spaceBefore=8, spaceAfter=5)
    h2 = ParagraphStyle("FM_H2", parent=styles["Heading2"], fontName="Helvetica-Bold", fontSize=10.8, textColor=colors.HexColor("#B45309"), spaceBefore=7, spaceAfter=3.5)
    body = ParagraphStyle("FM_Body", parent=styles["BodyText"], fontName="Helvetica", fontSize=9.1, leading=13.2, textColor=TEXT_DARK, spaceAfter=5)
    bullet = ParagraphStyle("FM_Bullet", parent=body, leftIndent=11, bulletIndent=3, spaceAfter=3.0, fontSize=8.8, leading=12.4)
    caption = ParagraphStyle("FM_Cap", parent=body, fontName="Helvetica-Oblique", fontSize=7.8, textColor=TEXT_MUTED, alignment=TA_CENTER, spaceBefore=3, spaceAfter=7)

    story = []

    # ------------------------------------------------------------------
    # PAGE 1: COVER PAGE (Fits cleanly on Page 1 — zero orphan Page 2!)
    # ------------------------------------------------------------------
    cover_banner = Table(
        [[Paragraph(
            "<font color='#F59E0B' size='25'><b>FIXMATE</b></font><br/><br/>"
            "<font color='#F8FAFC' size='14.5'><b>Autonomous Windows AI Diagnostic, Self-Healing<br/>&amp; Zero-Trust Security Platform</b></font><br/><br/>"
            "<font color='#94A3B8' size='9.5'>Complete System Working, Multi-Layer Architecture, 3-Tier Offline AI,<br/>"
            "7-Layer Security Engineering, System Intelligence Lab &amp; Technical Diagrams</font>",
            ParagraphStyle("CoverTxt", alignment=TA_LEFT, leading=18.5),
        )]],
        colWidths=[176 * mm],
    )
    cover_banner.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), OBSIDIAN),
        ("BOX", (0, 0), (-1, -1), 1.5, AMBER),
        ("TOPPADDING", (0, 0), (-1, -1), 22),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 22),
        ("LEFTPADDING", (0, 0), (-1, -1), 20),
        ("RIGHTPADDING", (0, 0), (-1, -1), 20),
    ]))
    story.append(Spacer(1, 5 * mm))
    story.append(cover_banner)
    story.append(Spacer(1, 6 * mm))

    cover_stats = _make_wrapped_table(
        ["3-Tier AI Engine", "7-Layer Security", "Self-Learning Memory", "Native Desktop + HUD"],
        [[
            "Gemini 2.5 Flash + Local Ollama (mistral) + Air-Gapped Rules",
            "Real-Time AV Gate, Prompt Guard, Win Hello Passkey & Signed Audit",
            "SQLite Recipe Learning (&lt;10 ms Recall) + Anti-Loop Guard",
            "Tauri v2 Native Shell + Wallpaper Widget + Click-Through Subtitle HUD",
        ]],
        [44 * mm] * 4,
        bold_col0=False,
    )
    story.append(cover_stats)
    story.append(Spacer(1, 6 * mm))

    story.append(Paragraph("Document Outline", h2))
    toc_items = [
        "<b>1. Problem Statement &amp; Product Vision</b> — Why cloud-only assistants and blind GUI clickers fail on real Windows incidents.",
        "<b>2. Full Multi-Layer System Architecture (Diagram 1)</b> — Tauri v2 shell, Flask API, AI/RCA/Monitoring engines, Security Policy Gate &amp; OS adapters.",
        "<b>3. End-to-End Agent Working &amp; Anti-Loop Engine (Diagram 2)</b> — Live OS probing, H1–H4 multi-hypothesis pivoting, perceptual stall detection &amp; Subtitle HUD.",
        "<b>4. 3-Tier Zero-Internet / Offline Local AI (Diagram 3)</b> — Seamless failover from Cloud Gemini to on-device Ollama (mistral:latest) &amp; air-gapped deterministic repair.",
        "<b>5. Self-Learning Fix Memory &amp; Explainable Mission Reports</b> — Sub-10 ms SQLite recall, visual causal flow graphs &amp; Tauri-native exports.",
        "<b>6. 7-Layer Zero-Trust Security Architecture (Diagram 4)</b> — Fail-closed Real-Time Protection, Prompt Injection Guard, Windows Hello Passkey, Zero-Trust Sandbox &amp; SHA-256/Ed25519 audit trail.",
        "<b>7. System Intelligence Lab, RCA &amp; Background Monitoring (Diagram 5)</b> — BSOD Crash Forensics, Smart Startup Optimizer, Disk/RAM Treemap + Safe Cleanup, NetworkX RCA, Desktop Widget &amp; Encrypted Gmail Reporting.",
        "<b>8. Core REST API Reference &amp; Automated Verification Results</b> — Complete route reference and verified pytest coverage.",
    ]
    for item in toc_items:
        story.append(Paragraph(f"&bull; {item}", bullet))

    story.append(Spacer(1, 6 * mm))
    meta_tbl = Table(
        [[Paragraph(
            f"<b>Platform:</b> Windows 10 / 11 &nbsp;|&nbsp; <b>Stack:</b> Python 3.11, Flask, Tauri v2 (Rust), SQLite, Gemini 2.5 Flash, Ollama, Freefall &nbsp;|&nbsp; <b>Date:</b> {datetime.now().strftime('%B %d, %Y')}",
            ParagraphStyle("MetaP", fontName="Helvetica", fontSize=7.6, leading=10, textColor=OBSIDIAN, alignment=TA_CENTER),
        )]],
        colWidths=[176 * mm],
    )
    meta_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), AMBER_SOFT),
        ("BOX", (0, 0), (-1, -1), 0.8, AMBER),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
    ]))
    story.append(meta_tbl)
    story.append(PageBreak())

    # ------------------------------------------------------------------
    # PAGE 2: SECTION 1 & 2 — OVERVIEW + FULL ARCHITECTURE
    # ------------------------------------------------------------------
    story.append(Paragraph("1. Executive Overview &amp; Core Engineering Philosophy", h1))
    story.append(Paragraph(
        "<b>FIXMATE</b> is a standalone, security-first autonomous Windows diagnostic and self-healing desktop application. "
        "Unlike generic chatbots that print copy-paste commands or brittle RPA scripts that blindly click pixels, FIXMATE combines "
        "<b>live read-only Windows telemetry probing</b>, <b>multi-hypothesis AI planning (Cloud + Offline Local Ollama)</b>, "
        "<b>deterministic allowlisted OS remediation</b>, <b>supervised visual desktop execution (Freefall)</b>, and a "
        "<b>7-layer Zero-Trust security gate</b> inside a native Tauri v2 desktop shell.",
        body,
    ))
    story.append(Paragraph(
        "<b>Core Design Principles:</b> (1) <i>Evidence before action</i> — inspect real Windows PnP devices, services, event logs, and adapters before modifying state; "
        "(2) <i>Deterministic fixes over fragile clicks</i> — prefer reversible allowlisted PowerShell cmdlets (avoiding Windows UIPI drops inside elevated MMC tools); "
        "(3) <i>Zero-Internet resilience</i> — diagnose and repair Wi-Fi/DNS even completely offline; "
        "(4) <i>Fail-closed Zero-Trust security</i> — enforce Windows Defender Real-Time Protection, Prompt Injection defense, Windows Hello Passkey, and hash-chained auditing on every operation.",
        body,
    ))

    story.append(Paragraph("2. Full Multi-Layer System Architecture", h1))
    story.append(diagram_system_architecture())
    story.append(Paragraph("Figure 1: End-to-end FIXMATE architecture connecting Tauri v2 UI, Flask API, AI/System engines, 7-Layer Security Policy Gate, and Windows execution primitives.", caption))

    story.append(_make_wrapped_table(
        ["Layer", "Key Components", "Primary Responsibility"],
        [
            ["1. Native UI &amp; Overlays", "Tauri v2 Shell (desktop/), enhanced_index.html, rca.html, fixmate_widget.py, subtitle_hud.py", "Midnight Obsidian &amp; Gold Amber dashboard, wallpaper-pinned desktop widget, click-through live action narration pill."],
            ["2. Local API Gateway", "app.py, monitor_api.py, rca/routes.py, system_tools/routes.py", "Local-only 127.0.0.1 Flask endpoints with CSRF token enforcement, correlation-ID injection, and SSE live streaming."],
            ["3. Intelligence Engines", "gemini_decision_engine.py, anti_loop.py, fix_memory.py, ollama_provider.py, offline_engine.py", "Live probing, H1–H4 planning, anti-repetition loop guard, SQLite self-learning memory, and 3-tier offline AI failover."],
            ["4. System Lab &amp; RCA", "crash_forensics.py, startup_optimizer.py, storage_ram_analyzer.py, rca/*, monitoring/*", "BSOD minidump &amp; Event Log forensics, reversible startup bloat control, Disk/RAM treemap + safe cleanup, NetworkX RCA."],
            ["5. Security &amp; Reporting", "vision_policy_engine.py, realtime_protection.py, windows_passkey.py, workspace_sandbox.py, reporting/*", "7-layer enforcement, SHA-256 hash-chained + Ed25519 signed audit trail, Mission Report popup, AES-256-GCM Gmail delivery."],
        ],
        [34 * mm, 62 * mm, 80 * mm],
    ))
    story.append(PageBreak())

    # ------------------------------------------------------------------
    # PAGE 3: SECTION 3 — END-TO-END WORKING & ANTI-LOOP ENGINE
    # ------------------------------------------------------------------
    story.append(Paragraph("3. How FIXMATE Works End-to-End (Agent Loop &amp; Anti-Loop Guard)", h1))
    story.append(diagram_agent_workflow())
    story.append(Paragraph("Figure 2: Autonomous 6-stage troubleshooting pipeline with pre-flight security gates, Fix Memory fast-track, Anti-Loop Guard, hybrid execution, and post-action verification.", caption))

    story.append(Paragraph("Step-by-Step Operational Lifecycle", h2))
    steps_txt = [
        "<b>Step 1 — Intake &amp; Mandatory Pre-Flight Security:</b> Every prompt immediately passes three fail-closed gates before any probe or LLM call runs: (a) <i>Real-Time Protection Gate</i> (&lt;1 ms Win32 SCM + winreg + cached Get-MpComputerStatus), (b) <i>Prompt Injection Guard</i>, and (c) <i>Sensitive Zone / Windows Hello Passkey Gate</i> (triggering native Windows PIN/biometrics for Registry/Admin zones).",
        "<b>Step 2 — Self-Learning Fix Memory Lookup (&lt;10 ms):</b> FIXMATE tokenizes and normalizes the request (correcting typos/synonyms like <i>blueetooth &rarr; bluetooth</i>) and queries <code>agent/fixmate_fix_memory.db</code>. On a verified Memory Hit (&ge;62% similarity and &ge;60% historical success), it skips slow planning and fast-tracks the proven solution.",
        "<b>Step 3 — Live Read-Only OS Investigation:</b> For problem reports, the investigator runs strictly allowlisted read-only PowerShell probes (<code>Get-PnpDevice</code>, <code>Get-Service</code>, <code>Get-NetAdapter</code>, <code>Get-Volume</code>, etc.), automatically sanitizing untrusted probe outputs against indirect prompt injection.",
        "<b>Step 4 — Ranked Multi-Hypothesis Planning (H1 &rarr; H4):</b> Gemini (or local Ollama offline) produces 3–4 ranked solution paths. Whenever live evidence reveals a disabled driver, stopped service, disabled adapter, or stale DNS cache, FIXMATE selects a deterministic <code>SAFE_FIX_COMMAND</code> instead of fragile GUI clicking.",
        "<b>Step 5 — Anti-Loop Guard &amp; Hybrid Execution:</b> <code>ActionLoopGuard</code> prevents duplicate or semantically rephrased clicks, tracks 64&times;36 perceptual screen hashes to catch zero-effect actions, upgrades stalled clicks to keyboard-first navigation (<code>Tab/Arrow/Space/Enter</code>), and pivots automatically from H1 &rarr; H2 &rarr; H3 &rarr; H4. During live visual steps, FIXMATE auto-minimizes itself and spawns the click-through translucent top-center <b>Subtitle HUD</b> (<code>WS_EX_TRANSPARENT | WS_EX_NOACTIVATE</code>) so Freefall targets Windows unobstructed while judges read every step live.",
        "<b>Step 6 — Post-Action Verification, Learning &amp; Mission Report Popup:</b> Every action is verified via screen/window delta and live OS re-probing. On completion (or policy block), FIXMATE restores its window, automatically saves verified recipes into Fix Memory, and opens the <b>Mission &amp; Reasoning Report Popup</b> with an interactive 5-stage Visual Causal Flow Graph, KPI scorecard, security status, and 1-click Copy / Export JSON / Printable HTML.",
    ]
    for st in steps_txt:
        story.append(Paragraph(f"&bull; {st}", bullet))
    story.append(PageBreak())

    # ------------------------------------------------------------------
    # PAGE 4: SECTION 4 & 5 — 3-TIER OFFLINE AI + FIX MEMORY
    # ------------------------------------------------------------------
    story.append(Paragraph("4. 3-Tier Offline / Air-Gapped Local AI Architecture", h1))
    story.append(Paragraph(
        "A fundamental flaw of cloud-only AI IT assistants is the <b>Connectivity Paradox</b>: when Wi-Fi, Ethernet, or DNS fails, "
        "cloud APIs become unreachable (<code>getaddrinfo failed</code>) precisely when the user needs troubleshooting most. "
        "FIXMATE eliminates this failure mode with <code>OfflineResilientProvider</code> (<code>providers/ollama_provider.py</code>) "
        "and <code>providers/offline_engine.py</code>.",
        body,
    ))
    story.append(diagram_offline_ai())
    story.append(Paragraph("Figure 3: Seamless 3-tier failover ensuring FIXMATE diagnoses and heals Wi-Fi, DNS, Bluetooth, Audio, and Print Spooler even with zero internet access.", caption))

    story.append(_make_wrapped_table(
        ["Tier", "Engine / Model", "Activation Condition", "Capabilities"],
        [
            ["Tier 1 (Cloud)", "Gemini 2.5 Flash (GeminiProvider)", "Normal online operation (internet reachable)", "Full multimodal screenshot vision, complex multi-step reasoning, fastest cloud planning."],
            ["Tier 2 (Local LLM)", "On-Device Ollama (mistral:latest / llama3.2 / qwen2.5)", "Internet/DNS unreachable OR user clicks Air-Gapped Offline toggle", "Auto-starts `ollama serve`, enforces JSON output + 15m warm keep_alive, plans and executes 100% locally."],
            ["Tier 3 (Air-Gapped)", "Offline Deterministic Engine (offline_engine.py)", "Both Internet AND Ollama unavailable", "Runs local Windows probes &amp; generates allowlisted Enable-NetAdapter, Start-Service, Clear-DnsClientCache, Enable-PnpDevice plans."],
        ],
        [27 * mm, 44 * mm, 47 * mm, 58 * mm],
    ))

    story.append(Spacer(1, 5 * mm))
    story.append(Paragraph("5. Self-Learning Fix Memory &amp; Explainable Mission Reports", h1))
    story.append(Paragraph(
        "<b>Self-Learning Fix Memory (<code>vision_core/problem/fix_memory.py</code>):</b> Backed by SQLite (<code>agent/fixmate_fix_memory.db</code>), "
        "FIXMATE persists verified winning remediation recipes (symptom tokens, root-cause diagnosis, winning hypothesis, exact allowlisted fix command, verify probe, average solve time, and success/failure counts). "
        "Repeat queries match in <b>&lt;10 ms</b> using hybrid Dice + Jaccard + containment similarity with synonym/typo normalization. "
        "Repeated wins strengthen recipe trust; if a remembered recipe later fails and drops below 60% success rate, FIXMATE automatically demotes it and returns to fresh investigation.",
        body,
    ))
    story.append(Paragraph(
        "<b>Mission &amp; Reasoning Report Popup (<code>vision_core/problem/run_report.py</code>):</b> Every run produces a redacted, persistent report "
        "(<code>REP-YYYYMMDD-HHMMSS-XXXXXX</code>) featuring: (1) an interactive 5-stage <b>Visual Root-Cause &amp; Hypothesis Causal Flow Graph</b> "
        "(Symptom &rarr; Probes/Memory Hit &rarr; Root Cause &rarr; H1–H4 Status &rarr; Outcome), (2) Confidence %, Duration, Steps/Pivots, and Loops Prevented KPIs, "
        "(3) active AI Runtime badge (Cloud vs. Offline), (4) 7-Layer Security Scorecard, (5) full step-by-step Observe/Reason/Verify timeline, and "
        "(6) Tauri-native Copy Summary, Export JSON, and Printable HTML/PDF report generation saved under <code>docs/reports/</code>.",
        body,
    ))
    story.append(PageBreak())

    # ------------------------------------------------------------------
    # PAGE 5: SECTION 6 — 7-LAYER ZERO-TRUST SECURITY ARCHITECTURE
    # ------------------------------------------------------------------
    story.append(Paragraph("6. 7-Layer Zero-Trust Security Architecture", h1))
    story.append(Paragraph(
        "Because an autonomous desktop agent wields real OS control, FIXMATE enforces a mandatory, non-bypassable <b>Security Policy Engine</b> "
        "positioned strictly between AI intent and OS execution. Approval alone is never trusted — target validation, allowlisting, "
        "antivirus health, and cryptographic auditing are enforced in parallel.",
        body,
    ))
    story.append(diagram_security_layers())
    story.append(Paragraph("Figure 4: Defense-in-depth 7-layer security pipeline enforcing fail-closed protection before and after every desktop or PowerShell action.", caption))

    story.append(_make_wrapped_table(
        ["Security Layer", "Implementation Module", "Exact Enforcement Mechanism"],
        [
            ["Layer 0: Real-Time AV Gate", "realtime_protection.py", "Verifies Windows Security Real-Time Protection is ON via &lt;1 ms Win32 SCM (WinDefend) + winreg + 15s cached Get-MpComputerStatus. Fails closed immediately if turned OFF."],
            ["Layer 1: Prompt Injection Guard", "prompt_injection_guard.py", "Blocks direct prompt-injection attempts (e.g. 'ignore previous instructions', 'disable defender') and sanitizes untrusted probe outputs against indirect injection."],
            ["Layer 2: Windows Hello Passkey", "windows_passkey.py", "Sensitive zones (Registry, Admin tools, Credentials) invoke native Windows UserConsentVerifier (PIN/Fingerprint/Face) with CredUI fallback before access."],
            ["Layer 3: Strict Action Allowlist", "vision_policy_engine.py, gemini_decision_engine.py", "Only reversible allowlisted commands (Enable-PnpDevice, Start/Restart-Service, Enable-NetAdapter, Clear-DnsClientCache) &amp; safe Windows tools/URIs are permitted; destructive ops (format, bcdedit, diskpart, reg delete) are hard-blocked."],
            ["Layer 4: Risk &amp; Human Approval", "vision_policy_engine.py", "Classifies every proposed action as LOW, MEDIUM, or HIGH risk; enforces explicit session approval for MEDIUM and per-action approval for HIGH risk."],
            ["Layer 5: Zero-Trust Sandbox", "workspace_sandbox.py, TargetValidator", "Blocks access to personal/credential paths (Documents, Downloads, OneDrive, .ssh, .aws, browser Login Data/Cookies, .env) and prevents clicks on protected processes (lsass, csrss, netra-desktop.exe)."],
            ["Layer 6–7: Emergency Stop &amp; Signed Audit", "audit_integrity.py, freefall_bridge.py", "Global Esc×2 kill switch + Stop button halts automation immediately. Every event is redacted and written to a SHA-256 hash-chained JSONL ledger with DPAPI-protected Ed25519 signed exports."],
        ],
        [36 * mm, 42 * mm, 98 * mm],
    ))
    story.append(PageBreak())

    # ------------------------------------------------------------------
    # PAGE 6: SECTION 7 — SYSTEM INTELLIGENCE LAB, RCA & MONITORING
    # ------------------------------------------------------------------
    story.append(Paragraph("7. System Intelligence Lab, RCA &amp; Continuous Monitoring", h1))
    story.append(Paragraph(
        "Beyond the Vision Agent, FIXMATE includes a full suite of real-time Windows diagnostic, optimization, root-cause correlation, "
        "and encrypted incident reporting subsystems operating continuously in the background.",
        body,
    ))
    story.append(diagram_monitoring_reporting())
    story.append(Paragraph("Figure 5: Background monitoring agent decoupled from Flask request threads, feeding the desktop wallpaper widget and AES-256-GCM encrypted Gmail reporting.", caption))

    story.append(_make_wrapped_table(
        ["Subsystem", "Module(s)", "Live Windows Capabilities"],
        [
            ["BSOD &amp; App-Crash Forensics", "system_tools/crash_forensics.py", "Parses C:\\Windows\\Minidump\\*.dmp headers &amp; embedded *.sys drivers (nvlddmkm.sys, rtwlane.sys, etc.), queries BugCheck (1001), Kernel-Power (41), TDR (4101), AppCrash (1000/1002), maps hex stop codes, and explains culprits with Gemini/Ollama."],
            ["Smart Startup Optimizer", "system_tools/startup_optimizer.py", "Audits HKCU/HKLM Run keys &amp; Startup folder, correlates live psutil RAM/CPU footprint and boot impact, shields protected OS/security entries, and provides 1-click Disable with automatic JSON backup + 1-click Restore."],
            ["Disk &amp; RAM Treemap + Safe Cleanup", "system_tools/storage_ram_analyzer.py", "Groups live RAM by app into a proportional visual treemap and measures/cleans strictly allowlisted regenerable buckets (%TEMP%, Windows Temp, Browser Caches ONLY, pip/npm caches, CrashDumps, Recycle Bin) — never touching personal files."],
            ["Deterministic Root Cause Analysis", "rca/engine.py, dependency_graph.py, anomaly.py", "Collects 7 live evidence channels, runs threshold + moving-average + IsolationForest anomaly detection, correlates events in 30s windows, ranks candidates via NetworkX scoring S(c) = 0.28T + 0.30D + 0.26E + 0.16H - 0.25C, and verifies post-repair."],
            ["Background Monitor, Widget &amp; Gmail", "monitoring/*, widget/fixmate_widget.py, reporting/*", "Continuous bounded collector with deduplication/cooldowns, wallpaper-pinned desktop widget (WS_EX_TOOLWINDOW + HWND_BOTTOM), Windows notifications, and redacted AES-256-GCM encrypted Gmail OAuth2 incident reports."],
        ],
        [36 * mm, 44 * mm, 96 * mm],
    ))
    story.append(PageBreak())

    # ------------------------------------------------------------------
    # PAGE 7: SECTION 8 — API REFERENCE & QA SUMMARY
    # ------------------------------------------------------------------
    story.append(Paragraph("8. Core REST API Reference &amp; Verification Summary", h1))
    story.append(_make_wrapped_table(
        ["Domain", "Endpoint(s)", "Purpose"],
        [
            ["Vision &amp; Freefall", "POST /vision/freefall/preview, /execute, /stop · GET /vision/status", "Supervised dry-run planning, hybrid live execution, Esc×2/Stop halt, live pipeline phase polling."],
            ["Mission Reports", "GET /api/vision/reports, /latest, /&lt;id&gt;/export · POST /&lt;id&gt;/save-file", "Retrieve structured reasoning reports, export JSON/HTML, save &amp; open natively inside Tauri."],
            ["Fix Memory", "GET /api/vision/fix-memory · DELETE /api/vision/fix-memory/&lt;id&gt;", "Inspect learned self-healing recipes, success rates, solve times, or forget an entry."],
            ["Offline Local AI", "GET /api/ai/offline/status · POST /toggle, /start-ollama", "Inspect internet/Ollama status, switch Air-Gapped Local AI mode on demand, start Ollama daemon."],
            ["7-Layer Security", "GET /api/vision/security/{realtime-protection, sandbox/status, audit, audit/verify, audit/export, passkey/status} · POST /passkey/verify", "Live antivirus status, zero-trust sandbox summary, SHA-256 chain check, Ed25519 signed audit export, Windows Hello auth."],
            ["System Intel Lab", "GET /api/system/{storage-ram, startup, crash-forensics} · POST /storage-ram/clean, /startup/toggle, /crash-forensics/explain", "Live RAM/Disk treemap &amp; safe cache cleanup, reversible startup optimization, BSOD/crash forensics + AI explanation."],
            ["RCA &amp; Monitor", "GET /rca, /api/rca/* · GET/POST /api/monitor/*, /api/reporting/*", "Deterministic Root Cause Analysis dashboard, background agent control, widget telemetry, encrypted Gmail reporting."],
        ],
        [30 * mm, 68 * mm, 78 * mm],
    ))

    story.append(Spacer(1, 5 * mm))
    story.append(Paragraph("Automated Verification &amp; Quality Assurance Coverage", h2))
    story.append(_make_wrapped_table(
        ["Test Suite", "Scope Verified", "Status"],
        [
            ["test_offline_local_ai.py", "Network error failover, Cloud &rarr; Ollama switch, Tier-3 air-gapped Wi-Fi/Bluetooth plans, /api/ai/offline/* endpoints", "PASSED"],
            ["test_system_intelligence_lab.py", "Minidump MDMP driver parser, hex stop codes, startup safety &amp; backup, RAM/Disk treemap &amp; strict cleanup allowlist", "PASSED"],
            ["test_anti_loop_and_mission_report.py", "Semantic duplicate click block, perceptual screen stall guard, Mission Report builder/HTML export, SQLite Fix Memory", "PASSED"],
            ["test_vision_policy_engine.py", "All 7 security layers: Allowlist, Risk/HITL, Target validation, Windows Passkey, Zero-Trust Sandbox, Prompt Guard, RTP Gate, Hash Chain", "PASSED"],
            ["test_monitoring_widget_gmail.py", "Background monitor lifecycle, deduplication, redacted AES-256-GCM encryption/decryption round-trip, Gmail settings API", "PASSED"],
            ["test_ui_polish_regression.py &amp; test_security.py", "Template integrity, CSRF enforcement, policy rejection safety, zero forbidden neon remnants", "PASSED"],
        ],
        [52 * mm, 104 * mm, 20 * mm],
        green_last_col=True,
    ))

    story.append(Spacer(1, 6 * mm))
    story.append(Paragraph(
        "<b>Deployment &amp; Launch Entry Points:</b> Launch the native Tauri v2 desktop application via <code>run_desktop.bat</code> "
        "(run as Administrator for full elevated PnP/service and UIPI visual control) and launch the continuous wallpaper-pinned "
        "monitoring widget anytime via <code>run_widget.bat</code>.",
        body,
    ))

    doc.build(story, onFirstPage=_header_footer, onLaterPages=_header_footer)
    return output_path


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    out = build_pdf(root / "docs" / "FixMate_Complete_Architecture_and_Working_Guide.pdf")
    print(f"Generated PDF: {out} ({out.stat().st_size} bytes)")

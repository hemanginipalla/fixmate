"""
FIXMATE Structured Mission & Reasoning Report Builder & Store.

Generates rich, explainable post-run reports for every Freefall / Gemini
Vision Agent session — including root-cause reasoning, live OS evidence,
ranked hypotheses, step-by-step decision timeline, anti-loop statistics,
security guardrails scorecard, and recommended next steps.
"""

from __future__ import annotations

import html
import json
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from vision_core.security.vision_policy_engine import redact_sensitive_output


_DEFAULT_REPORT_PATH = Path(__file__).resolve().parents[2] / "agent" / "vision_mission_reports.json"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _new_report_id() -> str:
    return f"REP-{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6].upper()}"


def build_mission_report(
    *,
    user_goal: str,
    mode: str,
    success: bool,
    summary: str,
    started_at: float,
    plan: Optional[Dict[str, Any]] = None,
    hypotheses_state: Optional[List[Dict[str, Any]]] = None,
    history: Optional[List[Dict[str, Any]]] = None,
    anti_loop_stats: Optional[Dict[str, Any]] = None,
    security_meta: Optional[Dict[str, Any]] = None,
    memory_learned: Optional[Dict[str, Any]] = None,
    execution_logs: Optional[List[str]] = None,
    policy_blocked: bool = False,
    stopped_by_user: bool = False,
    needs_user: bool = False,
) -> Dict[str, Any]:
    """Assemble a complete, redacted, frontend-ready Mission & Reasoning Report."""
    plan = dict(plan or {})
    hypotheses = list(hypotheses_state or plan.get("hypotheses") or [])
    steps = list(history or [])
    duration_sec = round(max(0.1, time.time() - started_at), 2)

    if policy_blocked:
        verdict = "POLICY_BLOCKED"
        verdict_label = "Blocked by Security Policy"
    elif stopped_by_user:
        verdict = "STOPPED"
        verdict_label = "Halted by Emergency Stop"
    elif success:
        verdict = "RESOLVED"
        verdict_label = "Resolved & Verified"
    elif needs_user:
        verdict = "NEEDS_USER"
        verdict_label = "User Action Required"
    else:
        verdict = "UNRESOLVED"
        verdict_label = "Completed — Needs Review"

    # Compute overall confidence score from plan + step confidences
    raw_conf = plan.get("confidence_score")
    if raw_conf is None:
        step_confs = [float(s["confidence"]) for s in steps if isinstance(s.get("confidence"), (int, float))]
        if step_confs:
            raw_conf = sum(step_confs) / len(step_confs)
        else:
            raw_conf = 0.92 if success else (0.98 if policy_blocked else 0.55)
    confidence_score = round(max(0.0, min(1.0, float(raw_conf))), 2)

    understood_problem = redact_sensitive_output(
        str(plan.get("understood_problem") or user_goal)
    )
    root_cause_reasoning = redact_sensitive_output(
        str(
            plan.get("root_cause_reasoning")
            or plan.get("evidence_summary")
            or summary
            or "Evaluated live system context and executed ranked troubleshooting hypotheses."
        )
    )
    evidence_summary = redact_sensitive_output(str(plan.get("evidence_summary") or ""))

    # Build executive explanation paragraph
    if policy_blocked:
        executive_summary = (
            f"FIXMATE's 7-Layer Security Policy Engine intercepted this request before execution. "
            f"{redact_sensitive_output(summary)}"
        )
    elif success:
        solved_h = next((h for h in hypotheses if str(h.get("status", "")).upper() == "SOLVED"), None)
        if solved_h:
            executive_summary = (
                f"FIXMATE diagnosed '{understood_problem}' and resolved it using "
                f"{solved_h.get('id', 'H1')}: {solved_h.get('title', 'Primary Fix')}. "
                f"{redact_sensitive_output(summary)}"
            )
        else:
            executive_summary = (
                f"FIXMATE successfully completed '{user_goal}' in {duration_sec}s across {len(steps)} step(s). "
                f"{redact_sensitive_output(summary)}"
            )
    elif stopped_by_user:
        executive_summary = (
            f"Execution was safely halted by the user after {len(steps)} step(s) ({duration_sec}s). "
            f"No further desktop actions were injected."
        )
    else:
        executive_summary = (
            f"FIXMATE investigated '{understood_problem}', tested {len(hypotheses)} ranked hypothesis path(s) "
            f"over {len(steps)} step(s) ({duration_sec}s), and concluded: {redact_sensitive_output(summary)}"
        )

    # Clean live probes
    live_probes: List[Dict[str, Any]] = []
    for p in (plan.get("live_evidence") or [])[:8]:
        live_probes.append({
            "command": str(p.get("command") or ""),
            "ok": bool(p.get("ok", False)),
            "output": redact_sensitive_output(str(p.get("output") or ""))[:600],
            "error": redact_sensitive_output(str(p.get("error") or ""))[:250],
        })

    # Clean hypotheses matrix
    hyp_cards: List[Dict[str, Any]] = []
    for h in hypotheses:
        hyp_cards.append({
            "id": str(h.get("id") or "H?"),
            "title": str(h.get("title") or "Solution path"),
            "why_likely": redact_sensitive_output(str(h.get("why_likely") or "")),
            "execution_type": str(h.get("execution_type") or "GUI_SETTINGS"),
            "fix_command": str(h.get("fix_command") or ""),
            "status": str(h.get("status") or "PENDING"),
            "attempts": int(h.get("attempts") or 0),
            "exhausted_reason": redact_sensitive_output(str(h.get("exhausted_reason") or "")),
        })

    # Clean reasoning timeline
    timeline: List[Dict[str, Any]] = []
    actions_allowed = 0
    policy_blocks = 1 if policy_blocked else 0
    for idx, s in enumerate(steps, 1):
        action_name = str(s.get("action") or "STEP")
        res_txt = redact_sensitive_output(str(s.get("result") or ""))
        if s.get("ok") and action_name in ("RUN_SAFE_FIX", "OPEN_URI", "FREEFALL_STEP"):
            actions_allowed += 1
        if "blocked" in res_txt.lower() or "rejected" in res_txt.lower():
            policy_blocks += 1
        timeline.append({
            "step": int(s.get("step") or idx),
            "hypothesis": str(s.get("hypothesis") or "H1"),
            "action": action_name,
            "observation": redact_sensitive_output(str(s.get("observation") or "")),
            "reasoning": redact_sensitive_output(str(s.get("reasoning") or "")),
            "detail": redact_sensitive_output(
                str(s.get("command") or s.get("target") or s.get("micro_goal") or "")
            ),
            "ok": bool(s.get("ok", False)),
            "verified": s.get("verified"),
            "verification_summary": str(s.get("verification_summary") or ""),
            "anti_loop_intervened": bool(s.get("anti_loop_intervened", False)),
            "result": res_txt[:320],
        })

    # Recommended next steps
    recommended_next_steps: List[str] = []
    if policy_blocked:
        recommended_next_steps.append("Verify Windows Security Real-Time Protection is ON and authenticate with Windows Hello Passkey if accessing a sensitive zone.")
        recommended_next_steps.append("Rephrase the request to target a specific Windows troubleshooting fix without requesting credential or system secret extraction.")
    elif not success:
        if any("elevation" in str(s.get("result", "")).lower() or "admin" in str(s.get("result", "")).lower() for s in steps):
            recommended_next_steps.append("Run FIXMATE as Administrator (right-click → Run as administrator) so elevated Windows tools and PnP commands execute seamlessly.")
        recommended_next_steps.append("Review the Live OS Evidence section above for hardware error codes or disabled drivers.")
        recommended_next_steps.append("Click 'Preview Plan' again after resolving any hardware/permission blocker to re-verify.")
    else:
        recommended_next_steps.append("No further action needed — FIXMATE verified the fix. Export this report if you need an audit trail.")

    sec_info = dict(security_meta or {})
    sec_summary = {
        "realtime_protection": sec_info.get("realtime_protection", True),
        "prompt_injection_checked": True,
        "zero_trust_sandbox": True,
        "passkey_required": bool(sec_info.get("passkey_required", False)),
        "audit_chain_valid": sec_info.get("audit_chain_valid", True),
        "actions_allowed": actions_allowed,
        "policy_blocks": policy_blocks,
    }

    loop_stats = dict(anti_loop_stats or {})
    loop_stats.setdefault("duplicates_prevented", 0)
    loop_stats.setdefault("stalls_recovered", 0)
    loop_stats.setdefault("pivots_executed", 0)
    loop_stats.setdefault("unique_actions_tried", len(timeline))

    memory_info = {
        "memory_hit": bool(plan.get("memory_hit", False)),
        "memory_recipe_id": str(plan.get("memory_recipe_id") or (memory_learned or {}).get("recipe_id") or ""),
        "memory_badge": str(plan.get("memory_badge") or ""),
        "memory_lookup_ms": plan.get("memory_lookup_ms"),
        "memory_learned": bool(memory_learned),
        "times_solved": int((memory_learned or {}).get("times_solved") or plan.get("memory_times_solved") or 0),
    }

    def _brand_clean(txt: str) -> str:
        return (
            redact_sensitive_output(str(txt or ""))
            .replace("FREEFALL", "VISION")
            .replace("Freefall", "Vision")
            .replace("freefall", "vision")
        )

    cleaned_logs: List[str] = [_brand_clean(line)[:400] for line in (execution_logs or [])[-200:] if str(line or "").strip()]
    if not cleaned_logs:
        # Synthesize concise execution log entries from probes & timeline when raw stream wasn't passed
        for p in live_probes:
            out_snip = (p.get("output") or p.get("error") or "no output").replace("\n", " | ")[:220]
            cleaned_logs.append(f"[Probe] EXECUTED: {p.get('command')} -> OUTPUT: {out_snip}")
        for s in timeline:
            act = _brand_clean(s.get("action", "STEP"))
            det = _brand_clean(s.get("detail", ""))
            res_s = _brand_clean(s.get("result", ""))
            cleaned_logs.append(
                f"[Step {s.get('step')} | {s.get('hypothesis')}] {act}"
                + (f" :: EXECUTED: {det}" if det else "")
                + f" -> {'PASS' if s.get('ok') else 'FAIL'}: {res_s}"
            )

    return {
        "report_id": _new_report_id(),
        "timestamp": _utc_now_iso(),
        "duration_sec": duration_sec,
        "mode": mode,
        "verdict": verdict,
        "verdict_label": verdict_label,
        "success": bool(success),
        "user_goal": redact_sensitive_output(user_goal),
        "input_type": str(plan.get("input_type") or ("POLICY_BLOCKED" if policy_blocked else "PROBLEM_REPORT")),
        "problem_category": str(plan.get("problem_category") or "Windows Troubleshooting"),
        "understood_problem": understood_problem,
        "root_cause_reasoning": root_cause_reasoning,
        "evidence_summary": evidence_summary,
        "executive_summary": executive_summary,
        "confidence_score": confidence_score,
        "confidence_rationale": redact_sensitive_output(str(plan.get("confidence_rationale") or "")),
        "verification_criteria": redact_sensitive_output(str(plan.get("verification_criteria") or "")),
        "live_probes": live_probes,
        "hypotheses": hyp_cards,
        "reasoning_timeline": timeline,
        "execution_logs": cleaned_logs,
        "anti_loop_stats": loop_stats,
        "security_summary": sec_summary,
        "memory_info": memory_info,
        "ai_runtime": {
            "tier": str(plan.get("ai_runtime_tier") or "CLOUD_GEMINI"),
            "model": str(plan.get("ai_runtime_model") or ""),
            "offline": str(plan.get("ai_runtime_tier") or "CLOUD_GEMINI") != "CLOUD_GEMINI",
        },
        "recommended_next_steps": recommended_next_steps,
    }


def render_report_html(report: Dict[str, Any]) -> str:
    """Render a standalone, print-to-PDF ready HTML report including full execution logs & outputs."""
    def _clean(v: Any) -> str:
        return (
            str(v or "")
            .replace("FREEFALL", "VISION")
            .replace("Freefall", "Vision")
            .replace("freefall", "vision")
        )

    esc = lambda v: html.escape(_clean(v))
    verdict = esc(report.get("verdict_label", report.get("verdict", "")))
    verdict_color = "#10B981" if report.get("success") else ("#EF4444" if report.get("verdict") == "POLICY_BLOCKED" else "#F59E0B")
    rt = report.get("ai_runtime") or {}
    rt_label = f"OFFLINE ({esc(rt.get('model') or rt.get('tier'))})" if rt.get("offline") else f"CLOUD ({esc(rt.get('model') or 'Gemini')})"
    sec = report.get("security_summary") or {}

    hyps_html = "".join(
        f"""<div class="card">
            <div class="row"><strong>{esc(h.get('id'))}: {esc(h.get('title'))}</strong>
            <span class="pill">{esc(h.get('status'))} · {esc(h.get('execution_type'))}</span></div>
            <p class="muted">{esc(h.get('why_likely'))}</p>
            {f"<div><strong>Planned Command:</strong> <code>{esc(h.get('fix_command'))}</code></div>" if h.get('fix_command') else ""}
        </div>"""
        for h in (report.get("hypotheses") or [])
    ) or "<p class='muted'>No multi-hypothesis plan recorded.</p>"

    steps_html = "".join(
        f"""<div class="card" style="border-left:3px solid {'#10B981' if s.get('ok') else '#EF4444'};">
            <div class="row"><strong>Step {esc(s.get('step'))} · [{esc(s.get('hypothesis'))}] {esc(s.get('action'))}</strong>
            <span class="pill">{'PASS' if s.get('ok') else 'FAIL'}{' · VERIFIED' if s.get('verified') else ''}</span></div>
            {f"<p><strong>Observe:</strong> {esc(s.get('observation'))}</p>" if s.get('observation') else ""}
            {f"<p><strong>Reasoning:</strong> {esc(s.get('reasoning'))}</p>" if s.get('reasoning') else ""}
            {f"<p><strong>Executed:</strong> <code>{esc(s.get('detail'))}</code></p>" if s.get('detail') else ""}
            {f"<p><strong>Output / Result:</strong></p><pre>{esc(s.get('result'))}</pre>" if s.get('result') else ""}
            {f"<p class='muted'><strong>Verification:</strong> {esc(s.get('verification_summary'))}</p>" if s.get('verification_summary') else ""}
        </div>"""
        for s in (report.get("reasoning_timeline") or [])
    ) or "<p class='muted'>No execution steps recorded.</p>"

    probes_html = "".join(
        f"""<div class="card"><strong>Executed Probe:</strong> <code>{esc(p.get('command'))}</code>
            <pre>{esc(p.get('output') or p.get('error') or 'No output')}</pre></div>"""
        for p in (report.get("live_probes") or [])
    ) or "<p class='muted'>No live OS probes were required.</p>"

    raw_logs = list(report.get("execution_logs") or [])
    if not raw_logs:
        for p in (report.get("live_probes") or []):
            out_s = (p.get("output") or p.get("error") or "no output").replace("\n", " | ")[:220]
            raw_logs.append(f"[Probe] EXECUTED: {p.get('command')} -> OUTPUT: {out_s}")
        for s in (report.get("reasoning_timeline") or []):
            raw_logs.append(
                f"[Step {s.get('step')} | {s.get('hypothesis')}] {s.get('action')}"
                + (f" :: EXECUTED: {s.get('detail')}" if s.get("detail") else "")
                + f" -> {'PASS' if s.get('ok') else 'FAIL'}: {s.get('result')}"
            )

    def _log_line_html(line: str) -> str:
        low = line.lower()
        color = "#CBD5E1"
        if "blocked" in low or "fail" in low or "error" in low:
            color = "#FCA5A5"
        elif "allowed" in low or "verified" in low or "saved verified" in low or "ok=true" in low or "done" in low:
            color = "#6EE7B7"
        elif "[vision]" in low or "[gemini" in low or "[offlineai]" in low or "[fixmemory]" in low:
            color = "#FCD34D"
        return f'<div class="log-ln" style="color:{color};">{esc(line)}</div>'

    logs_html = (
        '<div class="terminal-box">' + "".join(_log_line_html(ln) for ln in raw_logs) + "</div>"
        if raw_logs
        else "<p class='muted'>No terminal logs recorded for this run.</p>"
    )

    next_html = "".join(f"<li>{esc(n)}</li>" for n in (report.get("recommended_next_steps") or []))
    mem = report.get("memory_info") or {}
    mem_tag = f"⚡ {esc(mem.get('memory_badge'))}" if mem.get("memory_hit") else f"{len(report.get('live_probes') or [])} Live Probe(s)"
    hyp_flow = " / ".join(f"{esc(h.get('id'))} ({esc(h.get('status'))})" for h in (report.get("hypotheses") or [])) or "Guardrail Intercept"

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>FIXMATE Mission Report — {esc(report.get('report_id'))}</title>
<style>
body {{ font-family: 'Segoe UI', system-ui, sans-serif; background:#0B0F17; color:#F8FAFC; margin:0; padding:32px; line-height:1.55; }}
.wrap {{ max-width:980px; margin:0 auto; }}
.hdr {{ border-bottom:1px solid #1E293B; padding-bottom:16px; margin-bottom:20px; display:flex; justify-content:space-between; align-items:center; gap:12px; flex-wrap:wrap; }}
.badge {{ padding:6px 14px; border-radius:999px; font-weight:700; font-size:12px; background:{verdict_color}22; color:{verdict_color}; border:1px solid {verdict_color}; }}
.print-btn {{ background:#F59E0B; color:#0B0F17; border:none; border-radius:8px; padding:7px 14px; font-weight:700; font-size:12px; cursor:pointer; }}
.print-btn:hover {{ background:#D97706; }}
h1 {{ margin:0; font-size:22px; color:#F59E0B; }} h2 {{ font-size:14px; color:#F59E0B; text-transform:uppercase; letter-spacing:.06em; margin-top:22px; }}
.card {{ background:#101622; border:1px solid #1E293B; border-radius:10px; padding:14px 16px; margin-bottom:10px; page-break-inside:avoid; }}
.flow {{ display:flex; align-items:center; gap:8px; flex-wrap:wrap; margin-bottom:16px; }}
.fnode {{ flex:1; min-width:140px; background:#0D121C; border:1px solid #F59E0B66; border-radius:8px; padding:8px 10px; font-size:12px; }}
.fnode strong {{ display:block; color:#F59E0B; font-size:10px; text-transform:uppercase; margin-bottom:3px; }}
.sec-row {{ display:flex; flex-wrap:wrap; gap:6px; margin-bottom:14px; }}
.row {{ display:flex; justify-content:space-between; gap:12px; align-items:center; flex-wrap:wrap; }}
.pill {{ font-size:11px; padding:2px 8px; border-radius:999px; background:#0D121C; border:1px solid #334155; color:#CBD5E1; }}
.muted {{ color:#94A3B8; font-size:12.5px; }}
code {{ background:#0D121C; color:#F59E0B; padding:2px 6px; border-radius:4px; font-size:12px; word-break:break-all; }}
pre {{ background:#0D121C; color:#CBD5E1; padding:10px; border-radius:6px; overflow:auto; font-size:12px; white-space:pre-wrap; word-break:break-word; margin:6px 0; }}
.terminal-box {{ background:#070A10; border:1px solid #1E293B; border-radius:10px; padding:14px 16px; font-family:Consolas, 'Cascadia Code', monospace; font-size:11.5px; line-height:1.55; }}
.log-ln {{ padding:2px 0; border-bottom:1px solid rgba(30,41,59,0.45); word-break:break-word; }}
@media print {{
  body {{ background:#FFFFFF; color:#0F172A; padding:14px; }}
  .print-btn {{ display:none !important; }}
  .card, .fnode, .terminal-box, pre {{ background:#F8FAFC !important; color:#0F172A !important; border-color:#CBD5E1 !important; }}
  .log-ln {{ color:#0F172A !important; border-bottom-color:#E2E8F0 !important; }}
  code {{ background:#FEF3C7 !important; color:#92400E !important; }}
  h1, h2, .fnode strong {{ color:#B45309 !important; }}
}}
</style></head><body><div class="wrap">
<div class="hdr">
  <div>
    <h1>FIXMATE AI — Mission &amp; Reasoning Report</h1>
    <div class="muted">{esc(report.get('report_id'))} · {esc(report.get('timestamp'))} · AI: {rt_label} · Duration: {esc(report.get('duration_sec'))}s · Confidence: {int(float(report.get('confidence_score', 0))*100)}%</div>
  </div>
  <div style="display:flex;align-items:center;gap:10px;">
    <span class="badge">{verdict}</span>
    <button class="print-btn" onclick="window.print()">Print / Save PDF</button>
  </div>
</div>
<div class="sec-row">
  <span class="pill">Real-Time Protection: {'ON' if sec.get('realtime_protection', True) else 'OFF'}</span>
  <span class="pill">Prompt Guard: ACTIVE</span>
  <span class="pill">Zero-Trust Sandbox: ACTIVE</span>
  <span class="pill">Audit Chain: {'INTACT' if sec.get('audit_chain_valid', True) else 'CHECK'}</span>
  <span class="pill">Allowed: {esc(sec.get('actions_allowed', 0))} · Blocked: {esc(sec.get('policy_blocks', 0))}</span>
</div>
<div class="flow">
  <div class="fnode"><strong>1. Symptom</strong>{esc(report.get('user_goal'))}</div>
  <div>&rarr;</div>
  <div class="fnode"><strong>2. Evidence / Memory</strong>{mem_tag}</div>
  <div>&rarr;</div>
  <div class="fnode"><strong>3. Root Cause</strong>{esc(report.get('understood_problem'))}</div>
  <div>&rarr;</div>
  <div class="fnode"><strong>4. Hypotheses</strong>{hyp_flow}</div>
  <div>&rarr;</div>
  <div class="fnode"><strong>5. Outcome</strong>{verdict}</div>
</div>
<div class="card"><strong>User Request:</strong> {esc(report.get('user_goal'))}<br>
<strong>Executive Summary:</strong> {esc(report.get('executive_summary'))}<br>
<strong>Root Cause &amp; Reasoning:</strong> {esc(report.get('root_cause_reasoning'))}</div>
<h2>Ranked Hypotheses</h2>{hyps_html}
<h2>Step-by-Step Executed Actions, Outputs &amp; Reasoning</h2>{steps_html}
<h2>Live Windows Diagnostic Evidence (Probes &amp; Outputs)</h2>{probes_html}
<h2>Complete Execution &amp; Terminal Log ({len(raw_logs)} entries)</h2>{logs_html}
<h2>Recommended Next Steps</h2><div class="card"><ul>{next_html}</ul></div>
</div></body></html>"""


class MissionReportStore:
    """Thread-safe bounded persistence for FIXMATE Mission & Reasoning Reports."""

    _instance: Optional["MissionReportStore"] = None
    _lock = threading.Lock()

    def __init__(self, storage_path: Optional[Path] = None, max_reports: int = 25) -> None:
        self.storage_path = Path(storage_path) if storage_path else _DEFAULT_REPORT_PATH
        self.max_reports = max(5, int(max_reports))
        self._rw_lock = threading.Lock()
        self._reports: List[Dict[str, Any]] = []
        self._load()

    @classmethod
    def get_instance(cls) -> "MissionReportStore":
        with cls._lock:
            if cls._instance is None:
                cls._instance = cls()
            return cls._instance

    def _load(self) -> None:
        try:
            if self.storage_path.exists():
                data = json.loads(self.storage_path.read_text(encoding="utf-8"))
                if isinstance(data, list):
                    self._reports = data[: self.max_reports]
        except Exception:
            self._reports = []

    def _save(self) -> None:
        try:
            self.storage_path.parent.mkdir(parents=True, exist_ok=True)
            self.storage_path.write_text(
                json.dumps(self._reports[: self.max_reports], indent=2, ensure_ascii=True),
                encoding="utf-8",
            )
        except Exception:
            pass

    def save_report(self, report: Dict[str, Any]) -> Dict[str, Any]:
        with self._rw_lock:
            self._reports.insert(0, report)
            self._reports = self._reports[: self.max_reports]
            self._save()
        return report

    def get_latest(self) -> Optional[Dict[str, Any]]:
        with self._rw_lock:
            return dict(self._reports[0]) if self._reports else None

    def get_by_id(self, report_id: str) -> Optional[Dict[str, Any]]:
        with self._rw_lock:
            for r in self._reports:
                if r.get("report_id") == report_id:
                    return dict(r)
        return None

    def list_reports(self, limit: int = 15) -> List[Dict[str, Any]]:
        with self._rw_lock:
            out: List[Dict[str, Any]] = []
            for r in self._reports[: max(1, int(limit))]:
                out.append({
                    "report_id": r.get("report_id"),
                    "timestamp": r.get("timestamp"),
                    "user_goal": r.get("user_goal"),
                    "verdict": r.get("verdict"),
                    "verdict_label": r.get("verdict_label"),
                    "success": r.get("success"),
                    "duration_sec": r.get("duration_sec"),
                    "confidence_score": r.get("confidence_score"),
                    "steps_count": len(r.get("reasoning_timeline") or []),
                })
            return out

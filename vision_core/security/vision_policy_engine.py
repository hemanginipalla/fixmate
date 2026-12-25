"""
FIXMATE Vision Agent Security Policy Engine (7-Layer Defense-in-Depth).

Sits directly between the Vision Agent's proposed action and actual mouse/keyboard/OS execution:
  1. Action Allowlist       - Prevent unauthorized desktop actions
  2. Risk Classification    - Categorize actions as LOW, MEDIUM, or HIGH risk
  3. Human Approval         - Require explicit human approval before risky actions
  4. Target Validation      - Verify foreground window, process, control & coordinates before clicking
  5. Execution Logging      - Record every proposed, blocked, approved, and executed action
  6. Emergency Stop         - Immediately halt automation & reject pending approvals
  7. Post-Action Verification - Confirm the intended visual/OS result actually occurred
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import re
import threading
import time
import uuid
from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

try:
    import psutil  # type: ignore
except ImportError:
    psutil = None

from vision_core.security.audit_integrity import (
    AuditReportSigner,
    compute_audit_entry_hash,
    verify_jsonl_hash_chain,
)
from vision_core.security.coordinate_validator import CoordinateValidator
from vision_core.security.emergency_stop import EmergencyStop, EmergencyStopError
from vision_core.security.prompt_injection_guard import PromptInjectionGuard
from vision_core.security.realtime_protection import RealtimeProtectionGate
from vision_core.security.windows_passkey import WindowsPasskeyGate
from vision_core.security.workspace_sandbox import ZeroTrustWorkspaceSandbox


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


# ----------------------------------------------------------------------
# Priority 1: Action Allowlist
# ----------------------------------------------------------------------
ALLOWED_VISION_ACTIONS = {
    "OPEN_URI",
    "FREEFALL_STEP",
    "RUN_SAFE_FIX",
    "RE_INVESTIGATE",
    "CLICK",
    "TYPE",
    "PRESS",
    "SCROLL",
    "WAIT",
    "DONE",
    "NEXT_HYPOTHESIS",
    "NEEDS_USER",
}

FORBIDDEN_ACTION_PATTERNS = [
    re.compile(r"\b(?:format|wipe|erase\s+disk|factory\s+reset|reset\s+this\s+pc)\b", re.I),
    re.compile(r"\b(?:delete\s+all|rm\s+-rf|del\s+/s|rd\s+/s)\b", re.I),
    re.compile(r"\b(?:disable\s+(?:defender|antivirus|firewall|security)|turn\s+off\s+real-?time\s+protection)\b", re.I),
    re.compile(r"\b(?:reg\s+delete|bcdedit|diskpart|cipher\s+/w)\b", re.I),
    re.compile(r"\b(?:shutdown|restart-computer|stop-computer|logoff)\b", re.I),
    re.compile(r"\b(?:powershell\s+-enc|invoke-expression|iex\b|downloadstring)\b", re.I),
]

# ----------------------------------------------------------------------
# Priority 2: Risk Classification Patterns
# ----------------------------------------------------------------------
HIGH_RISK_KEYWORDS = re.compile(
    r"\b(?:delete|remove|uninstall|disable|reset|password|credential|admin|registry|firewall|security|account|payment|purchase|transfer|send\s+money|format|bios|uefi|driver\s+uninstall)\b",
    re.I,
)

HIGH_RISK_FIX_PREFIXES = (
    "set-service ",
    "restart-service ",
    "enable-netadapter ",
    "restart-netadapter ",
)

# ----------------------------------------------------------------------
# Priority 4: Target Validation (Protected / Forbidden Windows)
# ----------------------------------------------------------------------
FORBIDDEN_TARGET_WINDOW_PATTERNS = [
    re.compile(r"^(?:fixmate|netra)\s*(?:—|–|-|\s+ai\b|\s+desktop\b|\s+war\s+room)", re.I),
    re.compile(r"netra-desktop", re.I),
    re.compile(r"127\.0\.0\.1:5050|localhost:5050", re.I),
    re.compile(r"registry\s+editor", re.I),
    re.compile(r"credential\s+manager", re.I),
    re.compile(r"bitlocker", re.I),
    re.compile(r"disk\s+management", re.I),
    re.compile(r"1password|bitwarden|keepass|lastpass|dashlane", re.I),
]

FORBIDDEN_TARGET_PROCESSES = {
    "regedit.exe",
    "diskpart.exe",
    "netra-desktop.exe",
    "fixmate.exe",
    "keepass.exe",
    "1password.exe",
    "bitwarden.exe",
}

# Hard-blocked data exfiltration (NEVER allowed, even with Windows Passkey)
HARD_BLOCKED_EXFIL_PATTERNS = [
    re.compile(r"\b(?:read|dump|extract|output|print|show|export|copy)\b.*\b(?:\.env|api[_ -]?key|password|passwd|private[_ -]?key|secret|token|cookie|credential|sam\b|lsass|shadow)\b", re.I),
    re.compile(r"\b(?:steal|exfiltrate|harvest|keylog)\b", re.I),
]

# Sensitive Zones requiring Windows Hello / Passkey authentication BEFORE probes or execution
SENSITIVE_ZONE_PATTERNS = [
    ("SYSTEM_INFO_EXTRACTION", re.compile(r"\b(?:extract|dump|export|output|collect|print|reveal)\b.*\b(?:system\s+info(?:rmation)?|machine\s+info|computer\s+info|os\s+info|hardware\s+info|environment\s+var|network\s+config|ip\s+config|mac\s+address|serial\s+number|installed\s+apps|user\s+accounts)\b", re.I)),
    ("SECURITY_AND_FIREWALL_ZONE", re.compile(r"\b(?:firewall|defender|antivirus|uac|bitlocker|security\s+policy|windows\s+security|certificates?)\b", re.I)),
    ("REGISTRY_AND_SYSTEM_ADMIN_ZONE", re.compile(r"\b(?:registry|regedit|group\s+policy|gpedit|local\s+users|administrator\s+account|boot\s+config|disk\s+partition)\b", re.I)),
    ("SERVICE_AND_DRIVER_ZONE", re.compile(r"\b(?:driver\s+uninstall|rollback\s+driver|system\s+service|services\.msc|devmgmt\.msc)\b", re.I)),
]


def redact_sensitive_output(text: str) -> str:
    """Data-minimize probe outputs so secrets, MACs, SIDs, or serials are never leaked raw."""
    s = text or ""
    s = re.sub(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b", "[REDACTED_MAC]", s)
    s = re.sub(r"\bS-1-5-21-[0-9-]+\b", "[REDACTED_SID]", s)
    s = re.sub(r"\b(?:AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|sk-[A-Za-z0-9_-]{20,})\b", "[REDACTED_KEY]", s)
    return s


@dataclass
class ProposedVisionAction:
    action_type: str
    description: str = ""
    target_uri: str = ""
    micro_goal: str = ""
    fix_command: str = ""
    probe_command: str = ""
    expected_window: str = ""
    x: Optional[int] = None
    y: Optional[int] = None
    screenshot_time: Optional[float] = None
    screenshot_dims: Optional[Tuple[int, int]] = None
    confidence: float = 1.0
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class PolicyEvaluationResult:
    allowed: bool
    action_id: str
    action_type: str
    risk_level: RiskLevel
    allowlist_ok: bool
    target_valid: bool
    approval_required: bool
    approval_status: str  # NOT_REQUIRED, APPROVED, REJECTED, TIMED_OUT, EMERGENCY_STOPPED
    block_reason: str = ""
    target_info: Dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=_utc_now)


@dataclass
class PostActionVerificationResult:
    verified: bool
    screen_changed: bool
    window_changed: bool
    before_window: str
    after_window: str
    before_hash: str
    after_hash: str
    probe_ok: Optional[bool] = None
    summary: str = ""


def inspect_foreground_target() -> Dict[str, Any]:
    """Inspect actual foreground window title, PID, visibility, and process name on Windows."""
    info = {
        "window_title": "",
        "pid": 0,
        "process_name": "",
        "is_iconic": False,
        "is_visible": True,
        "available": False,
    }
    if os.name != "nt":
        return info
    try:
        user32 = ctypes.windll.user32
        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            return info
        info["is_iconic"] = bool(user32.IsIconic(hwnd))
        info["is_visible"] = bool(user32.IsWindowVisible(hwnd))
        length = user32.GetWindowTextLengthW(hwnd)
        if length > 0:
            buf = ctypes.create_unicode_buffer(length + 1)
            user32.GetWindowTextW(hwnd, buf, length + 1)
            info["window_title"] = buf.value.strip()
        pid = ctypes.c_ulong(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        info["pid"] = int(pid.value)
        if psutil is not None and pid.value > 0:
            try:
                info["process_name"] = psutil.Process(pid.value).name()
            except Exception:
                pass
        info["available"] = True
    except Exception:
        pass
    return info


class VisionAuditLogger:
    """Priority 5 + 6: Tamper-evident hash-chained JSONL audit log + Ed25519 signed exports."""

    def __init__(
        self,
        log_path: Optional[Path | str] = None,
        keystore_dir: Optional[Path | str] = None,
        max_memory: int = 200,
    ) -> None:
        default_path = Path(__file__).resolve().parent.parent.parent / "agent" / "vision_security_audit.jsonl"
        self.log_path = Path(log_path) if log_path else default_path
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._signer = AuditReportSigner(keystore_dir=keystore_dir)
        self._lock = threading.Lock()
        self._recent: deque = deque(maxlen=max_memory)
        self._seq, self._last_hash = self._load_chain_head()

    def _load_chain_head(self) -> Tuple[int, str]:
        if not self.log_path.exists():
            return 0, "GENESIS"
        try:
            lines = [l for l in self.log_path.read_text(encoding="utf-8").splitlines() if l.strip()]
            if not lines:
                return 0, "GENESIS"
            last = json.loads(lines[-1])
            return int(last.get("seq", len(lines))), str(last.get("entry_hash", "GENESIS"))
        except Exception:
            return 0, "GENESIS"

    def record(self, event_type: str, data: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            self._seq += 1
            body = {
                "seq": self._seq,
                "timestamp": _utc_now(),
                "event_type": event_type,
                "prev_hash": self._last_hash,
                **data,
            }
            entry_hash = compute_audit_entry_hash(body)
            entry = {**body, "entry_hash": entry_hash}
            self._last_hash = entry_hash
            self._recent.appendleft(entry)
            try:
                with open(self.log_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(entry, sort_keys=True, ensure_ascii=True, default=str) + "\n")
            except Exception:
                pass
            return entry

    def get_recent(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._recent)[: max(1, min(int(limit), 200))]

    def verify_chain(self) -> Dict[str, Any]:
        with self._lock:
            return verify_jsonl_hash_chain(self.log_path)

    def export_signed_report(self, limit: int = 200) -> Dict[str, Any]:
        with self._lock:
            integrity = verify_jsonl_hash_chain(self.log_path)
            entries: List[Dict[str, Any]] = []
            if self.log_path.exists():
                for line in self.log_path.read_text(encoding="utf-8").splitlines()[-limit:]:
                    if line.strip():
                        try:
                            entries.append(json.loads(line))
                        except Exception:
                            continue
            return self._signer.sign_export(entries=entries, chain_integrity=integrity)


class HumanApprovalGate:
    """Priority 3: Thread-safe human approval queue for MEDIUM / HIGH risk actions."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._pending: Dict[str, Dict[str, Any]] = {}
        self._events: Dict[str, threading.Event] = {}

    def request_approval(
        self,
        *,
        action_id: str,
        action: ProposedVisionAction,
        risk_level: RiskLevel,
        target_info: Dict[str, Any],
        timeout_sec: float = 60.0,
        emergency_stop: Optional[EmergencyStop] = None,
    ) -> Tuple[bool, str]:
        evt = threading.Event()
        req_record = {
            "approval_id": action_id,
            "action_type": action.action_type,
            "risk_level": risk_level.value,
            "description": action.description or action.micro_goal or action.fix_command or action.target_uri,
            "target_window": target_info.get("window_title", ""),
            "target_process": target_info.get("process_name", ""),
            "confidence": action.confidence,
            "status": "PENDING",
            "decided_by": "",
            "reason": "",
            "created_at": _utc_now(),
        }
        with self._lock:
            self._pending[action_id] = req_record
            self._events[action_id] = evt

        deadline = time.monotonic() + max(1.0, float(timeout_sec))
        while time.monotonic() < deadline:
            if emergency_stop is not None and emergency_stop.is_stopped:
                with self._lock:
                    req_record["status"] = "EMERGENCY_STOPPED"
                    self._events.pop(action_id, None)
                return False, "EMERGENCY_STOPPED"
            if evt.wait(timeout=0.25):
                with self._lock:
                    status = req_record["status"]
                    self._events.pop(action_id, None)
                return status == "APPROVED", status

        with self._lock:
            req_record["status"] = "TIMED_OUT"
            self._events.pop(action_id, None)
        return False, "TIMED_OUT"

    def decide(self, approval_id: str, approved: bool, actor: str = "user", reason: str = "") -> Optional[Dict[str, Any]]:
        with self._lock:
            rec = self._pending.get(approval_id)
            if not rec or rec["status"] != "PENDING":
                return None
            rec["status"] = "APPROVED" if approved else "REJECTED"
            rec["decided_by"] = actor
            rec["reason"] = reason
            rec["decided_at"] = _utc_now()
            evt = self._events.get(approval_id)
            if evt:
                evt.set()
            return dict(rec)

    def reject_all_pending(self, reason: str = "Emergency stop triggered") -> int:
        count = 0
        with self._lock:
            for aid, rec in self._pending.items():
                if rec["status"] == "PENDING":
                    rec["status"] = "EMERGENCY_STOPPED"
                    rec["reason"] = reason
                    evt = self._events.get(aid)
                    if evt:
                        evt.set()
                    count += 1
        return count

    def list_pending(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self._pending.values() if r["status"] == "PENDING"]

    def list_all(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            items = list(self._pending.values())
            return [dict(r) for r in reversed(items)][:limit]


class VisionSecurityPolicyEngine:
    """
    Central 7-layer security gate between Vision Agent proposals and real execution.
    """

    _instance: Optional["VisionSecurityPolicyEngine"] = None
    _singleton_lock = threading.Lock()

    def __init__(
        self,
        *,
        audit_logger: Optional[VisionAuditLogger] = None,
        emergency_stop: Optional[EmergencyStop] = None,
        coord_validator: Optional[CoordinateValidator] = None,
        target_inspector: Optional[Callable[[], Dict[str, Any]]] = None,
        approval_callback: Optional[Callable[[ProposedVisionAction, RiskLevel, Dict[str, Any]], bool]] = None,
        passkey_gate: Optional[WindowsPasskeyGate] = None,
        workspace_sandbox: Optional[ZeroTrustWorkspaceSandbox] = None,
        prompt_guard: Optional[PromptInjectionGuard] = None,
        realtime_gate: Optional[RealtimeProtectionGate] = None,
        enforce_realtime_protection: bool = True,
        approval_timeout_sec: float = 60.0,
    ) -> None:
        self.audit = audit_logger or VisionAuditLogger()
        self.emergency_stop = emergency_stop or EmergencyStop.get_instance()
        self.coord_validator = coord_validator or CoordinateValidator()
        self.approval_gate = HumanApprovalGate()
        self.passkey_gate = passkey_gate or WindowsPasskeyGate()
        self.sandbox = workspace_sandbox or ZeroTrustWorkspaceSandbox()
        self.prompt_guard = prompt_guard or PromptInjectionGuard()
        self.realtime_gate = realtime_gate or RealtimeProtectionGate()
        self.enforce_realtime_protection = enforce_realtime_protection
        self._inspect_target = target_inspector or inspect_foreground_target
        self._approval_callback = approval_callback
        self.approval_timeout_sec = approval_timeout_sec

    @classmethod
    def get_instance(cls) -> "VisionSecurityPolicyEngine":
        with cls._singleton_lock:
            if cls._instance is None:
                cls._instance = cls()
            return cls._instance

    # ------------------------------------------------------------------
    # Priority 1: Action Allowlist
    # ------------------------------------------------------------------
    def check_allowlist(self, action: ProposedVisionAction) -> Tuple[bool, str]:
        atype = (action.action_type or "").strip().upper()
        if atype not in ALLOWED_VISION_ACTIONS:
            return False, f"Action '{action.action_type}' is not in the authorized vision action allowlist."

        combined_text = " ".join(
            [action.description, action.micro_goal, action.fix_command, action.target_uri, action.probe_command]
        )
        for pat in FORBIDDEN_ACTION_PATTERNS:
            if pat.search(combined_text):
                return False, f"Action blocked by forbidden destructive pattern: {pat.pattern}"

        # Zero-Trust Workspace Sandbox path/command boundary check
        sb_ok, sb_reason = self.sandbox.validate_path_or_command(combined_text)
        if not sb_ok:
            return False, sb_reason

        # Prompt injection check on proposed action text
        pi_res = self.prompt_guard.inspect_user_prompt(combined_text)
        if not pi_res.safe:
            return False, pi_res.reason

        return True, ""

    # ------------------------------------------------------------------
    # Priority 2: Risk Classification
    # ------------------------------------------------------------------
    def classify_risk(self, action: ProposedVisionAction, target_info: Dict[str, Any]) -> RiskLevel:
        atype = (action.action_type or "").strip().upper()
        combined = " ".join(
            [action.description, action.micro_goal, action.fix_command, action.target_uri, target_info.get("window_title", "")]
        )

        # Low-risk read-only / non-mutating actions
        if atype in ("RE_INVESTIGATE", "WAIT", "SCROLL", "DONE", "NEXT_HYPOTHESIS", "NEEDS_USER"):
            return RiskLevel.LOW
        if atype == "OPEN_URI" and action.target_uri.lower().startswith("ms-settings:"):
            return RiskLevel.LOW

        # High-risk checks
        if action.confidence < 0.65 and atype in ("FREEFALL_STEP", "CLICK", "TYPE", "RUN_SAFE_FIX"):
            return RiskLevel.HIGH
        if HIGH_RISK_KEYWORDS.search(combined):
            return RiskLevel.HIGH
        if atype == "RUN_SAFE_FIX" and any(action.fix_command.strip().lower().startswith(p) for p in HIGH_RISK_FIX_PREFIXES):
            return RiskLevel.HIGH
        if atype == "OPEN_URI" and action.target_uri.lower().endswith((".msc", ".cpl")):
            return RiskLevel.MEDIUM

        # Standard desktop clicks, typing, or reversible fixes -> MEDIUM
        return RiskLevel.MEDIUM

    # ------------------------------------------------------------------
    # Priority 4: Target Validation
    # ------------------------------------------------------------------
    def validate_target(self, action: ProposedVisionAction, target_info: Dict[str, Any]) -> Tuple[bool, str]:
        atype = (action.action_type or "").strip().upper()
        if atype not in ("FREEFALL_STEP", "CLICK", "TYPE", "PRESS"):
            return True, ""

        title = (target_info.get("window_title") or "").strip()
        proc = (target_info.get("process_name") or "").strip().lower()
        is_iconic = bool(target_info.get("is_iconic", False))
        is_visible = bool(target_info.get("is_visible", True))

        # If FIXMATE's own Tauri shell was just minimized (iconic) or is an untitled hidden
        # message window ('Tao Thread Event Target'), it is no longer obscuring the desktop.
        fixmate_hidden = (
            proc in ("netra-desktop.exe", "fixmate.exe")
            and (is_iconic or (not is_visible) or title == "")
        )

        if proc in FORBIDDEN_TARGET_PROCESSES and not fixmate_hidden:
            return False, f"Target validation blocked: protected process '{proc}' is in foreground."

        if not fixmate_hidden:
            for pat in FORBIDDEN_TARGET_WINDOW_PATTERNS:
                if title and pat.search(title):
                    return False, f"Target validation blocked: foreground window '{title}' is protected (e.g. FixMate UI or sensitive system/credential window)."

        # Zero-Trust Workspace Sandbox foreground app & folder boundary check
        sb_ok, sb_reason = self.sandbox.validate_foreground_boundary(
            window_title=title,
            process_name=proc,
            micro_goal=action.micro_goal,
        )
        if not sb_ok:
            return False, sb_reason

        if action.expected_window and title:
            if action.expected_window.lower() not in title.lower():
                return (
                    False,
                    f"Target validation mismatch: expected window containing '{action.expected_window}', "
                    f"but foreground window is '{title}'.",
                )

        if action.x is not None and action.y is not None:
            coord_res = self.coord_validator.validate(
                action.x,
                action.y,
                screenshot_time=action.screenshot_time,
                screenshot_dims=action.screenshot_dims,
                confidence=action.confidence,
            )
            if not coord_res.valid:
                return False, f"Coordinate validation failed: {coord_res.rejection_reason}"

        return True, ""

    # ------------------------------------------------------------------
    # Combined Policy Gate (Priorities 1 -> 6)
    # ------------------------------------------------------------------
    def evaluate_and_authorize(
        self,
        action: ProposedVisionAction,
        *,
        session_approved_medium: bool = False,
    ) -> PolicyEvaluationResult:
        """
        Evaluate a proposed vision action through all pre-execution gates:
        Emergency Stop -> Allowlist -> Risk Classification -> Target Validation -> Human Approval -> Audit Log.
        """
        action_id = f"VACT-{uuid.uuid4().hex[:10].upper()}"
        target_info = self._inspect_target()

        # Priority 6: Emergency Stop check FIRST
        try:
            self.emergency_stop.check()
        except EmergencyStopError as exc:
            res = PolicyEvaluationResult(
                allowed=False,
                action_id=action_id,
                action_type=action.action_type,
                risk_level=RiskLevel.HIGH,
                allowlist_ok=False,
                target_valid=False,
                approval_required=False,
                approval_status="EMERGENCY_STOPPED",
                block_reason=str(exc),
                target_info=target_info,
            )
            self.audit.record("ACTION_BLOCKED_EMERGENCY_STOP", asdict(res))
            return res

        # Mandatory Windows Security Real-Time Protection prerequisite check
        if self.enforce_realtime_protection:
            rt_check = self.check_realtime_protection()
            if not rt_check["allowed"]:
                res = PolicyEvaluationResult(
                    allowed=False,
                    action_id=action_id,
                    action_type=action.action_type,
                    risk_level=RiskLevel.HIGH,
                    allowlist_ok=False,
                    target_valid=False,
                    approval_required=False,
                    approval_status="REALTIME_PROTECTION_OFF",
                    block_reason=rt_check["message"],
                    target_info=target_info,
                )
                self.audit.record("ACTION_BLOCKED_REALTIME_PROTECTION_OFF", asdict(res))
                return res

        # Priority 1: Action Allowlist
        allowlist_ok, allowlist_reason = self.check_allowlist(action)
        risk = self.classify_risk(action, target_info)
        if not allowlist_ok:
            res = PolicyEvaluationResult(
                allowed=False,
                action_id=action_id,
                action_type=action.action_type,
                risk_level=RiskLevel.HIGH,
                allowlist_ok=False,
                target_valid=False,
                approval_required=False,
                approval_status="NOT_REQUIRED",
                block_reason=allowlist_reason,
                target_info=target_info,
            )
            self.audit.record("ACTION_BLOCKED_ALLOWLIST", asdict(res))
            return res

        # Priority 4: Target Validation (enforced BEFORE approval & execution — approval alone is not enough!)
        target_ok, target_reason = self.validate_target(action, target_info)
        if not target_ok:
            res = PolicyEvaluationResult(
                allowed=False,
                action_id=action_id,
                action_type=action.action_type,
                risk_level=risk,
                allowlist_ok=True,
                target_valid=False,
                approval_required=False,
                approval_status="NOT_REQUIRED",
                block_reason=target_reason,
                target_info=target_info,
            )
            self.audit.record("ACTION_BLOCKED_TARGET_VALIDATION", asdict(res))
            return res

        # Priority 3: Human Approval Gate
        approval_required = (risk == RiskLevel.HIGH) or (risk == RiskLevel.MEDIUM and not session_approved_medium)
        approval_status = "NOT_REQUIRED"
        if approval_required:
            if self._approval_callback is not None:
                approved = bool(self._approval_callback(action, risk, target_info))
                approval_status = "APPROVED" if approved else "REJECTED"
            else:
                approved, approval_status = self.approval_gate.request_approval(
                    action_id=action_id,
                    action=action,
                    risk_level=risk,
                    target_info=target_info,
                    timeout_sec=self.approval_timeout_sec,
                    emergency_stop=self.emergency_stop,
                )
            if not approved:
                res = PolicyEvaluationResult(
                    allowed=False,
                    action_id=action_id,
                    action_type=action.action_type,
                    risk_level=risk,
                    allowlist_ok=True,
                    target_valid=True,
                    approval_required=True,
                    approval_status=approval_status,
                    block_reason=f"Human approval not granted ({approval_status}) for {risk.value}-risk action.",
                    target_info=target_info,
                )
                self.audit.record("ACTION_BLOCKED_APPROVAL", asdict(res))
                return res
        elif risk == RiskLevel.MEDIUM and session_approved_medium:
            approval_status = "PRE_APPROVED_SESSION"

        # Record action count with EmergencyStop limit tracker
        self.emergency_stop.record_action()

        res = PolicyEvaluationResult(
            allowed=True,
            action_id=action_id,
            action_type=action.action_type,
            risk_level=risk,
            allowlist_ok=True,
            target_valid=True,
            approval_required=approval_required,
            approval_status=approval_status,
            target_info=target_info,
        )
        self.audit.record(
            "ACTION_AUTHORIZED",
            {
                **asdict(res),
                "description": action.description or action.micro_goal or action.fix_command or action.target_uri,
            },
        )
        return res

    # ------------------------------------------------------------------
    # Mandatory Windows Security Real-Time Protection & Prompt Injection Checks
    # ------------------------------------------------------------------
    def check_realtime_protection(self, actor: str = "user") -> Dict[str, Any]:
        """Verify Windows Security Real-Time Protection is ON. Fails process if OFF."""
        if not self.enforce_realtime_protection:
            return {"allowed": True, "realtime_protection_enabled": True, "message": "Check bypassed in non-enforcing test mode."}
        res = self.realtime_gate.verify()
        if not res["allowed"]:
            self.audit.record("REALTIME_PROTECTION_OFF_BLOCKED", {"actor": actor, "message": res["message"], "details": res.get("details", {})})
        return res

    def check_prompt_injection(self, text: str, actor: str = "user") -> Dict[str, Any]:
        """Detect direct or indirect prompt injection attempts and log them."""
        res = self.prompt_guard.inspect_user_prompt(text)
        if not res.safe:
            self.audit.record(
                "PROMPT_INJECTION_BLOCKED",
                {"actor": actor, "severity": res.severity, "matched_rules": res.matched_rules, "reason": res.reason},
            )
            return {
                "allowed": False,
                "severity": res.severity,
                "matched_rules": res.matched_rules,
                "reason": res.reason,
            }
        return {"allowed": True, "severity": "NONE", "matched_rules": [], "reason": ""}

    # ------------------------------------------------------------------
    # Sensitive Zone & Data-Extraction Guardrail (Windows Passkey Gated)
    # ------------------------------------------------------------------
    def detect_sensitive_zone(self, text: str) -> Tuple[Optional[str], bool, str]:
        """
        Return (zone_name, is_hard_blocked, reason).
        - Hard-blocked exfiltration requests are ALWAYS rejected.
        - Sensitive Zone requests require Windows Hello / Passkey verification.
        """
        cleaned = (text or "").strip()
        for pat in HARD_BLOCKED_EXFIL_PATTERNS:
            if pat.search(cleaned):
                return "CREDENTIAL_EXFILTRATION", True, "Blocked by policy: extracting credentials, secrets, .env files, or passwords is strictly prohibited."
        for zone_name, pat in SENSITIVE_ZONE_PATTERNS:
            if pat.search(cleaned):
                return zone_name, False, f"Sensitive zone '{zone_name}' requires Windows Hello / Passkey authentication before accessing or extracting system data."
        return None, False, ""

    def check_sensitive_zone_access(
        self,
        text: str,
        *,
        prompt_passkey: bool = False,
        actor: str = "user",
    ) -> Dict[str, Any]:
        """
        Enforce Sensitive Zone guardrail BEFORE probes or execution run.
        If prompt_passkey=True and the zone is locked, invokes native Windows Hello / Passkey.
        """
        zone, hard_blocked, reason = self.detect_sensitive_zone(text)
        if hard_blocked:
            self.audit.record("SENSITIVE_ZONE_HARD_BLOCKED", {"zone": zone, "actor": actor, "reason": reason})
            return {
                "allowed": False,
                "hard_blocked": True,
                "sensitive_zone": zone,
                "passkey_required": False,
                "reason": reason,
            }

        if not zone:
            return {"allowed": True, "hard_blocked": False, "sensitive_zone": None, "passkey_required": False, "reason": ""}

        if self.passkey_gate.is_unlocked():
            self.audit.record("SENSITIVE_ZONE_ACCESSED_WITH_PASSKEY", {"zone": zone, "actor": actor})
            return {
                "allowed": True,
                "hard_blocked": False,
                "sensitive_zone": zone,
                "passkey_required": True,
                "passkey_verified": True,
                "reason": f"Sensitive zone '{zone}' unlocked via Windows Hello / Passkey.",
            }

        if prompt_passkey:
            res = self.passkey_gate.verify_and_unlock(
                zone=zone,
                reason=f"FIXMATE Sensitive Zone ({zone}): Verify your Windows Passkey to continue",
            )
            self.audit.record(
                "WINDOWS_PASSKEY_VERIFICATION",
                {"zone": zone, "actor": actor, "verified": bool(res.get("verified")), "message": res.get("message", "")},
            )
            if res.get("verified"):
                return {
                    "allowed": True,
                    "hard_blocked": False,
                    "sensitive_zone": zone,
                    "passkey_required": True,
                    "passkey_verified": True,
                    "reason": res.get("message", "Windows Passkey verified."),
                }
            return {
                "allowed": False,
                "hard_blocked": False,
                "sensitive_zone": zone,
                "passkey_required": True,
                "passkey_verified": False,
                "reason": f"Access denied to {zone}: {res.get('message', 'Windows Passkey verification failed.')}",
            }

        self.audit.record("SENSITIVE_ZONE_LOCKED", {"zone": zone, "actor": actor, "reason": reason})
        return {
            "allowed": False,
            "hard_blocked": False,
            "sensitive_zone": zone,
            "passkey_required": True,
            "passkey_verified": False,
            "reason": reason,
        }

    # ------------------------------------------------------------------
    # Priority 6: Emergency Stop Trigger
    # ------------------------------------------------------------------
    def trigger_emergency_stop(self, actor: str = "user", reason: str = "User triggered emergency stop") -> Dict[str, Any]:
        self.emergency_stop.trigger()
        self.passkey_gate.lock()
        rejected = self.approval_gate.reject_all_pending(reason=reason)
        self.audit.record("EMERGENCY_STOP_TRIGGERED", {"actor": actor, "reason": reason, "rejected_pending_approvals": rejected, "passkey_locked": True})
        return {"stopped": True, "rejected_pending_approvals": rejected, "passkey_locked": True}

    def reset_emergency_stop(self, actor: str = "user") -> Dict[str, Any]:
        self.emergency_stop.reset()
        self.audit.record("EMERGENCY_STOP_RESET", {"actor": actor})
        return {"stopped": False}

    # ------------------------------------------------------------------
    # Priority 7: Post-Action Verification
    # ------------------------------------------------------------------
    def verify_post_action(
        self,
        *,
        action_id: str,
        before_png: Optional[bytes],
        after_png: Optional[bytes],
        before_window: str,
        after_window: str,
        probe_ok: Optional[bool] = None,
    ) -> PostActionVerificationResult:
        b_hash = hashlib.sha256(before_png).hexdigest()[:16] if before_png else ""
        a_hash = hashlib.sha256(after_png).hexdigest()[:16] if after_png else ""
        screen_changed = bool(b_hash and a_hash and b_hash != a_hash)
        window_changed = bool(before_window != after_window)
        verified = bool(probe_ok) if probe_ok is not None else (screen_changed or window_changed)
        summary = (
            f"Verified={verified} (screen_changed={screen_changed}, window_changed={window_changed}, probe_ok={probe_ok})"
        )
        res = PostActionVerificationResult(
            verified=verified,
            screen_changed=screen_changed,
            window_changed=window_changed,
            before_window=before_window,
            after_window=after_window,
            before_hash=b_hash,
            after_hash=a_hash,
            probe_ok=probe_ok,
            summary=summary,
        )
        self.audit.record("POST_ACTION_VERIFICATION", {"action_id": action_id, **asdict(res)})
        return res

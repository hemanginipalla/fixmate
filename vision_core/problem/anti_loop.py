"""
FIXMATE Anti-Loop & Visual Strategy Guard.

Prevents the Freefall / Gemini Vision Agent from repeating dead clicks,
identical micro-goals, or stuck commands when the screen does not change.
Tracks normalized action signatures and perceptual screen hashes so the
decision engine automatically switches strategy (keyboard navigation,
deterministic PowerShell fix, or hypothesis pivot).
"""

from __future__ import annotations

import hashlib
import io
import re
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple


_STOPWORDS = {
    "the", "a", "an", "to", "on", "in", "at", "of", "for", "and", "or",
    "button", "icon", "option", "menu", "window", "tab", "item", "please",
    "now", "then", "just", "try", "again",
}


def compute_screen_hash(png_bytes: Optional[bytes]) -> str:
    """
    Compute a fast, noise-tolerant perceptual hash of a desktop screenshot.
    Downscales to 64x36 grayscale so minor clock-tick / cursor blink noise
    does not mask a genuinely stuck screen.
    """
    if not png_bytes:
        return ""
    try:
        from PIL import Image  # type: ignore

        with Image.open(io.BytesIO(png_bytes)) as img:
            small = img.convert("L").resize((64, 36))
            # Quantize to 16 levels (4-bit) to ignore sub-pixel anti-aliasing jitter
            quantized = bytes(p >> 4 for p in small.getdata())
            return hashlib.sha256(quantized).hexdigest()[:16]
    except Exception:
        return hashlib.sha256(png_bytes).hexdigest()[:16]


def normalize_action_signature(action_type: str, payload: str) -> str:
    """
    Create a canonical signature for an action so semantically identical
    repeats (e.g. 'Click Bluetooth button' vs 'click the bluetooth icon')
    map to the same key.
    """
    act = (action_type or "").strip().upper()
    raw = (payload or "").strip().lower()
    if act in ("OPEN_URI", "RUN_SAFE_FIX", "RE_INVESTIGATE"):
        canonical = re.sub(r"\s+", " ", raw)
        return f"{act}::{canonical}"

    tokens = [
        t for t in re.findall(r"[a-z0-9]+", raw)
        if len(t) > 1 and t not in _STOPWORDS
    ]
    # Keep order-independent top tokens so rephrased UI clicks collide
    unique_sorted = sorted(set(tokens))[:8]
    return f"{act}::{' '.join(unique_sorted) or raw[:60]}"


class ActionLoopGuard:
    """Session-scoped loop detector, stall tracker, and strategy advisor."""

    def __init__(self, max_identical_attempts: int = 1, max_screen_stalls: int = 2) -> None:
        self.max_identical_attempts = max(1, int(max_identical_attempts))
        self.max_screen_stalls = max(1, int(max_screen_stalls))
        self._attempt_counts: Counter[str] = Counter()
        self._failed_signatures: Dict[str, str] = {}
        self._blocked_descriptions: List[str] = []
        self._last_screen_hash: str = ""
        self.screen_stall_count: int = 0
        self.duplicates_prevented: int = 0
        self.stalls_recovered: int = 0
        self.pivots_executed: int = 0

    def is_duplicate(self, action_type: str, payload: str) -> Tuple[bool, str]:
        """Return (True, reason) if this exact or equivalent action was already tried."""
        sig = normalize_action_signature(action_type, payload)
        if sig in self._failed_signatures:
            self.duplicates_prevented += 1
            return True, (
                f"Blocked repeated failed action '{action_type}: {payload[:80]}' "
                f"(previous outcome: {self._failed_signatures[sig]})."
            )
        if self._attempt_counts[sig] >= self.max_identical_attempts:
            self.duplicates_prevented += 1
            return True, (
                f"Blocked duplicate action '{action_type}: {payload[:80]}' "
                f"(already attempted {self._attempt_counts[sig]} time(s))."
            )
        return False, ""

    def record_outcome(
        self,
        *,
        action_type: str,
        payload: str,
        ok: bool,
        verified: Optional[bool] = None,
        before_png: Optional[bytes] = None,
        after_png: Optional[bytes] = None,
        summary: str = "",
    ) -> Dict[str, Any]:
        """Record an executed action and update stall / failure memory."""
        sig = normalize_action_signature(action_type, payload)
        self._attempt_counts[sig] += 1

        before_h = compute_screen_hash(before_png)
        after_h = compute_screen_hash(after_png)
        screen_unchanged = bool(before_h and after_h and before_h == after_h)

        if after_h:
            if screen_unchanged or after_h == self._last_screen_hash:
                self.screen_stall_count += 1
            else:
                self.screen_stall_count = 0
            self._last_screen_hash = after_h

        effective_fail = (not ok) or (verified is False) or (action_type == "FREEFALL_STEP" and screen_unchanged)
        if effective_fail:
            reason = summary[:100] or ("screen did not change" if screen_unchanged else "action failed")
            self._failed_signatures[sig] = reason
            desc = f"{action_type}({payload[:70]}) -> {reason}"
            if desc not in self._blocked_descriptions:
                self._blocked_descriptions.append(desc)

        stalled = self.screen_stall_count >= self.max_screen_stalls
        if stalled:
            self.stalls_recovered += 1

        return {
            "signature": sig,
            "screen_unchanged": screen_unchanged,
            "screen_stall_count": self.screen_stall_count,
            "stalled": stalled,
            "marked_failed": effective_fail,
        }

    def suggest_keyboard_fallback(self, micro_goal: str) -> str:
        """
        Rewrite a visual click micro-goal into a keyboard-first instruction
        when mouse clicking had no effect on screen.
        """
        g = (micro_goal or "").strip()
        if not g:
            return g
        if "keyboard" in g.lower() or "tab" in g.lower():
            return g
        return (
            f"{g}. IMPORTANT: Previous mouse click did not change the UI — "
            "use keyboard navigation (Tab / Arrow keys / Space / Enter) or click the exact text label instead of a tiny arrow."
        )

    def build_prompt_briefing(self) -> str:
        """Build a concise anti-repetition directive injected into Gemini's vision prompt."""
        lines: List[str] = []
        if self._blocked_descriptions:
            lines.append("DO NOT REPEAT THESE ALREADY-TRIED / FAILED ACTIONS:")
            for item in self._blocked_descriptions[-6:]:
                lines.append(f"  - {item}")
        if self.screen_stall_count >= 1:
            lines.append(
                f"SCREEN STALL ALERT: The desktop has not changed for {self.screen_stall_count} step(s). "
                "Do NOT repeat the same click. Switch to keyboard navigation, RUN_SAFE_FIX, RE_INVESTIGATE, or NEXT_HYPOTHESIS."
            )
        return "\n".join(lines) if lines else "None yet."

    def record_pivot(self) -> None:
        self.pivots_executed += 1
        self.screen_stall_count = 0

    def get_stats(self) -> Dict[str, int]:
        return {
            "duplicates_prevented": self.duplicates_prevented,
            "stalls_recovered": self.stalls_recovered,
            "pivots_executed": self.pivots_executed,
            "unique_actions_tried": len(self._attempt_counts),
        }

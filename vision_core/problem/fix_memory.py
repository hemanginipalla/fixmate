"""
FIXMATE Self-Learning "Fix Memory" Engine (SQLite).

Learns verified winning remediation recipes whenever FIXMATE resolves a
Windows problem. On repeat occurrences, recognizes the symptom in < 200ms
(zero LLM planning latency) and fast-tracks the proven hypothesis while
still enforcing all 7 security layers and post-action verification.
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from vision_core.security.vision_policy_engine import redact_sensitive_output


_DEFAULT_DB_PATH = Path(__file__).resolve().parents[2] / "agent" / "fixmate_fix_memory.db"

_FILLER_WORDS = {
    "my", "the", "a", "an", "is", "are", "was", "were", "at", "in", "on", "of",
    "to", "for", "and", "or", "with", "not", "please", "can", "you", "fix",
    "help", "me", "issue", "problem", "error", "windows", "pc", "laptop",
    "system", "computer", "working", "broken", "taksbar",
}

_SYNONYM_MAP = {
    "taksbar": "taskbar",
    "blueetooth": "bluetooth",
    "blutooth": "bluetooth",
    "bt": "bluetooth",
    "wifi": "wifi",
    "wi-fi": "wifi",
    "wlan": "wifi",
    "mic": "microphone",
    "sound": "audio",
    "volume": "audio",
    "speaker": "audio",
    "speakers": "audio",
    "screenshot": "screenshots",
    "regedit": "registry",
    "disappeared": "missing",
    "gone": "missing",
    "unavailable": "missing",
}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def tokenize_symptom(text: str) -> Set[str]:
    """Normalize a user problem/goal into canonical domain tokens."""
    low = (text or "").lower().strip()
    low = low.replace("wi-fi", "wifi")
    raw_tokens = re.findall(r"[a-z0-9]+", low)
    out: Set[str] = set()
    for tok in raw_tokens:
        mapped = _SYNONYM_MAP.get(tok, tok)
        if len(mapped) <= 1 or mapped in _FILLER_WORDS:
            continue
        out.add(mapped)
    return out


def compute_symptom_similarity(tokens_a: Set[str], tokens_b: Set[str], raw_a: str = "", raw_b: str = "") -> float:
    """Compute hybrid Dice + Jaccard token similarity with normalized containment boost."""
    if not tokens_a or not tokens_b:
        return 0.0
    inter = len(tokens_a & tokens_b)
    if inter == 0:
        return 0.0
    jaccard = inter / float(len(tokens_a | tokens_b))
    dice = (2.0 * inter) / float(len(tokens_a) + len(tokens_b))
    containment = inter / float(min(len(tokens_a), len(tokens_b)))
    score = 0.45 * dice + 0.30 * jaccard + 0.25 * containment
    # Require at least 2 shared meaningful tokens unless both are single-token queries
    if inter == 1 and max(len(tokens_a), len(tokens_b)) >= 2:
        score *= 0.65
    if raw_a and raw_b and raw_a.strip().lower() == raw_b.strip().lower():
        score = 1.0
    return round(min(1.0, score), 4)


class FixMemoryStore:
    """Thread-safe SQLite store for verified self-learning remediation recipes."""

    _instance: Optional["FixMemoryStore"] = None
    _lock = threading.Lock()

    def __init__(self, db_path: Optional[Path] = None) -> None:
        self.db_path = Path(db_path) if db_path else _DEFAULT_DB_PATH
        self._rw_lock = threading.Lock()
        self._init_db()

    @classmethod
    def get_instance(cls) -> "FixMemoryStore":
        with cls._lock:
            if cls._instance is None:
                cls._instance = cls()
            return cls._instance

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._rw_lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS fix_recipes (
                        recipe_id TEXT PRIMARY KEY,
                        symptom_text TEXT NOT NULL,
                        symptom_tokens TEXT NOT NULL,
                        problem_category TEXT NOT NULL,
                        understood_problem TEXT NOT NULL,
                        root_cause_reasoning TEXT NOT NULL,
                        hypothesis_title TEXT NOT NULL,
                        execution_type TEXT NOT NULL,
                        fix_command TEXT NOT NULL,
                        verify_probe TEXT NOT NULL,
                        entry_action_json TEXT NOT NULL,
                        ui_goal TEXT NOT NULL,
                        times_solved INTEGER NOT NULL DEFAULT 1,
                        success_count INTEGER NOT NULL DEFAULT 1,
                        failure_count INTEGER NOT NULL DEFAULT 0,
                        avg_duration_sec REAL NOT NULL DEFAULT 0.0,
                        last_used_at TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    )
                    """
                )
                conn.commit()
            finally:
                conn.close()

    def lookup(self, user_input: str, min_similarity: float = 0.62) -> Optional[Dict[str, Any]]:
        """
        Match a user problem/goal against previously verified winning recipes in < 10ms.
        Only returns recipes with a strong historical success rate (>= 60%).
        """
        t0 = time.perf_counter()
        q_tokens = tokenize_symptom(user_input)
        if not q_tokens:
            return None

        best_row: Optional[Dict[str, Any]] = None
        best_score = 0.0

        with self._rw_lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM fix_recipes WHERE success_count >= 1 ORDER BY times_solved DESC, last_used_at DESC LIMIT 200"
                ).fetchall()
            finally:
                conn.close()

        for row in rows:
            total = int(row["success_count"]) + int(row["failure_count"])
            rate = (int(row["success_count"]) / float(total)) if total > 0 else 0.0
            if rate < 0.60:
                continue
            r_tokens = set(json.loads(row["symptom_tokens"] or "[]"))
            sim = compute_symptom_similarity(q_tokens, r_tokens, user_input, row["symptom_text"])
            if sim >= min_similarity and sim > best_score:
                best_score = sim
                best_row = dict(row)
                best_row["similarity"] = sim
                best_row["success_rate"] = round(rate * 100.0, 1)

        if not best_row:
            return None

        best_row["lookup_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
        best_row["entry_action"] = json.loads(best_row.get("entry_action_json") or '{"type":"NONE","target":""}')
        best_row["badge"] = (
            f"Memory Hit: Solved {best_row['times_solved']}x before · "
            f"{int(round(best_row['success_rate']))}% success ({best_row['lookup_ms']}ms)"
        )
        return best_row

    def build_fast_plan_from_memory(self, user_input: str, match: Dict[str, Any]) -> Dict[str, Any]:
        """Convert a Fix Memory match into a full GeminiDecisionEngine-compatible plan."""
        h1 = {
            "id": "H1",
            "title": match["hypothesis_title"],
            "why_likely": f"{match['badge']} — Verified previously for '{match['symptom_text']}'.",
            "execution_type": match["execution_type"],
            "fix_command": match["fix_command"],
            "verify_probe": match["verify_probe"],
            "entry_action": match.get("entry_action") or {"type": "NONE", "target": ""},
            "ui_goal": match["ui_goal"],
            "when_to_abandon": "If remembered fix fails, escalate to fresh Gemini investigation.",
        }
        return {
            "input_type": "PROBLEM_REPORT" if match["execution_type"] == "SAFE_FIX_COMMAND" else "DIRECT_GOAL",
            "problem_category": match["problem_category"],
            "understood_problem": match["understood_problem"],
            "root_cause_reasoning": (
                f"[Self-Learning Fix Memory · {match['badge']}] "
                f"{match['root_cause_reasoning']}"
            ),
            "evidence_summary": f"Matched verified recipe {match['recipe_id']} (similarity={match['similarity']}).",
            "confidence_score": round(min(0.99, 0.85 + 0.14 * float(match["similarity"])), 2),
            "confidence_rationale": match["badge"],
            "hypotheses": [h1],
            "initial_entry_action": h1["entry_action"],
            "freefall_compiled_goal": match["ui_goal"] or match["hypothesis_title"] or user_input,
            "verification_criteria": "Verify remembered remediation succeeds and resolves the Windows state.",
            "live_evidence": [],
            "memory_hit": True,
            "memory_recipe_id": match["recipe_id"],
            "memory_badge": match["badge"],
            "memory_lookup_ms": match["lookup_ms"],
            "memory_times_solved": match["times_solved"],
            "memory_success_rate": match["success_rate"],
        }

    def record_solution(
        self,
        *,
        user_input: str,
        plan: Dict[str, Any],
        winning_hypothesis: Dict[str, Any],
        duration_sec: float = 0.0,
    ) -> Optional[Dict[str, Any]]:
        """Learn or strengthen a verified winning recipe in SQLite."""
        tokens = sorted(tokenize_symptom(user_input))
        if not tokens:
            return None

        exec_type = str(winning_hypothesis.get("execution_type") or "GUI_SETTINGS").upper()
        fix_cmd = str(winning_hypothesis.get("fix_command") or "").strip()
        verify_probe = str(winning_hypothesis.get("verify_probe") or "").strip()
        entry_action = winning_hypothesis.get("entry_action") or {"type": "NONE", "target": ""}
        ui_goal = str(winning_hypothesis.get("ui_goal") or "").strip()
        title = str(winning_hypothesis.get("title") or "Verified Fix").strip()

        # Only learn actionable recipes that actually have a command, entry target, or concrete UI goal
        if not (fix_cmd or entry_action.get("target") or ui_goal):
            return None

        now = _utc_now_iso()
        existing_id = str(plan.get("memory_recipe_id") or "").strip()

        with self._rw_lock:
            conn = self._connect()
            try:
                row = None
                if existing_id:
                    row = conn.execute(
                        "SELECT * FROM fix_recipes WHERE recipe_id = ?", (existing_id,)
                    ).fetchone()
                if row is None:
                    # Check if a near-identical recipe already exists so we increment instead of duplicating
                    for cand in conn.execute("SELECT * FROM fix_recipes LIMIT 200").fetchall():
                        c_tokens = set(json.loads(cand["symptom_tokens"] or "[]"))
                        if compute_symptom_similarity(set(tokens), c_tokens, user_input, cand["symptom_text"]) >= 0.80:
                            if cand["fix_command"] == fix_cmd and cand["execution_type"] == exec_type:
                                row = cand
                                break

                if row is not None:
                    new_times = int(row["times_solved"]) + 1
                    new_succ = int(row["success_count"]) + 1
                    old_avg = float(row["avg_duration_sec"] or 0.0)
                    new_avg = round(((old_avg * (new_times - 1)) + float(duration_sec)) / float(new_times), 2)
                    conn.execute(
                        """
                        UPDATE fix_recipes
                        SET times_solved = ?, success_count = ?, avg_duration_sec = ?, last_used_at = ?
                        WHERE recipe_id = ?
                        """,
                        (new_times, new_succ, new_avg, now, row["recipe_id"]),
                    )
                    conn.commit()
                    return {"recipe_id": row["recipe_id"], "times_solved": new_times, "updated": True}

                recipe_id = f"MEM-{uuid.uuid4().hex[:8].upper()}"
                conn.execute(
                    """
                    INSERT INTO fix_recipes (
                        recipe_id, symptom_text, symptom_tokens, problem_category,
                        understood_problem, root_cause_reasoning, hypothesis_title,
                        execution_type, fix_command, verify_probe, entry_action_json,
                        ui_goal, times_solved, success_count, failure_count,
                        avg_duration_sec, last_used_at, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 1, 0, ?, ?, ?)
                    """,
                    (
                        recipe_id,
                        redact_sensitive_output(user_input)[:260],
                        json.dumps(tokens),
                        str(plan.get("problem_category") or "Windows Troubleshooting")[:80],
                        redact_sensitive_output(str(plan.get("understood_problem") or user_input))[:300],
                        redact_sensitive_output(str(plan.get("root_cause_reasoning") or ""))[:500],
                        title[:160],
                        exec_type,
                        fix_cmd[:320],
                        verify_probe[:280],
                        json.dumps(entry_action, ensure_ascii=True),
                        ui_goal[:240],
                        round(float(duration_sec or 0.0), 2),
                        now,
                        now,
                    ),
                )
                conn.commit()
                return {"recipe_id": recipe_id, "times_solved": 1, "updated": False}
            finally:
                conn.close()

    def record_failure(self, recipe_id: str) -> None:
        if not recipe_id:
            return
        with self._rw_lock:
            conn = self._connect()
            try:
                conn.execute(
                    "UPDATE fix_recipes SET failure_count = failure_count + 1, last_used_at = ? WHERE recipe_id = ?",
                    (_utc_now_iso(), recipe_id),
                )
                conn.commit()
            finally:
                conn.close()

    def list_recipes(self, limit: int = 30) -> List[Dict[str, Any]]:
        with self._rw_lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM fix_recipes ORDER BY times_solved DESC, last_used_at DESC LIMIT ?",
                    (max(1, int(limit)),),
                ).fetchall()
            finally:
                conn.close()

        out: List[Dict[str, Any]] = []
        for r in rows:
            total = int(r["success_count"]) + int(r["failure_count"])
            rate = round((int(r["success_count"]) / float(total)) * 100.0, 1) if total > 0 else 100.0
            out.append({
                "recipe_id": r["recipe_id"],
                "symptom_text": r["symptom_text"],
                "problem_category": r["problem_category"],
                "hypothesis_title": r["hypothesis_title"],
                "execution_type": r["execution_type"],
                "fix_command": r["fix_command"],
                "times_solved": int(r["times_solved"]),
                "success_rate": rate,
                "avg_duration_sec": float(r["avg_duration_sec"]),
                "last_used_at": r["last_used_at"],
            })
        return out

    def delete_recipe(self, recipe_id: str) -> bool:
        with self._rw_lock:
            conn = self._connect()
            try:
                res = conn.execute("DELETE FROM fix_recipes WHERE recipe_id = ?", (recipe_id,))
                conn.commit()
                return bool(res.rowcount and res.rowcount > 0)
            finally:
                conn.close()

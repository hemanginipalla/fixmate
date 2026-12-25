"""Lightweight Continuous Log Error Agent & Fast In-Memory RCA Memory Index.

Design goals:
1. Error-only detection: strictly ignores INFO/DEBUG/benign lines; only captures
   genuine errors, exceptions, tracebacks, crashes, timeouts, and 5xx failures.
2. Lightweight continuous observation: tracks per-file byte offsets so each poll
   reads only newly appended bytes (near-zero CPU & memory overhead), with an
   instant ON/OFF toggle exposed to the UI.
3. Detailed deterministic reasoning: every detected error is classified, mapped
   to a component, enriched with NetworkX upstream/downstream dependency impact,
   and stored with structured reasoning (zero LLM hallucination).
4. Fast RCA memory comparison: maintains an in-memory inverted token index over
   all detected log errors and RCA incidents so user prompts can check whether
   RCA already knows about the issue in < 2 ms.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import networkx as nx

from rca.dependency_graph import KNOWN_FAILURE_RULES, DependencyGraphStore
from rca.models import UnifiedEvent, utc_now_iso
from rca.schema import (
    DEFAULT_DB_PATH,
    get_rca_conn,
    init_rca_db,
    insert_system_event,
    list_log_agent_errors,
    upsert_log_agent_error,
)

NETRA_ROOT = Path(__file__).resolve().parent.parent

# Strict error-only detection patterns (order = highest specificity first)
ERROR_RULES: List[Dict[str, Any]] = [
    {
        "category": "DATABASE_CONNECTION_ERROR",
        "component": "database_connection",
        "severity": "CRITICAL",
        "pattern": re.compile(
            r"(OperationalError|DatabaseError|database is locked|could not connect to server|"
            r"connection to server .* failed|postgres(?:ql)?.*(stopped|refused|timeout|1067)|"
            r"sqlite3\.\w*Error|sqlalchemy\.exc\.\w*Error|port 5432|port 3306)",
            re.IGNORECASE,
        ),
        "why": "Matched database connectivity, lock contention, or storage engine failure signature.",
        "probable_cause": (
            "The database service is unavailable, overloaded, or rejecting connections, "
            "which prevents upstream API handlers from reading/writing state."
        ),
        "next_step": "Verify database service status, check lock/pool saturation, and inspect DB engine logs.",
    },
    {
        "category": "HTTP_5XX_ERROR",
        "component": "backend_api",
        "severity": "HIGH",
        "pattern": re.compile(
            r"(HTTP[/\s]+50[0-4]|status[_\s]?code[=:\s]+50[0-4]|Internal Server Error|"
            r"Bad Gateway|Service Unavailable|Gateway Timeout|\"\s+50[0-4]\s+)",
            re.IGNORECASE,
        ),
        "why": "Matched HTTP 5xx server-side error response in backend API logs.",
        "probable_cause": (
            "A backend API endpoint failed to complete a request, commonly caused by an unhandled "
            "exception or a failing upstream dependency (database or network)."
        ),
        "next_step": "Inspect the matching API traceback and verify database & network health probes.",
    },
    {
        "category": "NETWORK_DNS_ERROR",
        "component": "network_stack",
        "severity": "HIGH",
        "pattern": re.compile(
            r"(ConnectionRefusedError|ConnectionResetError|NameResolutionError|gaierror|"
            r"getaddrinfo failed|DNS[_\s]+(failure|timeout|error)|ReadTimeout|ConnectTimeout|"
            r"Max retries exceeded|socket\.timeout|WinError 1006[01])",
            re.IGNORECASE,
        ),
        "why": "Matched network socket, DNS resolution, or TCP connection timeout/refusal signature.",
        "probable_cause": (
            "Outbound or local TCP/DNS connectivity failed due to a stopped target service, "
            "DNS resolver issue, or firewall/socket drop."
        ),
        "next_step": "Check target port reachability, DNS resolution (Dnscache), and local firewall rules.",
    },
    {
        "category": "MEMORY_RESOURCE_ERROR",
        "component": "host_resources",
        "severity": "CRITICAL",
        "pattern": re.compile(
            r"(MemoryError|OutOfMemory|OOM|No space left on device|Disk full|"
            r"Insufficient system resources|CPU usage elevated|Memory usage elevated)",
            re.IGNORECASE,
        ),
        "why": "Matched host memory, disk space, or resource exhaustion error signature.",
        "probable_cause": (
            "System RAM, disk capacity, or OS handle limits were exhausted, causing allocations "
            "or writes to fail across dependent processes."
        ),
        "next_step": "Identify the top CPU/RAM-consuming process and verify free disk space on the system drive.",
    },
    {
        "category": "PERMISSION_ACCESS_ERROR",
        "component": "windows_services",
        "severity": "HIGH",
        "pattern": re.compile(
            r"(PermissionError|Access is denied|WinError 5|EACCES|UnauthorizedAccessException)",
            re.IGNORECASE,
        ),
        "why": "Matched OS permission or access-denied error signature.",
        "probable_cause": (
            "A process attempted to access a protected file, registry key, or Windows service "
            "without sufficient privileges or while locked by another process."
        ),
        "next_step": "Check file/service ACL permissions, elevation context, and whether another process holds a lock.",
    },
    {
        "category": "SERVICE_CRASH_ERROR",
        "component": "windows_services",
        "severity": "CRITICAL",
        "pattern": re.compile(
            r"(SERVICE_STOPPED|terminated unexpectedly|exit code 1067|Segmentation fault|"
            r"Access violation|0xC0000005|APPLICATION_CRASH|fatal error|CRITICAL)",
            re.IGNORECASE,
        ),
        "why": "Matched critical service termination or process crash signature.",
        "probable_cause": (
            "A critical background service or runtime process crashed or terminated unexpectedly, "
            "triggering cascading failures in dependent components."
        ),
        "next_step": "Check Windows Event Log (System/Application) for crash codes and restart the stopped service after review.",
    },
    {
        "category": "EXCEPTION_TRACEBACK",
        "component": "application",
        "severity": "HIGH",
        "pattern": re.compile(
            r"(Traceback \(most recent call last\)|\b\w+Error:|\b\w+Exception:|"
            r"\bERROR\b[:\s-]|\[ERROR\]|\bFATAL\b|\bFAILED\b)",
            re.IGNORECASE,
        ),
        "why": "Matched unhandled runtime exception, stack traceback, or explicit ERROR log level.",
        "probable_cause": (
            "An unhandled runtime exception occurred in the application or backend worker thread."
        ),
        "next_step": "Inspect the full traceback surrounding this line and correlate with recent component changes.",
    },
]

# Explicit benign/noise line filter so we NEVER store non-errors
BENIGN_LINE_RE = re.compile(
    r"(^\s*$|\"\s+(200|201|204|301|302|304)\s+|\b(INFO|DEBUG)\b(?!.*(Error|Exception|Traceback|CRITICAL|FATAL|500|502|503|504)))",
    re.IGNORECASE,
)

STOP_WORDS: Set[str] = {
    "the", "and", "for", "with", "that", "this", "from", "have", "has", "was",
    "were", "are", "is", "not", "but", "can", "you", "your", "please", "help",
    "fix", "issue", "problem", "check", "why", "what", "how", "when", "does",
    "did", "into", "onto", "about", "there", "their", "then", "than", "also",
    "just", "very", "some", "any", "all", "get", "got", "getting", "having",
}

TOKEN_RE = re.compile(r"[a-z0-9_.-]{2,}")


def tokenize_text(text: str) -> Set[str]:
    """Fast normalized tokenizer preserving error codes, ports, and snake_case identifiers."""
    if not text:
        return set()
    raw_tokens = TOKEN_RE.findall(text.lower())
    out: Set[str] = set()
    for tok in raw_tokens:
        clean = tok.strip("._-")
        if len(clean) < 2 or clean in STOP_WORDS:
            continue
        out.add(clean)
        # Also split snake_case / dotted tokens (e.g. database_service -> database, service)
        if "_" in clean or "." in clean or "-" in clean:
            for part in re.split(r"[_.-]+", clean):
                if len(part) >= 2 and part not in STOP_WORDS:
                    out.add(part)
    return out


def _normalize_fingerprint(source_path: str, category: str, message: str) -> str:
    """Create a stable fingerprint stripping volatile timestamps/numbers/UUIDs for deduplication."""
    norm = re.sub(r"\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?", "", message)
    norm = re.sub(r"\b[0-9a-f]{8,}\b", "<hex>", norm, flags=re.IGNORECASE)
    norm = re.sub(r"\s+", " ", norm).strip().lower()[:220]
    raw = f"{source_path}|{category}|{norm}"
    return hashlib.sha1(raw.encode("utf-8", errors="ignore")).hexdigest()[:20]


def classify_error_line(
    line: str,
    source_path: str = "",
    graph: Optional[nx.DiGraph] = None,
) -> Optional[Dict[str, Any]]:
    """Return error classification + detailed reasoning if `line` is a genuine error, else None."""
    stripped = (line or "").strip()
    if not stripped or len(stripped) < 4:
        return None
    if BENIGN_LINE_RE.search(stripped):
        return None

    matched_rule = None
    matched_snippet = ""
    for rule in ERROR_RULES:
        m = rule["pattern"].search(stripped)
        if m:
            matched_rule = rule
            matched_snippet = m.group(0)
            break

    if not matched_rule:
        return None

    comp = matched_rule["component"]
    # Refine component using line/file hints
    low = stripped.lower()
    fname = (source_path or "").lower()
    if comp == "application" and ("flask" in low or "werkzeug" in low or "/api/" in low or "app" in fname):
        comp = "backend_api"
    elif "postgres" in low or "mysql" in low or "sqlite" in low:
        comp = "database_service" if ("stopped" in low or "exit code" in low or "corrupt" in low) else "database_connection"

    downstream_impact: List[str] = []
    upstream_deps: List[str] = []
    if graph is not None and comp in graph:
        try:
            # In DependencyGraphStore, u -> v means u depends_on v
            downstream_impact = sorted(nx.ancestors(graph, comp))
            upstream_deps = sorted(nx.descendants(graph, comp))
        except Exception:
            pass

    rule_meta = KNOWN_FAILURE_RULES.get(comp, {})
    next_step = matched_rule["next_step"] or rule_meta.get("next_step") or "Inspect surrounding log context."

    impact_clause = (
        f" Can cascade to downstream dependents: {', '.join(downstream_impact)}."
        if downstream_impact
        else " Isolated to this component in the current dependency graph."
    )
    reasoning_summary = (
        f"[{matched_rule['category']}] Triggered by '{matched_snippet}' in {source_path or 'log stream'}. "
        f"{matched_rule['probable_cause']}{impact_clause}"
    )

    detailed_reasoning = {
        "why_detected": f"{matched_rule['why']} (matched token: '{matched_snippet}')",
        "error_category": matched_rule["category"],
        "component": comp,
        "probable_cause": matched_rule["probable_cause"],
        "downstream_impact": downstream_impact,
        "upstream_dependencies": upstream_deps,
        "recommended_next_step": next_step,
        "matched_signal": matched_snippet,
    }

    return {
        "error_id": f"LOGERR-{uuid.uuid4().hex[:8].upper()}",
        "fingerprint": _normalize_fingerprint(source_path, matched_rule["category"], stripped),
        "timestamp": utc_now_iso(),
        "source": "log_file_agent",
        "source_path": source_path,
        "component": comp,
        "error_category": matched_rule["category"],
        "severity": matched_rule["severity"],
        "raw_message": stripped[:500],
        "reasoning_summary": reasoning_summary,
        "detailed_reasoning": detailed_reasoning,
    }


class RCAMemoryIndex:
    """Fast in-memory inverted index over RCA incidents and detected log errors.

    Allows sub-millisecond comparison of any user prompt against stored RCA
    knowledge to determine whether RCA already captured the issue.
    """

    def __init__(self, db_path: Optional[Path] = None) -> None:
        self.db_path = db_path or DEFAULT_DB_PATH
        self._lock = threading.RLock()
        self._docs: Dict[str, Dict[str, Any]] = {}
        self._doc_tokens: Dict[str, Set[str]] = {}
        self._inverted: Dict[str, Set[str]] = {}
        self._hydrated = False

    def hydrate(self, force: bool = False) -> int:
        """Load existing log_agent_errors and incidents from SQLite into RAM."""
        with self._lock:
            if self._hydrated and not force:
                return len(self._docs)
            self._docs.clear()
            self._doc_tokens.clear()
            self._inverted.clear()

            init_rca_db(self.db_path)
            conn = get_rca_conn(self.db_path)
            try:
                # 1. Index log_agent_errors
                for r in conn.execute(
                    """
                    SELECT error_id, timestamp, source, source_path, line_number,
                           component, error_category, severity, raw_message,
                           reasoning_summary, detailed_reasoning_json, occurrence_count, last_seen
                    FROM log_agent_errors
                    ORDER BY last_seen DESC
                    LIMIT 400
                    """
                ).fetchall():
                    d = dict(r)
                    try:
                        d["detailed_reasoning"] = json.loads(d.pop("detailed_reasoning_json") or "{}")
                    except Exception:
                        d["detailed_reasoning"] = {}
                    self._add_doc_locked("log_error", d["error_id"], d)

                # 2. Index RCA incidents
                for r in conn.execute(
                    """
                    SELECT incident_id, title, severity, status, primary_root_cause,
                           confidence_level, confidence_score, why_selected,
                           recommended_resolution, next_diagnostic_step,
                           affected_components_json, created_at, updated_at
                    FROM incidents
                    ORDER BY updated_at DESC
                    LIMIT 200
                    """
                ).fetchall():
                    d = dict(r)
                    try:
                        d["affected_components"] = json.loads(d.pop("affected_components_json") or "[]")
                    except Exception:
                        d["affected_components"] = []
                    self._add_doc_locked("incident", d["incident_id"], d)
            finally:
                conn.close()

            self._hydrated = True
            return len(self._docs)

    def index_log_error(self, error_record: Dict[str, Any]) -> None:
        with self._lock:
            if not self._hydrated:
                self.hydrate()
            self._add_doc_locked("log_error", error_record["error_id"], error_record)

    def index_incident(self, incident_report: Dict[str, Any]) -> None:
        with self._lock:
            if not self._hydrated:
                self.hydrate()
            doc = {
                "incident_id": incident_report.get("incident_id"),
                "title": incident_report.get("title", ""),
                "severity": incident_report.get("severity", "MEDIUM"),
                "status": incident_report.get("status", "Awaiting verification"),
                "primary_root_cause": incident_report.get("most_likely_root_cause")
                or incident_report.get("primary_root_cause", ""),
                "confidence_level": incident_report.get("confidence_level", "LOW"),
                "confidence_score": incident_report.get("confidence_score", 0.0),
                "why_selected": incident_report.get("why_selected", ""),
                "recommended_resolution": incident_report.get("recommended_resolution", ""),
                "next_diagnostic_step": incident_report.get("next_diagnostic_step", ""),
                "affected_components": incident_report.get("affected_components", []),
                "updated_at": incident_report.get("updated_at") or utc_now_iso(),
            }
            if doc["incident_id"]:
                self._add_doc_locked("incident", str(doc["incident_id"]), doc)

    def _add_doc_locked(self, kind: str, item_id: str, payload: Dict[str, Any]) -> None:
        doc_key = f"{kind}:{item_id}"
        # Remove old tokens if updating
        old_toks = self._doc_tokens.pop(doc_key, None)
        if old_toks:
            for t in old_toks:
                bucket = self._inverted.get(t)
                if bucket:
                    bucket.discard(doc_key)

        if kind == "log_error":
            text = " ".join(
                [
                    str(payload.get("component", "")),
                    str(payload.get("error_category", "")),
                    str(payload.get("source_path", "")),
                    str(payload.get("raw_message", "")),
                    str(payload.get("reasoning_summary", "")),
                ]
            )
        else:
            text = " ".join(
                [
                    str(payload.get("title", "")),
                    str(payload.get("primary_root_cause", "")),
                    str(payload.get("why_selected", "")),
                    str(payload.get("recommended_resolution", "")),
                    " ".join(payload.get("affected_components") or []),
                ]
            )

        tokens = tokenize_text(text)
        self._docs[doc_key] = {"kind": kind, "id": item_id, "data": payload, "text_lower": text.lower()}
        self._doc_tokens[doc_key] = tokens
        for t in tokens:
            self._inverted.setdefault(t, set()).add(doc_key)

    def size(self) -> int:
        with self._lock:
            if not self._hydrated:
                self.hydrate()
            return len(self._docs)

    def search(self, query: str, top_k: int = 5, min_score: float = 0.18) -> Dict[str, Any]:
        """Compare user prompt against in-memory RCA index and retrieve matches fast."""
        t0 = time.perf_counter()
        q_clean = (query or "").strip()
        q_tokens = tokenize_text(q_clean)

        with self._lock:
            if not self._hydrated:
                self.hydrate()

            if not q_tokens or not self._docs:
                latency_ms = round((time.perf_counter() - t0) * 1000, 3)
                return {
                    "matched": False,
                    "query": q_clean,
                    "latency_ms": latency_ms,
                    "indexed_count": len(self._docs),
                    "best_match": None,
                    "matching_incidents": [],
                    "matching_log_errors": [],
                    "summary": "No matching RCA incidents or log errors found in memory.",
                }

            candidate_keys: Set[str] = set()
            for tok in q_tokens:
                hits = self._inverted.get(tok)
                if hits:
                    candidate_keys.update(hits)

            scored: List[Tuple[float, List[str], Dict[str, Any]]] = []
            q_low = q_clean.lower()

            for key in candidate_keys:
                doc = self._docs[key]
                dtoks = self._doc_tokens[key]
                overlap = q_tokens & dtoks
                if not overlap:
                    continue

                # Query coverage + Jaccard blend
                q_cov = len(overlap) / len(q_tokens)
                jaccard = len(overlap) / max(1, len(q_tokens | dtoks))
                score = 0.72 * q_cov + 0.28 * jaccard

                # Bonus for exact numeric error codes (e.g. 500, 5432, 1067) or substring match
                if any(tok.isdigit() and len(tok) >= 3 for tok in overlap):
                    score += 0.20
                if len(q_low) >= 6 and q_low in doc["text_lower"]:
                    score += 0.25

                sev = str(doc["data"].get("severity", "")).upper()
                if sev == "CRITICAL":
                    score += 0.05
                elif sev == "HIGH":
                    score += 0.03

                score = min(1.0, round(score, 4))
                if score >= min_score:
                    scored.append((score, sorted(overlap), doc))

            scored.sort(key=lambda x: x[0], reverse=True)

            matching_incidents: List[Dict[str, Any]] = []
            matching_log_errors: List[Dict[str, Any]] = []
            for score, matched_terms, doc in scored[: top_k * 2]:
                entry = {
                    "kind": doc["kind"],
                    "id": doc["id"],
                    "match_score": score,
                    "matched_terms": matched_terms,
                    **doc["data"],
                }
                if doc["kind"] == "incident" and len(matching_incidents) < top_k:
                    matching_incidents.append(entry)
                elif doc["kind"] == "log_error" and len(matching_log_errors) < top_k:
                    matching_log_errors.append(entry)

            best_match = None
            if scored:
                top_score, top_terms, top_doc = scored[0]
                best_match = {
                    "kind": top_doc["kind"],
                    "id": top_doc["id"],
                    "match_score": top_score,
                    "matched_terms": top_terms,
                    **top_doc["data"],
                }

            latency_ms = round((time.perf_counter() - t0) * 1000, 3)
            matched = bool(matching_incidents or matching_log_errors)

            if matched and best_match:
                if best_match["kind"] == "incident":
                    summary = (
                        f"RCA memory hit ({latency_ms} ms): Incident {best_match['id']} — "
                        f"{best_match.get('primary_root_cause')} "
                        f"(confidence {best_match.get('confidence_level')}, score {best_match['match_score']:.2f})."
                    )
                else:
                    summary = (
                        f"RCA log memory hit ({latency_ms} ms): [{best_match.get('error_category')}] "
                        f"on {best_match.get('component')} — {best_match.get('reasoning_summary')}"
                    )
            else:
                summary = f"Checked {len(self._docs)} RCA memory record(s) in {latency_ms} ms; no matching issue found."

            return {
                "matched": matched,
                "query": q_clean,
                "latency_ms": latency_ms,
                "indexed_count": len(self._docs),
                "best_match": best_match,
                "matching_incidents": matching_incidents,
                "matching_log_errors": matching_log_errors,
                "summary": summary,
            }


class LightweightLogErrorAgent:
    """Continuous background log observer that detects ONLY errors, stores them,
    builds detailed reasoning, and updates the fast in-memory RCA index.
    """

    def __init__(
        self,
        db_path: Optional[Path] = None,
        memory_index: Optional[RCAMemoryIndex] = None,
        log_dirs: Optional[List[Path]] = None,
        poll_interval_sec: float = 2.0,
    ) -> None:
        self.db_path = db_path or DEFAULT_DB_PATH
        self.memory_index = memory_index or RCAMemoryIndex(db_path=self.db_path)
        self.graph_store = DependencyGraphStore(db_path=self.db_path)
        self.log_dirs = log_dirs or [NETRA_ROOT]
        self.poll_interval_sec = max(0.5, float(poll_interval_sec))

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._running = False
        self._started_at: Optional[str] = None
        self._last_scan_at: Optional[str] = None
        self._total_scans = 0
        self._errors_detected_session = 0
        self._file_offsets: Dict[str, Tuple[int, int]] = {}  # path -> (byte_offset, line_num)

    def start(self) -> Dict[str, Any]:
        with self._lock:
            if self._running and self._thread and self._thread.is_alive():
                return self.get_status()
            self._stop_event.clear()
            self._running = True
            self._started_at = utc_now_iso()
            self._thread = threading.Thread(
                target=self._run_loop,
                name="FixmateLightweightLogAgent",
                daemon=True,
            )
            self._thread.start()
        return self.get_status()

    def stop(self) -> Dict[str, Any]:
        with self._lock:
            self._running = False
            self._stop_event.set()
            t = self._thread
        if t and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=2.0)
        return self.get_status()

    def toggle(self, enabled: Optional[bool] = None) -> Dict[str, Any]:
        with self._lock:
            target = (not self._running) if enabled is None else bool(enabled)
        return self.start() if target else self.stop()

    def _discover_log_files(self) -> List[Path]:
        found: List[Path] = []
        seen: Set[str] = set()
        for d in self.log_dirs:
            if not d.exists():
                continue
            for p in sorted(d.glob("*.log")):
                key = str(p.resolve())
                if key not in seen and p.is_file():
                    seen.add(key)
                    found.append(p)
        return found

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.scan_once()
            except Exception:
                pass
            self._stop_event.wait(self.poll_interval_sec)

    def scan_once(self) -> Dict[str, Any]:
        """Perform one lightweight incremental scan across watched *.log files."""
        files = self._discover_log_files()
        graph = self.graph_store.load_graph()
        new_errors: List[Dict[str, Any]] = []

        for lf in files:
            key = str(lf.resolve())
            try:
                size = lf.stat().st_size
                prev_offset, prev_line = self._file_offsets.get(key, (0, 0))
                if size < prev_offset:
                    # Log rotated or truncated
                    prev_offset, prev_line = 0, 0
                if size == prev_offset:
                    continue

                with lf.open("r", encoding="utf-8", errors="replace") as fh:
                    fh.seek(prev_offset)
                    chunk = fh.read()
                    new_offset = fh.tell()

                lines = chunk.splitlines()
                line_num = prev_line
                for line in lines:
                    line_num += 1
                    classified = classify_error_line(line, source_path=lf.name, graph=graph)
                    if classified is None:
                        continue
                    classified["line_number"] = line_num
                    stored = self._store_detected_error(classified)
                    new_errors.append(stored)

                self._file_offsets[key] = (new_offset, line_num)
            except Exception:
                continue

        with self._lock:
            self._last_scan_at = utc_now_iso()
            self._total_scans += 1
            self._errors_detected_session += len(new_errors)

        return {
            "scanned_files": [f.name for f in files],
            "new_errors_count": len(new_errors),
            "new_errors": new_errors,
            "scanned_at": self._last_scan_at,
        }

    def ingest_log_line(self, line: str, source_path: str = "live_stream.log", line_number: Optional[int] = None) -> Optional[Dict[str, Any]]:
        """Evaluate a single log line; store & index ONLY if it is a genuine error."""
        graph = self.graph_store.load_graph()
        classified = classify_error_line(line, source_path=source_path, graph=graph)
        if classified is None:
            return None
        classified["line_number"] = line_number
        return self._store_detected_error(classified)

    def _store_detected_error(self, classified: Dict[str, Any]) -> Dict[str, Any]:
        # 1. Also store in system_events so RCA correlation/ranking sees it immediately
        ev = UnifiedEvent(
            source=classified["source"],
            component=classified["component"],
            event_type=classified["error_category"],
            severity=classified["severity"],
            message=classified["raw_message"],
            evidence={
                "source_path": classified.get("source_path"),
                "line_number": classified.get("line_number"),
                "reasoning_summary": classified["reasoning_summary"],
                "detailed_reasoning": classified["detailed_reasoning"],
            },
        )
        classified["event_id"] = ev.event_id
        stored = upsert_log_agent_error(classified, db_path=self.db_path)

        # Only insert into system_events on first occurrence or every 5th repeat to avoid noise
        if not stored.get("deduplicated") or (stored.get("occurrence_count", 1) % 5 == 0):
            insert_system_event(ev, db_path=self.db_path)

        # 2. Update fast in-memory index immediately
        self.memory_index.index_log_error(stored)
        return stored

    def get_status(self) -> Dict[str, Any]:
        files = self._discover_log_files()
        recent = list_log_agent_errors(limit=25, db_path=self.db_path)
        with self._lock:
            return {
                "running": self._running,
                "started_at": self._started_at,
                "last_scan_at": self._last_scan_at,
                "poll_interval_sec": self.poll_interval_sec,
                "total_scans": self._total_scans,
                "errors_detected_session": self._errors_detected_session,
                "stored_errors_count": len(recent),
                "watched_files": [f.name for f in files],
                "watched_file_count": len(files),
                "memory_indexed_count": self.memory_index.size(),
            }

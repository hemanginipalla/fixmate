"""Sensitive Information Redaction for FIXMATE Incident Reports."""

from __future__ import annotations

import re
from typing import Any

REDACTION_PATTERNS = [
    (re.compile(r"(?i)(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret)\s*[:=]\s*['\"]?[^\s'\",;}{]{4,}['\"]?"), r"\1=[REDACTED]"),
    (re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]+=*\b", re.I), "Bearer [REDACTED_TOKEN]"),
    (re.compile(r"(?i)\b(?:cookie|set-cookie|sessionid|jsessionid)\s*[:=]\s*[^;\r\n]+"), "[REDACTED_COOKIE]"),
    (re.compile(r"\b(?:AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{24,}|ya29\.[A-Za-z0-9_-]{20,})\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
    (re.compile(r"(?i)([A-Z]:\\Users\\)[^\\/\s'\"]+"), r"\1[REDACTED_USER]"),
]


def redact_text(text: str) -> str:
    s = text or ""
    for pat, repl in REDACTION_PATTERNS:
        s = pat.sub(repl, s)
    return s


def redact_object(obj: Any) -> Any:
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, list):
        return [redact_object(v) for v in obj]
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if any(sec in kl for sec in ("password", "secret", "token", "cookie", "private_key", "api_key")):
                out[k] = "[REDACTED]"
            else:
                out[k] = redact_object(v)
        return out
    return obj

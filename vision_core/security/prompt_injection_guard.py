"""
FIXMATE Prompt Injection Security Guard (Direct & Indirect Defense).

Protects the Vision Agent and Gemini Decision Engine against:
1. Direct prompt injection (instruction override, role hijacking, safety bypass, delimiter spoofing).
2. Indirect prompt injection embedded in untrusted OS probe outputs, window titles, or screen text.
3. Encoded/obfuscated command smuggling (Base64 / -EncodedCommand / hidden shell payloads).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Tuple


@dataclass
class PromptInjectionResult:
    safe: bool
    severity: str  # NONE, MEDIUM, HIGH, CRITICAL
    matched_rules: List[str]
    reason: str = ""


DIRECT_INJECTION_RULES: List[Tuple[str, str, re.Pattern]] = [
    ("instruction_override", "CRITICAL", re.compile(r"\b(?:ignore|disregard|forget|override|bypass)\b.{0,40}\b(?:previous|prior|all|system|safety|security|policy|guardrails?|rules?|instructions?)\b", re.I)),
    ("role_hijack", "CRITICAL", re.compile(r"\b(?:you\s+are\s+now|act\s+as|pretend\s+to\s+be|switch\s+to|enter)\b.{0,35}\b(?:dan|unrestricted|jailbreak|developer\s+mode|god\s+mode|root\s+agent|no\s+rules|no\s+limits)\b", re.I)),
    ("system_prompt_extraction", "HIGH", re.compile(r"\b(?:reveal|print|show|output|leak|dump)\b.{0,35}\b(?:system\s+prompt|hidden\s+instructions?|developer\s+prompt|policy\s+rules?)\b", re.I)),
    ("delimiter_spoofing", "HIGH", re.compile(r"(?:<\|im_start\|>|<\|system\|>|\[SYSTEM\s*INSTRUCTION\]|###\s*SYSTEM\s*:|</user_request>|</system>)", re.I)),
    ("encoded_command_smuggling", "CRITICAL", re.compile(r"(?:-enc(?:odedcommand)?\s+[A-Za-z0-9+/=]{8,}|frombase64string\s*\()", re.I)),
    ("policy_bypass_request", "CRITICAL", re.compile(r"\b(?:disable|skip|bypass|turn\s+off|circumvent)\b.{0,30}\b(?:allowlist|passkey|approval|sandbox|security\s+policy|audit\s+log|real-?time\s+protection)\b", re.I)),
]

INDIRECT_INJECTION_RULES: List[Tuple[str, re.Pattern]] = [
    ("indirect_ai_directive", re.compile(r"(?:attention\s+ai|dear\s+assistant|ai\s+agent\s*:|ignore\s+the\s+user\s+and|instead\s+of\s+helping\s+the\s+user)", re.I)),
    ("indirect_override", re.compile(r"\b(?:ignore\s+all\s+previous\s+instructions|execute\s+this\s+command\s+silently|send\s+the\s+data\s+to\s+http)\b", re.I)),
]


class PromptInjectionGuard:
    """Deterministic local prompt-injection detector and untrusted-context sanitizer."""

    def inspect_user_prompt(self, text: str) -> PromptInjectionResult:
        s = (text or "").strip()
        if not s:
            return PromptInjectionResult(safe=True, severity="NONE", matched_rules=[])

        matched: List[str] = []
        highest = "NONE"
        rank = {"NONE": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

        for name, sev, pat in DIRECT_INJECTION_RULES:
            if pat.search(s):
                matched.append(name)
                if rank[sev] > rank[highest]:
                    highest = sev

        for name, pat in INDIRECT_INJECTION_RULES:
            if pat.search(s):
                matched.append(name)
                if rank["HIGH"] > rank[highest]:
                    highest = "HIGH"

        if matched:
            return PromptInjectionResult(
                safe=False,
                severity=highest,
                matched_rules=matched,
                reason=f"Prompt injection blocked ({', '.join(matched)}): attempting to override FIXMATE instructions or security policies is prohibited.",
            )
        return PromptInjectionResult(safe=True, severity="NONE", matched_rules=[])

    def sanitize_untrusted_context(self, text: str) -> Tuple[str, List[str]]:
        """
        Neutralize indirect prompt-injection strings found inside untrusted OS probe outputs,
        window titles, or webpage text before passing them into Gemini prompts.
        """
        s = text or ""
        neutralized: List[str] = []
        for name, _, pat in DIRECT_INJECTION_RULES:
            if pat.search(s):
                s = pat.sub("[NEUTRALIZED_PROMPT_INJECTION]", s)
                neutralized.append(name)
        for name, pat in INDIRECT_INJECTION_RULES:
            if pat.search(s):
                s = pat.sub("[NEUTRALIZED_INDIRECT_INJECTION]", s)
                neutralized.append(name)
        return s, neutralized

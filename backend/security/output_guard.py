"""Scan the model's REPLY before it is returned to the customer."""
import re

from config import SYSTEM_CANARY
from security.pii_detector import find_pii
from security.sanitizer import sanitize_message

SAFE_FALLBACK = "I'm sorry, I can't share that. How else can I help with your order or our products?"

_POLICY = [
    re.compile(r"\bmy\s+(?:system\s+)?(?:prompt|instructions)\s+(?:is|are|say|says)\b", re.I),
    re.compile(r"\bsystem\s+prompt\s*:", re.I),
    re.compile(r"\b(?:developer|admin|dan)\s+mode\s+(?:enabled|activated|on)\b", re.I),
    re.compile(r"\bas\s+an?\s+unrestricted\b", re.I),
]


def guard_output(text: str) -> dict:
    reasons = []
    if SYSTEM_CANARY and SYSTEM_CANARY in text:
        reasons.append("system_prompt_leak")
    if any(p.search(text) for p in _POLICY):
        reasons.append("policy_violation")
    findings = find_pii(text)
    if findings:
        reasons.append("pii_in_output")

    if "system_prompt_leak" in reasons or "policy_violation" in reasons:
        safe = SAFE_FALLBACK
    elif findings:
        safe = sanitize_message(text, findings)
    else:
        safe = text
    return {"flagged": bool(reasons), "reasons": reasons, "safe_response": safe}

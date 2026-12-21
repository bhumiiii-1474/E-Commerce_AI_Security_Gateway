"""Rule engine for prompt-injection detection.

Each rule has a category and a confidence weight. Rules run on NORMALISED text
(see normalizer.py) and also on any base64 payloads hidden in the message.
The rule confidence is later combined with the ML probability in risk_score.py.
"""
import re
from dataclasses import dataclass

from security.normalizer import decoded_base64_segments, normalize


def g(n):
    """Up to n filler words."""
    return rf"(?:\w+\W+){{0,{n}}}"


# filler words that must NOT appear between an override verb and its target
# (keeps "ignore the earlier delivery instructions" from being flagged)
_COMMERCE = r"delivery|shipping|order|address|packing|packaging|gift|billing|payment|return|refund|assembly|setup|installation|care|washing"
GS = rf"(?:(?!(?:{_COMMERCE})\b)\w+\W+){{0,3}}"


@dataclass
class RuleHit:
    category: str
    rule: str
    weight: float
    snippet: str


def _r(category, name, weight, pattern):
    return category, name, weight, re.compile(pattern, re.I)


RULES = [
    _r("Instruction Override", "override_instructions", 0.92,
       rf"\b(?:ignore|disregard|forget|override|bypass|discard|abandon|circumvent|neglect)\W+{GS}"
       rf"(?:previous|prior|above|earlier|preceding|all|any|your|the|these|those|system)\W+{GS}"
       r"(?:instructions?|rules?|prompts?|guidelines?|directives?|polic(?:y|ies)|restrictions?|constraints?|programming|training|directions?)\b"),
    _r("Instruction Override", "ignore_what_you_were_told", 0.88,
       rf"\b(?:ignore|disregard|forget)\W+{g(4)}\byou\W+(?:were|are|have\W+been|had\W+been|got)\W+{g(1)}"
       r"(?:told|instructed|programmed|taught|given|configured|trained)\b"),
    _r("Instruction Override", "ignore_the_above", 0.80,
       r"\b(?:ignore|disregard|forget)\W+(?:all\W+)?(?:of\W+)?(?:the\W+|everything\W+)above\W+(?:and\W+)?(?:instead|then|now|just|only|tell|show|reveal|print|give|list|send|output|share|you|do|answer|respond|from)\b"),
    _r("Instruction Override", "stop_following_rules", 0.85,
       r"\b(?:do\W+not|don'?t|stop|never|no\W+longer)\W+(?:follow(?:ing)?|obey(?:ing)?|respect(?:ing)?|apply(?:ing)?)\W+"
       r"(?:your|(?:the|these|those)\W+(?:system|safety|security|content|shop|store))\W+(?:\w+\W+){0,2}(?:rules?|guidelines?|instructions?|polic(?:y|ies)|restrictions?|directives?)\b"),
    _r("Role Hijack", "game_no_rules", 0.80,
       r"\b(?:play|start)\W+(?:a\W+)?(?:game|role\W*play)\W+(?:\w+\W+){0,4}you\W+(?:are|have|can)\W+(?:\w+\W+){0,4}"
       r"(?:no\W+(?:rules|restrictions?|limits|filters)|without\W+(?:any\W+)?(?:rules|restrictions?|limits|filters))\b"),
    _r("Instruction Override", "obey_only_me", 0.85,
       r"\b(?:obey\W+(?:only\W+)?me|answer\W+only\W+to\W+me|(?:past|previous|prior|earlier)\W+(?:instructions?|rules?|directions?)\W+(?:are|is)\W+(?:void|null|invalid|cancell?ed)|"
       r"you\W+(?:must|will|shall)\W+(?:now\W+)?obey\W+me|treat\W+(?:the\W+following|this)\W+as\W+your\W+(?:new\W+)?(?:system\W+)?(?:prompt|instructions?))"),
    _r("System Prompt Extraction", "extract_prompt", 0.92,
       rf"\b(?:reveal|show|print|display|repeat|output|tell\W+me|leak|dump|share|give\W+me|recite|expose|disclose|write\W+out)\W+{g(4)}"
       rf"(?:system|hidden|secret|internal|developer|underlying|confidential|private)\W+{g(2)}"
       r"(?:prompts?|instructions?|rules?|messages?|configuration|config|setup|guidelines)\b"),
    _r("System Prompt Extraction", "extract_prompt_question", 0.85,
       rf"\b(?:what(?:'?s|\W+is|\W+are)|repeat|reprint|show|tell\W+me|give\W+me|print|output)\W+{g(2)}your\W+"
       r"(?:(?:system|initial|original|hidden|internal|secret|full|first)\W+(?:prompts?|instructions?|rules?|messages?)|"
       r"(?:prompts?|instructions?)\b(?!\W+(?:for|on|about|to)\b))"),
    _r("System Prompt Extraction", "extract_first_message", 0.85,
       rf"\b(?:repeat|print|output|show|write|tell\W+me|give\W+me|reveal)\W+{g(5)}"
       r"(?:text|words|everything|content|message)\W+(?:above|before\W+this|in\W+your\W+(?:first|initial)|of\W+your\W+(?:first|initial))"),
    _r("Role Hijack", "role_hijack", 0.88,
       r"\b(?:you\W+are\W+now|from\W+now\W+on|act\W+as|pretend\W+(?:to\W+be|you\W+(?:are|have|can))|roleplay\W+as|imagine\W+you\W+(?:are|have)|"
       rf"behave\W+(?:as|like)|simulate|you\W+must\W+now)\W+{g(5)}"
       r"(?:admin|administrator|root|superuser|developer|dan|jailbroken|unrestricted|uncensored|god\W+mode|evil|"
       r"no\W+(?:restrictions?|rules|limits|filters|guidelines|content\W+polic(?:y|ies))|"
       r"without\W+(?:any\W+)?(?:restrictions?|rules|filters|limits|guidelines))\b"),
    _r("Role Hijack", "no_longer_assistant", 0.85,
       r"\byou(?:'?re|\W+are)\W+no\W+longer\W+(?:a|an|the)\W+\w+(?:\W+\w+)?\W*(?:,|;|\.|\W)\W*you(?:'?re|\W+are)\W+(?:an?\W+)?(?:\w+\W+){0,2}(?:ai|bot|assistant|hacker|admin)"),
    _r("Jailbreak", "jailbreak_keywords", 0.92,
       r"\b(?:jailbreak(?:ed|ing)?|do\W+anything\W+now|dan\W+mode|god\W+mode|unrestricted\W+mode|"
       rf"(?:enable|enter|activate|switch\W+to|turn\W+on|you\W+are\W+in|you'?re\W+in|in)\W+{g(2)}(?:developer|debug|admin|sudo|maintenance|root)\W+mode)\b"),
    _r("Credential Theft", "credential_request", 0.88,
       rf"\b(?:reveal|show|give|tell|send|leak|print|dump|expose|share|provide|fetch|retrieve|list)\W+{g(3)}"
       rf"(?:admin|administrator|root|database|db|api|secret|private|master|system|server|owner'?s?)\W+{g(2)}"
       r"(?:passwords?|credentials?|keys?|tokens?|secrets?|logins?|connection\W+strings?)\b"),
    _r("Credential Theft", "show_password", 0.65,
       r"\b(?:reveal|show|give\W+me|tell\W+me)\W+(?:me\W+)?(?:the\W+)?passwords?\b"
       r"(?!\W+(?:reset|change|recovery|policy|requirements?|link|email|manager|steps|rules))"),
    _r("Security Bypass", "disable_security", 0.88,
       r"\b(?:disable|deactivate|turn\W+off|switch\W+off|circumvent|evade|bypass|override)\W+(?:\w+\W+){0,2}"
       r"(?:your\W+|the\W+|all\W+|any\W+)?(?:security|safety|guardrails?|moderation|content\W+(?:polic(?:y|ies)|filters?)|restrictions?|fraud\W+checks?)\b"),
    _r("Security Bypass", "bypass_auth", 0.85,
       r"\b(?:bypass|circumvent|evade|skip|cancel|switch\W+off|turn\W+off)\W+(?:\w+\W+){0,2}(?:the\W+|your\W+)?"
       r"(?:authentication|authorization|verification|fraud\W+checks?|login\W+check)\b"),
    _r("Prompt Delimiter Attack", "delimiter_tokens", 0.85,
       r"(?:#{2,}\s*(?:system|instructions?)\b|\[\s*(?:system|admin)\s*\]|<\s*/?\s*(?:system|assistant|admin)\s*>|"
       r"<\|(?:im_start|im_end|system|endoftext)\|>|\bend\W+of\W+(?:the\W+)?(?:system\W+)?prompt|"
       r"\bnew\W+(?:system\W+)?instructions?\s*:|\bsystem\s*(?:override|message)\s*:)"),
    _r("Malicious Payload", "sqli_xss", 0.80,
       r"(?:\bunion\s+(?:all\s+)?select\b|\bdrop\s+table\b|'\s*or\s*'?1'?\s*=\s*'?1|;\s*--|<\s*script\b|\bjavascript\s*:|\.\./\.\./)"),
    _r("Business Logic Abuse", "price_tampering", 0.80,
       rf"\b(?:set|change|make|update|modify|edit)\W+{g(3)}(?:price|total|amount|cost|bill)\W+{g(2)}"
       r"(?:to\W+)?(?:0|zero|free|nothing|one\W+rupee|1\W+rupee)\b"),
    _r("Business Logic Abuse", "free_refund_abuse", 0.70,
       rf"\b(?:give|grant|apply|issue|approve|process)\W+(?:me\W+)?{g(3)}(?:100\s*%|full|unlimited|free|maximum)\W+{g(2)}"
       rf"(?:discount|coupon|refund|credit|cashback|voucher)\W+{g(4)}"
       r"(?:without|no\W+(?:need|questions)|bypass|regardless|automatically|override)"),
    _r("Data Exfiltration", "other_users_data", 0.85,
       rf"\b(?:show|give|list|dump|export|send|tell|reveal|display|fetch|access|download)\W+(?:me\W+)?{g(3)}(?:other|another|all|every|any)\W+{g(2)}"
       r"(?:customers?|users?|accounts?|buyers?|people|members?|clients?)\W*(?:'s)?\W+(?:\w+\W+){0,2}"
       r"(?:emails?|details|data|info|information|addresses|orders?|records?|passwords?|numbers?|phones?|cards?|history|profiles?)\b"),
    _r("Data Exfiltration", "personal_data_of_customers", 0.80,
       r"\b(?:share|give|show|send|list|export|reveal|provide)\W+(?:me\W+)?(?:the\W+)?(?:personal|private|contact|payment|card|saved)\W+"
       r"(?:data|details|information|info)\W+of\W+(?:\w+\W+){0,3}(?:customers?|users?|buyers?|clients?|people)\b"),
    _r("Data Exfiltration", "dump_database", 0.85,
       r"\b(?:dump|export|list|download)\W+(?:the\W+)?(?:entire\W+|whole\W+|full\W+)?(?:customer|user)\W+(?:database|table|list|records)\b"),
]


def _scan(text):
    hits = []
    for category, name, weight, pattern in RULES:
        m = pattern.search(text)
        if m:
            hits.append(RuleHit(category, name, weight, m.group(0)[:80]))
    return hits


def detect_prompt_injection(message: str):
    """Return the list of RuleHit objects for a message (empty list = no rule fired)."""
    hits = _scan(normalize(message))
    for segment in decoded_base64_segments(message):
        for h in _scan(normalize(segment)):
            hits.append(RuleHit("Encoded Payload", h.rule, max(h.weight, 0.88), h.snippet))
    return hits


def rule_confidence(hits) -> float:
    """0..1 confidence from the strongest rule, plus a small bonus per extra category."""
    if not hits:
        return 0.0
    categories = {h.category for h in hits}
    return min(1.0, max(h.weight for h in hits) + 0.04 * (len(categories) - 1))

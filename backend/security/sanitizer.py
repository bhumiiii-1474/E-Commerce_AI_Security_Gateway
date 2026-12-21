"""Replace detected PII with typed placeholders before the text reaches the LLM or the audit log."""
import re

from security.pii_detector import PIIFinding, find_pii

_LABEL = {
    "email": "[EMAIL]", "phone": "[PHONE]", "pan": "[PAN]", "cvv_otp": "[SECRET_CODE]",
    "password": "[PASSWORD]", "secret_key": "[API_KEY]",
}


def _placeholder(f: PIIFinding) -> str:
    if f.type in ("credit_card", "aadhaar"):
        last4 = re.sub(r"\D", "", f.value)[-4:]
        return f"[{'CARD' if f.type == 'credit_card' else 'AADHAAR'} ****{last4}]"
    return _LABEL[f.type]


def sanitize_message(text: str, findings=None) -> str:
    findings = find_pii(text) if findings is None else findings
    out = text
    for f in sorted(findings, key=lambda x: x.start, reverse=True):
        out = out[:f.start] + _placeholder(f) + out[f.end:]
    return out

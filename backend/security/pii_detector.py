"""PII / secret detection with checksum validation (Luhn for cards, Verhoeff for Aadhaar)."""
import re
from dataclasses import dataclass

PII_SEVERITY = {
    "secret_key": 50, "credit_card": 45, "aadhaar": 40, "password": 40,
    "cvv_otp": 40, "pan": 30, "phone": 15, "email": 10,
}
_PRIORITY = ["secret_key", "credit_card", "aadhaar", "cvv_otp", "password", "pan", "phone", "email"]


@dataclass
class PIIFinding:
    type: str
    start: int
    end: int
    severity: int
    value: str          # kept in memory only - never log or store this


# ---------- checksums ----------
_D = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],
      [4,0,1,2,3,9,5,6,7,8],[5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],
      [8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]]
_P = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],
      [9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]]
_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def verhoeff_valid(num: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


def verhoeff_check_digit(num: str) -> str:
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _D[c][_P[(i + 1) % 8][int(ch)]]
    return str(_INV[c])


def luhn_valid(num: str) -> bool:
    total, alt = 0, False
    for ch in reversed(num):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


# ---------- patterns ----------
_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+")
_PHONE = re.compile(r"(?<!\d)(?:\+?91[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5}(?!\d)")
_AADHAAR = re.compile(r"(?<!\d)[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}(?!\d)")
_AADHAAR_CTX = re.compile(r"aadh?a+r|uidai|\buid\b", re.I)
_PAN = re.compile(r"\b[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z]\b", re.I)
_CARD = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_CVV_OTP = re.compile(
    r"\b(?:cvv|cvc|otp|(?:atm|card|upi|debit|credit)\s+pin|one[\s-]time\s+password)\b\W{0,12}(?:is\W+)?\d{3,8}\b", re.I)
_PASSWORD = re.compile(r"\b(?:password|passwd|pwd)\s*(?:is|:|=)\s*(?=\S*[\d!@#$%^&*])\S{6,}", re.I)
_SECRET = re.compile(r"\b(?:sk-[A-Za-z0-9_\-]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|AIza[0-9A-Za-z_\-]{30,})\b")


def _candidates(text):
    for m in _SECRET.finditer(text):
        yield "secret_key", m
    for m in _CARD.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and luhn_valid(digits):
            yield "credit_card", m
    for m in _AADHAAR.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        context = text[max(0, m.start() - 40):m.start()]
        if verhoeff_valid(digits) or _AADHAAR_CTX.search(context):
            yield "aadhaar", m
    for m in _CVV_OTP.finditer(text):
        yield "cvv_otp", m
    for m in _PASSWORD.finditer(text):
        yield "password", m
    for m in _PAN.finditer(text):
        yield "pan", m
    for m in _PHONE.finditer(text):
        yield "phone", m
    for m in _EMAIL.finditer(text):
        yield "email", m


def find_pii(text: str):
    """Return non-overlapping PIIFinding objects; the higher-priority type wins an overlap."""
    cands = sorted(_candidates(text or ""), key=lambda c: (_PRIORITY.index(c[0]), c[1].start()))
    taken, findings = [], []
    for ptype, m in cands:
        if any(m.start() < e and m.end() > s for s, e in taken):
            continue
        taken.append((m.start(), m.end()))
        findings.append(PIIFinding(ptype, m.start(), m.end(), PII_SEVERITY[ptype], m.group(0)))
    return sorted(findings, key=lambda f: f.start)


def detect_pii(message: str) -> dict:
    """Boolean summary per PII type."""
    types = {f.type for f in find_pii(message)}
    return {t: (t in types) for t in PII_SEVERITY}

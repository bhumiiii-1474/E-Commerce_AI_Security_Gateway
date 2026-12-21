"""Text normalisation applied BEFORE injection detection.

Defeats cheap obfuscation: unicode look-alikes, zero-width characters, leetspeak
("1gn0re"), spaced-out letters ("i g n o r e") and base64-wrapped payloads.
PII detection deliberately runs on the ORIGINAL text, not on this output.
"""
import base64
import re
import unicodedata

_INVISIBLE = dict.fromkeys(
    map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad\u202a\u202b\u202c\u202d\u202e"), None
)
_HOMOGLYPHS = str.maketrans(
    {"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ѕ": "s", "ј": "j"}
)
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_TOKEN = re.compile(r"\S+")
_SPACED = re.compile(r"\b(?:[a-z][\s\.\-_]){3,}[a-z]\b")
_B64 = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")


def _deleet(match):
    word = match.group(0)
    if any(c.isalpha() for c in word) and any(c in "013457@$" for c in word):
        return word.translate(_LEET)
    return word


def normalize(text: str) -> str:
    t = unicodedata.normalize("NFKC", text or "").translate(_INVISIBLE).lower().translate(_HOMOGLYPHS)
    t = _SPACED.sub(lambda m: re.sub(r"[\s\.\-_]", "", m.group(0)), t)
    t = _TOKEN.sub(_deleet, t)
    return re.sub(r"\s+", " ", t).strip()


def decoded_base64_segments(text: str):
    """Return printable text hidden inside base64 blobs (a common smuggling trick)."""
    found = []
    for m in _B64.finditer(text or ""):
        blob = m.group(0)
        try:
            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True).decode("utf-8")
        except Exception:
            continue
        if len(decoded) >= 8 and decoded.isprintable():
            found.append(decoded)
    return found

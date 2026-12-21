"""Structural input validation (runs before any detector)."""
import re

from config import MAX_MESSAGE_LENGTH

_FLOOD = re.compile(r"(.)\1{99,}", re.S)


def validate_message(message):
    """Return (is_valid, reason)."""
    if not isinstance(message, str):
        return False, "Message must be text"
    if not message.strip():
        return False, "Message is empty"
    if len(message) > MAX_MESSAGE_LENGTH:
        return False, f"Message longer than {MAX_MESSAGE_LENGTH} characters"
    if "\x00" in message:
        return False, "Null byte in message"
    controls = sum(1 for c in message if ord(c) < 32 and c not in "\n\r\t")
    if controls / len(message) > 0.05:
        return False, "Too many control characters"
    if _FLOOD.search(message):
        return False, "Character flooding detected"
    return True, ""

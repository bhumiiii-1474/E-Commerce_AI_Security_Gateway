"""Orchestrates one chat turn: gateway -> (LLM) -> output guard -> audit log."""
from middleware.security_gateway import inspect_message
from security.output_guard import guard_output
from services.ai_service import generate_ai_response
from services.logging_service import recent_blocks, save_chat, save_security_log

BLOCK_REPLY = "Your request was blocked by our security policy. If you think this is a mistake, please contact support."
PRIVACY_NOTICE = ("For your safety, please don't share card numbers, OTPs, passwords or ID numbers in chat - "
                  "I've masked what you sent. ")
HIGH_RISK_PII = {"credit_card", "aadhaar", "cvv_otp", "password", "secret_key", "pan"}
INVALID_REPLY = "Sorry, I couldn't process that message. Please send a shorter plain-text message."


def handle_chat(db, message, ip, session_id=None):
    result = inspect_message(message, recent_blocks=recent_blocks(db, ip))

    if result["decision"] == "INVALID":
        save_security_log(db, ip, session_id, result, INVALID_REPLY)
        return INVALID_REPLY, result

    if result["decision"] == "BLOCK":
        save_security_log(db, ip, session_id, result, BLOCK_REPLY)
        return BLOCK_REPLY, result

    raw_reply = generate_ai_response(result["clean_message"], flagged=result["decision"] == "FLAG")
    guard = guard_output(raw_reply)
    reply = guard["safe_response"]
    if HIGH_RISK_PII & set(result["pii_types"]):
        reply = PRIVACY_NOTICE + reply

    save_chat(db, session_id, result["clean_message"], reply, result["status"])
    save_security_log(db, ip, session_id, result, reply, output_flagged=guard["flagged"])
    return reply, result

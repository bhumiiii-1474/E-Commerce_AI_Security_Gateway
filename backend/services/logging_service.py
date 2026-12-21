"""Audit logging. Only SANITIZED text and a hash of the original are persisted."""
from datetime import timedelta
from typing import Optional

from sqlalchemy import func

from config import REPEAT_WINDOW_MINUTES
from models.chat_history import ChatHistory
from models.security_log import SecurityLog
from utils.helpers import utcnow

MAX_STORED = 1000


def recent_blocks(db, ip: str, minutes: int = REPEAT_WINDOW_MINUTES) -> int:
    """How many requests from this IP were blocked/invalid recently (feeds the risk score)."""
    since = utcnow() - timedelta(minutes=minutes)
    return (
        db.query(func.count(SecurityLog.id))
        .filter(SecurityLog.user_ip == ip, SecurityLog.status.in_(["BLOCKED", "INVALID"]), SecurityLog.created_at >= since)
        .scalar()
        or 0
    )


def save_chat(db, session_id, clean_message, ai_response, status):
    row = ChatHistory(session_id=session_id, user_message=clean_message[:MAX_STORED],
                      ai_response=ai_response, response_status=status)
    db.add(row)
    db.commit()
    return row


def save_security_log(db, ip, session_id, result: dict, ai_response: Optional[str], output_flagged=False):
    stored = result["clean_message"] if result["decision"] != "INVALID" else f"[invalid input: {result.get('reason', '')}]"
    row = SecurityLog(
        user_ip=ip, session_id=session_id, user_message=stored[:MAX_STORED],
        message_hash=result.get("message_hash", ""),
        detected_attack=None if result["attack"] == "None" else result["attack"][:100],
        detectors=",".join(result.get("detectors", []))[:255],
        pii_types=",".join(result.get("pii_types", [])),
        risk_score=result["risk_score"], risk_level=result["risk_level"],
        decision=result["decision"], status=result["status"],
        ml_probability=result.get("ml_probability"), rule_confidence=result.get("rule_confidence"),
        latency_ms=result.get("latency_ms"), output_flagged=output_flagged, ai_response=ai_response,
    )
    db.add(row)
    db.commit()
    return row


def query_logs(db, limit=50, offset=0, status=None, level=None, attack=None, ip=None):
    q = db.query(SecurityLog)
    if status:
        q = q.filter(SecurityLog.status == status)
    if level:
        q = q.filter(SecurityLog.risk_level == level)
    if attack:
        q = q.filter(SecurityLog.detected_attack.ilike(f"%{attack}%"))
    if ip:
        q = q.filter(SecurityLog.user_ip == ip)
    total = q.count()
    rows = q.order_by(SecurityLog.created_at.desc(), SecurityLog.id.desc()).offset(offset).limit(limit).all()
    return total, rows

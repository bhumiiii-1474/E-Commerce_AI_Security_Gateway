from sqlalchemy import Boolean, Column, DateTime, Float, Integer, String, Text

from database.database import Base
from utils.helpers import utcnow


class SecurityLog(Base):
    __tablename__ = "security_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_ip = Column(String(50), index=True)
    session_id = Column(String(64), index=True)
    user_message = Column(Text, nullable=False)       # SANITIZED text only - never raw PII
    message_hash = Column(String(64))                 # SHA-256 of the original, for correlation without storing it
    detected_attack = Column(String(100), index=True)
    detectors = Column(String(255))                   # comma-separated rule categories that fired
    pii_types = Column(String(120))                   # comma-separated PII types found
    risk_score = Column(Integer)
    risk_level = Column(String(10), index=True)
    decision = Column(String(12), index=True)         # ALLOW / SANITIZE / FLAG / BLOCK / INVALID
    status = Column(String(20), index=True)           # SAFE / SANITIZED / FLAGGED / BLOCKED / INVALID
    ml_probability = Column(Float)
    rule_confidence = Column(Float)
    latency_ms = Column(Integer)
    output_flagged = Column(Boolean, default=False)
    ai_response = Column(Text)
    created_at = Column(DateTime, default=utcnow, index=True)

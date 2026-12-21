from sqlalchemy import Column, DateTime, Integer, String, Text

from database.database import Base
from utils.helpers import utcnow


class ChatHistory(Base):
    __tablename__ = "chat_history"

    id = Column(Integer, primary_key=True, index=True)
    session_id = Column(String(64), index=True)
    user_message = Column(Text, nullable=False)       # SANITIZED text only - never raw PII
    ai_response = Column(Text, nullable=False)
    response_status = Column(String(20), default="SAFE")
    created_at = Column(DateTime, default=utcnow, index=True)

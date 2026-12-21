from typing import Optional

from pydantic import BaseModel


class ChatRequest(BaseModel):
    message: str
    session_id: Optional[str] = None


class ChatResponse(BaseModel):
    response: str
    status: str
    decision: str
    risk_score: int
    risk_level: str
    inspection: Optional[dict] = None     # detector details (only when EXPOSE_INSPECTION=true)


class InspectRequest(BaseModel):
    message: str

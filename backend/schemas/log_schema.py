from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict


class SecurityLogResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    user_ip: Optional[str] = None
    session_id: Optional[str] = None
    user_message: str
    detected_attack: Optional[str] = None
    detectors: Optional[str] = None
    pii_types: Optional[str] = None
    risk_score: Optional[int] = None
    risk_level: Optional[str] = None
    decision: Optional[str] = None
    status: Optional[str] = None
    ml_probability: Optional[float] = None
    rule_confidence: Optional[float] = None
    latency_ms: Optional[int] = None
    output_flagged: Optional[bool] = None
    ai_response: Optional[str] = None
    created_at: datetime

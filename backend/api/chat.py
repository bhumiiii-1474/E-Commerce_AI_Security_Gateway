from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

import config
from api.deps import require_admin
from database.database import get_db
from middleware import rate_limiter
from middleware.security_gateway import inspect_message
from schemas.chat_schema import ChatRequest, ChatResponse, InspectRequest
from services.chat_service import handle_chat

router = APIRouter()


def _ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@router.post("/", response_model=ChatResponse)
def chat(body: ChatRequest, request: Request, db: Session = Depends(get_db)):
    ip = _ip(request)
    if not rate_limiter.allow(ip):
        raise HTTPException(status_code=429, detail="Too many requests - slow down")

    reply, r = handle_chat(db, body.message, ip, body.session_id)
    inspection = None
    if config.EXPOSE_INSPECTION:
        inspection = {k: r.get(k) for k in ("attack", "detectors", "pii_types", "ml_probability", "rule_confidence", "breakdown", "latency_ms")}
        inspection["sanitized_message"] = r["clean_message"]
    return ChatResponse(response=reply, status=r["status"], decision=r["decision"], risk_score=r["risk_score"],
                        risk_level=r["risk_level"], inspection=inspection)


@router.post("/inspect", dependencies=[Depends(require_admin)])
def inspect(body: InspectRequest):
    """Run the full gateway on a message WITHOUT calling the LLM or writing to the log (admin playground)."""
    r = inspect_message(body.message)
    r.pop("message_hash", None)
    return r

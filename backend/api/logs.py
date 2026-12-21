from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from api.deps import require_admin
from database.database import get_db
from schemas.log_schema import SecurityLogResponse
from services.logging_service import query_logs

router = APIRouter(dependencies=[Depends(require_admin)])


@router.get("/")
def get_logs(limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0),
             status: Optional[str] = None, level: Optional[str] = None,
             attack: Optional[str] = None, ip: Optional[str] = None, db: Session = Depends(get_db)):
    total, rows = query_logs(db, limit, offset, status, level, attack, ip)
    return {"total": total, "limit": limit, "offset": offset,
            "items": [SecurityLogResponse.model_validate(r).model_dump(mode="json") for r in rows]}

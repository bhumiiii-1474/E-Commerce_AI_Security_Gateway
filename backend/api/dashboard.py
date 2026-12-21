import json
import os

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from api.deps import require_admin
from database.database import get_db
from services.analytics_service import get_dashboard_stats

router = APIRouter(dependencies=[Depends(require_admin)])
_REPORT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "ml", "reports", "evaluation.json")


@router.get("/")
def dashboard(hours: int = Query(24 * 7, ge=1, le=24 * 90), db: Session = Depends(get_db)):
    return get_dashboard_stats(db, hours)


@router.get("/model")
def model_report():
    """Evaluation report produced by `python ml/evaluate.py`."""
    if not os.path.exists(_REPORT):
        raise HTTPException(status_code=404, detail="No evaluation report yet. Run: python ml/evaluate.py")
    with open(_REPORT, encoding="utf-8") as f:
        return json.load(f)

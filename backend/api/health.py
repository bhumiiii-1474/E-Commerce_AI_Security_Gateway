from fastapi import APIRouter

from security.ml_classifier import get_model

router = APIRouter()


@router.get("/")
def health():
    m = get_model()
    return {"status": "Healthy", "message": "Backend Running Successfully", "ml_model_loaded": m.available,
            "detection_mode": "hybrid (rules + ML)" if m.available else "rules only"}

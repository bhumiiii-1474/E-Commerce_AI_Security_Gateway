from fastapi import APIRouter

from api.chat import router as chat_router
from api.dashboard import router as dashboard_router
from api.health import router as health_router
from api.logs import router as logs_router

router = APIRouter()
router.include_router(chat_router, prefix="/chat", tags=["Chat"])
router.include_router(dashboard_router, prefix="/dashboard", tags=["Dashboard (admin)"])
router.include_router(logs_router, prefix="/logs", tags=["Security Logs (admin)"])
router.include_router(health_router, prefix="/health", tags=["Health"])

import secrets
from typing import Optional

from fastapi import Header, HTTPException

import config


def require_admin(x_api_key: Optional[str] = Header(default=None)):
    """Protects admin endpoints with the X-API-Key header (set ADMIN_API_KEY in .env)."""
    if not config.ADMIN_API_KEY:
        raise HTTPException(status_code=503, detail="ADMIN_API_KEY is not configured on the server")
    if not x_api_key or not secrets.compare_digest(x_api_key, config.ADMIN_API_KEY):
        raise HTTPException(status_code=401, detail="Invalid or missing API key")
    return True

"""FastAPI authentication, rate-limiting, and database dependencies."""

from __future__ import annotations

from fastapi import Depends, Header

from app.core.database import get_db
from app.core.exceptions import AuthenticationError
from app.security.auth import SecurityContext, verify_access_token
from app.security.rate_limiter import get_rate_limiter


def get_current_context(
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> SecurityContext:
    """Authenticate Bearer JWT and enforce per-user sliding-window rate limit."""
    if not authorization:
        raise AuthenticationError("Authorization Bearer header is required.")
    ctx = verify_access_token(authorization)
    get_rate_limiter().check(f"api:{ctx.user_id}")
    return ctx


DbSessionDep = Depends(get_db)
AuthContextDep = Depends(get_current_context)

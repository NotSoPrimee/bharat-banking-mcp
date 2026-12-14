"""FastAPI application entrypoint with startup safety assertions and security headers."""

from __future__ import annotations

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.routes import router as api_v1_router
from app.core.config import get_settings
from app.core.database import (
    Base,
    get_engine,
    get_session_factory,
    register_orm_security_hooks,
)
from app.core.exceptions import BharatBankingError
from app.mcp.server import mcp_server, verify_mcp_server_registry
from app.providers.synthetic import seed_synthetic_environment


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    """Initialize schema, enforce ORM immutability hooks, verify MCP allowlist, and seed demo data."""
    settings = get_settings()
    register_orm_security_hooks()
    await verify_mcp_server_registry(mcp_server)

    engine = get_engine()
    Base.metadata.create_all(bind=engine)

    if settings.auto_seed_synthetic_data:
        session = get_session_factory()()
        try:
            seed_synthetic_environment(session)
        finally:
            session.close()
    yield


def create_app() -> FastAPI:
    """Build hardened FastAPI application for Bharat Banking MCP."""
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version="0.1.0",
        description=(
            "Open-source read-only, consent-governed Banking MCP infrastructure for India. "
            "AI can understand your money, but cannot move your money."
        ),
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    @app.middleware("http")
    async def _security_headers_middleware(request: Request, call_next):  # type: ignore[no-untyped-def]
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Cache-Control"] = "no-store, max-age=0"
        return response

    @app.exception_handler(BharatBankingError)
    async def _handle_domain_error(_request: Request, exc: BharatBankingError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.http_status,
            content={
                "error": {
                    "code": exc.code,
                    "message": exc.message,
                    "read_only": True,
                }
            },
        )

    app.include_router(api_v1_router, prefix=settings.api_v1_prefix)
    return app


app = create_app()

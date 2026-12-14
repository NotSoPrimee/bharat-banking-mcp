"""SQLAlchemy 2.0 database engine, session management, and read-only enforcement."""

from __future__ import annotations

from collections.abc import Generator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.core.config import get_settings
from app.core.exceptions import AuditLogTamperError, ReadOnlyViolationError

# Context variable enforcing strict ORM financial read-only mode during MCP tool calls
_mcp_readonly_guard: ContextVar[bool] = ContextVar("mcp_readonly_guard", default=False)


class Base(DeclarativeBase):
    """Declarative base for all ORM entities."""


def build_engine(database_url: str | None = None) -> Engine:
    """Create a SQLAlchemy Engine compatible with PostgreSQL and SQLite."""
    url = database_url or get_settings().database_url
    connect_args: dict[str, Any] = {}
    engine_kwargs: dict[str, Any] = {"future": True}

    if url.startswith("sqlite"):
        connect_args["check_same_thread"] = False
    else:
        engine_kwargs["pool_pre_ping"] = True
        engine_kwargs["pool_size"] = 10
        engine_kwargs["max_overflow"] = 20

    engine = create_engine(url, connect_args=connect_args, **engine_kwargs)

    if url.startswith("sqlite"):

        @event.listens_for(engine, "connect")
        def _set_sqlite_pragma(dbapi_connection: Any, _connection_record: Any) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

    return engine


_engine: Engine | None = None
_SessionLocal: sessionmaker[Session] | None = None


def get_engine() -> Engine:
    """Return global SQLAlchemy engine, initializing lazily."""
    global _engine, _SessionLocal
    if _engine is None:
        _engine = build_engine()
        _SessionLocal = sessionmaker(
            bind=_engine,
            autocommit=False,
            autoflush=False,
            expire_on_commit=False,
        )
    return _engine


def configure_database(database_url: str) -> Engine:
    """Reconfigure engine and session factory (used in tests and CLI scripts)."""
    global _engine, _SessionLocal
    if _engine is not None:
        _engine.dispose()
    _engine = build_engine(database_url)
    _SessionLocal = sessionmaker(
        bind=_engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
    return _engine


def get_session_factory() -> sessionmaker[Session]:
    """Return initialized session factory."""
    if _SessionLocal is None:
        get_engine()
    assert _SessionLocal is not None
    return _SessionLocal


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a database session."""
    factory = get_session_factory()
    session = factory()
    try:
        yield session
    finally:
        session.close()


@contextmanager
def readonly_mcp_session(session: Session | None = None) -> Generator[Session, None, None]:
    """Execute queries inside a read-only guarded session for MCP tools.

    While active, SQLAlchemy `before_flush` rejects any INSERT, UPDATE, or DELETE
    on financial records (`User`, `BankAccount`, `Transaction`, `Statement`).
    Only append-only `AuditLog` entries and `ConsentArtefact` revocation transitions
    are permitted to flush.
    """
    owns_session = session is None
    active_session = session if session is not None else get_session_factory()()
    token = _mcp_readonly_guard.set(True)
    try:
        yield active_session
    finally:
        _mcp_readonly_guard.reset(token)
        if owns_session:
            active_session.close()


def is_mcp_readonly_active() -> bool:
    """Return True when inside an MCP read-only guarded execution context."""
    return _mcp_readonly_guard.get()


_orm_hooks_registered: bool = False


def register_orm_security_hooks() -> None:
    """Attach global SQLAlchemy event listeners enforcing immutability & read-only guarantees."""
    global _orm_hooks_registered
    from app.models.entities import (
        AuditLog,
        BankAccount,
        ConsentArtefact,
        Statement,
        Transaction,
        User,
    )

    if _orm_hooks_registered:
        return

    protected_financial_models = (User, BankAccount, Transaction, Statement)

    @event.listens_for(AuditLog, "before_update")
    def _prevent_audit_update(_mapper: Any, _connection: Any, _target: Any) -> None:
        raise AuditLogTamperError(
            "AuditLog is strictly append-only; updating existing audit entries is prohibited."
        )

    @event.listens_for(AuditLog, "before_delete")
    def _prevent_audit_delete(_mapper: Any, _connection: Any, _target: Any) -> None:
        raise AuditLogTamperError(
            "AuditLog is strictly append-only; deleting audit entries is prohibited."
        )

    @event.listens_for(Session, "before_flush")
    def _enforce_mcp_readonly(
        session: Session,
        _flush_context: Any,
        _instances: Any,
    ) -> None:
        if not _mcp_readonly_guard.get():
            return

        for obj in list(session.new) + list(session.dirty) + list(session.deleted):
            if isinstance(obj, protected_financial_models):
                raise ReadOnlyViolationError(
                    f"Architectural read-only guard blocked modification of "
                    f"{type(obj).__name__} during MCP execution."
                )
            if isinstance(obj, AuditLog) and (obj in session.dirty or obj in session.deleted):
                raise AuditLogTamperError("AuditLog mutations/deletions are forbidden.")
            if isinstance(obj, ConsentArtefact):
                if obj in session.new or obj in session.deleted:
                    raise ReadOnlyViolationError(
                        "MCP tools cannot create or delete ConsentArtefact records."
                    )
                if obj in session.dirty and obj.status not in ("REVOKED", "EXPIRED"):
                    raise ReadOnlyViolationError(
                        "MCP tools can only transition ConsentArtefact to REVOKED/EXPIRED."
                    )

    _orm_hooks_registered = True

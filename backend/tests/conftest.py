"""Shared Pytest fixtures with fast template-cloned SQLite databases per test."""

from __future__ import annotations

import shutil
from collections.abc import Generator
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from app.core.database import (
    Base,
    configure_database,
    get_session_factory,
    register_orm_security_hooks,
)
from app.providers.synthetic import (
    DEMO_PRIMARY_EMAIL,
    DEMO_PRIMARY_USER_ID,
    DEMO_SECONDARY_EMAIL,
    DEMO_SECONDARY_USER_ID,
    seed_synthetic_environment,
)
from app.security.auth import ALL_READONLY_SCOPES, create_access_token
from app.security.rate_limiter import get_rate_limiter


@pytest.fixture(scope="session")
def seeded_template_db(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Build the 1,200+ transaction synthetic SQLite DB once per test session."""
    template_dir = tmp_path_factory.mktemp("bharat_db_template")
    template_file = template_dir / "seeded_template.db"
    engine = configure_database(f"sqlite:///{template_file.as_posix()}")
    register_orm_security_hooks()
    Base.metadata.create_all(bind=engine)
    session = get_session_factory()()
    try:
        seed_synthetic_environment(session)
    finally:
        session.close()
        engine.dispose()
    return template_file


@pytest.fixture()
def db_session(
    seeded_template_db: Path,
    tmp_path: Path,
) -> Generator[Session, None, None]:
    """Copy the seeded template DB into an isolated per-test SQLite file (<10ms setup)."""
    test_db = tmp_path / "isolated_test.db"
    shutil.copy2(seeded_template_db, test_db)
    engine = configure_database(f"sqlite:///{test_db.as_posix()}")
    register_orm_security_hooks()
    get_rate_limiter().reset()

    session = get_session_factory()()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


@pytest.fixture()
def aarav_mcp_token() -> str:
    """Short-lived MCP agent bearer token for primary demo user Aarav Sharma."""
    token, _, _ = create_access_token(
        user_id=DEMO_PRIMARY_USER_ID,
        email=DEMO_PRIMARY_EMAIL,
        scopes=sorted(ALL_READONLY_SCOPES),
        client_id="claude-desktop-test",
        actor_type="mcp_agent",
    )
    return token


@pytest.fixture()
def priya_mcp_token() -> str:
    """Short-lived MCP agent bearer token for secondary isolated tenant Priya Nair."""
    token, _, _ = create_access_token(
        user_id=DEMO_SECONDARY_USER_ID,
        email=DEMO_SECONDARY_EMAIL,
        scopes=sorted(ALL_READONLY_SCOPES),
        client_id="claude-desktop-priya",
        actor_type="mcp_agent",
    )
    return token

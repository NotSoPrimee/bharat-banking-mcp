"""CLI utility to initialize database schema and load 1,200+ synthetic Indian banking records."""

from __future__ import annotations

import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.database import (  # noqa: E402
    Base,
    get_engine,
    get_session_factory,
    register_orm_security_hooks,
)
from app.providers.synthetic import seed_synthetic_environment  # noqa: E402


def main() -> None:
    engine = get_engine()
    register_orm_security_hooks()
    Base.metadata.create_all(bind=engine)

    session = get_session_factory()()
    try:
        stats = seed_synthetic_environment(session)
        print(
            f"[Bharat Banking MCP] Synthetic dataset ready: "
            f"{stats['accounts']} accounts, {stats['transactions']} transactions "
            f"(newly seeded: {stats['seeded_new']})."
        )
    finally:
        session.close()


if __name__ == "__main__":
    main()

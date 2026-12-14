"""Mint a short-lived, read-only MCP token and emit Claude Desktop / Claude Code configuration."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import timedelta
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
from app.models.entities import User  # noqa: E402
from app.providers.synthetic import (  # noqa: E402
    DEMO_PRIMARY_USER_ID,
    DEMO_SECONDARY_USER_ID,
    seed_synthetic_environment,
)
from app.security.audit import AuditService  # noqa: E402
from app.security.auth import ALL_READONLY_SCOPES, create_access_token  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Mint a scoped read-only BHARAT_MCP_ACCESS_TOKEN for Claude Desktop / Code."
    )
    parser.add_argument(
        "--persona",
        choices=["aarav", "priya"],
        default="aarav",
        help="Synthetic demo user identity (default: aarav)",
    )
    parser.add_argument(
        "--client-id",
        default="claude-desktop",
        help="Client identifier recorded in audit logs",
    )
    parser.add_argument(
        "--ttl-minutes",
        type=int,
        default=60,
        help="Token validity in minutes (5..1440, default: 60)",
    )
    parser.add_argument(
        "--format",
        choices=["claude-desktop", "docker", "token"],
        default="claude-desktop",
        help="Output format (default: claude-desktop JSON config)",
    )
    args = parser.parse_args()

    engine = get_engine()
    register_orm_security_hooks()
    Base.metadata.create_all(bind=engine)

    session = get_session_factory()()
    try:
        seed_synthetic_environment(session)
        uid = DEMO_PRIMARY_USER_ID if args.persona == "aarav" else DEMO_SECONDARY_USER_ID
        user = session.get(User, uid)
        if user is None:
            raise SystemExit(f"User {uid} not found.")

        scopes = sorted(ALL_READONLY_SCOPES)
        token, _, _ = create_access_token(
            user_id=user.id,
            email=user.email,
            role=user.role,
            scopes=scopes,
            client_id=args.client_id,
            actor_type="mcp_agent",
            expires_delta=timedelta(minutes=args.ttl_minutes),
        )
        AuditService.record(
            session,
            user_id=user.id,
            actor_type="system",
            client_id=args.client_id,
            tool_name="cli.mint_mcp_token",
            action="cli.mint_mcp_token",
            arguments={"ttl_minutes": args.ttl_minutes, "persona": args.persona},
            decision="ALLOWED",
        )
    finally:
        session.close()

    if args.format == "token":
        print(token)
        return

    if args.format == "docker":
        cfg = {
            "mcpServers": {
                "bharat-banking": {
                    "command": "docker",
                    "args": [
                        "exec",
                        "-i",
                        "-e",
                        f"BHARAT_MCP_ACCESS_TOKEN={token}",
                        "bharat-banking-backend",
                        "python",
                        "-m",
                        "app.mcp.server",
                        "--transport",
                        "stdio",
                    ],
                }
            }
        }
        print(json.dumps(cfg, indent=2))
        return

    python_exe = sys.executable
    cfg = {
        "mcpServers": {
            "bharat-banking": {
                "command": python_exe,
                "args": ["-m", "app.mcp.server", "--transport", "stdio"],
                "cwd": str(BACKEND_DIR),
                "env": {
                    "BHARAT_MCP_ACCESS_TOKEN": token,
                },
            }
        }
    }
    print(json.dumps(cfg, indent=2))


if __name__ == "__main__":
    main()

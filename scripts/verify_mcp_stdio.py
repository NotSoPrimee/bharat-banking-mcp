"""End-to-end stdio JSON-RPC wire smoke test simulating Claude Desktop connecting to FastMCP."""

from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from fastmcp import Client  # noqa: E402
from fastmcp.client.transports import StdioTransport  # noqa: E402

from app.core.database import (  # noqa: E402
    Base,
    get_engine,
    get_session_factory,
    register_orm_security_hooks,
)
from app.mcp.allowlist import ALLOWED_MCP_TOOLS  # noqa: E402
from app.providers.synthetic import (  # noqa: E402
    DEMO_PRIMARY_EMAIL,
    DEMO_PRIMARY_USER_ID,
    seed_synthetic_environment,
)
from app.security.auth import ALL_READONLY_SCOPES, create_access_token  # noqa: E402


async def run_smoke_test() -> None:
    engine = get_engine()
    register_orm_security_hooks()
    Base.metadata.create_all(bind=engine)
    session = get_session_factory()()
    try:
        seed_synthetic_environment(session)
    finally:
        session.close()

    token, _, _ = create_access_token(
        user_id=DEMO_PRIMARY_USER_ID,
        email=DEMO_PRIMARY_EMAIL,
        scopes=sorted(ALL_READONLY_SCOPES),
        client_id="claude-desktop-stdio-verify",
        actor_type="mcp_agent",
    )

    env = dict(os.environ)
    env["BHARAT_MCP_ACCESS_TOKEN"] = token

    transport = StdioTransport(
        command=sys.executable,
        args=["-m", "app.mcp.server", "--transport", "stdio"],
        env=env,
        cwd=str(BACKEND_DIR),
    )

    async with Client(transport) as client:
        tools = await client.list_tools()
        tool_names = {t.name for t in tools}
        assert tool_names == ALLOWED_MCP_TOOLS, f"Unexpected tools: {tool_names}"

        accounts = await client.call_tool("list_accounts", {})
        monthly = await client.call_tool("analyse_monthly_spending", {})
        recurring = await client.call_tool("detect_recurring_payments", {})
        consent = await client.call_tool("get_consent_status", {})

        print("[STDIO MCP VERIFIED] 15 allowlisted tools discovered over JSON-RPC stdio.")
        print(
            f"[STDIO MCP VERIFIED] Accounts: {accounts.data['data']['account_count']} | "
            f"Total INR: {accounts.data['data']['total_balance_inr']}"
        )
        print(
            f"[STDIO MCP VERIFIED] Top spend category ({monthly.data['data']['month']}): "
            f"{monthly.data['data']['highest_spending_category']}"
        )
        print(
            f"[STDIO MCP VERIFIED] Recurring subscriptions detected: "
            f"{len(recurring.data['data']['subscriptions'])}"
        )
        print(
            f"[STDIO MCP VERIFIED] Consent active: {consent.data['consent']['has_active_consent']}"
        )


if __name__ == "__main__":
    asyncio.run(run_smoke_test())

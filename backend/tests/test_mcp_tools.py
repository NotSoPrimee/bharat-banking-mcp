"""Phase 3 tests: FastMCP protocol execution across all 15 allowlisted read-only tools."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.orm import Session

from app.core.exceptions import InputValidationError
from app.mcp.allowlist import ALLOWED_MCP_TOOLS, assert_tool_registry_compliant
from app.mcp.server import (
    create_mcp_server,
    mcp_auth_context,
    tool_get_transactions,
    tool_search_transactions,
    verify_mcp_server_registry,
)
from app.security.audit import AuditService


@pytest.mark.asyncio
async def test_fastmcp_registry_matches_exact_15_allowlisted_tools() -> None:
    server = create_mcp_server()
    registered = await verify_mcp_server_registry(server)
    assert set(registered) == ALLOWED_MCP_TOOLS
    assert len(registered) == 15

    # Verify every financial tool advertises readOnlyHint=True
    tools = await server.list_tools()
    for tool in tools:
        assert tool.annotations is not None
        assert tool.annotations.destructive_hint is False
        assert tool.annotations.open_world_hint is False
        if tool.name != "revoke_data_access":
            assert tool.annotations.read_only_hint is True


@pytest.mark.asyncio
async def test_all_15_mcp_tools_execute_via_fastmcp_protocol(
    db_session: Session,
    aarav_mcp_token: str,
) -> None:
    server = create_mcp_server()
    today = datetime.now(UTC).date()
    start_30 = (today - timedelta(days=30)).isoformat()
    today_iso = today.isoformat()

    with mcp_auth_context(aarav_mcp_token):
        # 1. list_accounts
        res_accounts = await server.call_tool("list_accounts", {})
        assert res_accounts.is_error is False
        acc_payload = res_accounts.structured_content
        assert acc_payload["meta"]["read_only"] is True
        assert acc_payload["data"]["account_count"] == 3

        # 2. get_account_details
        res_details = await server.call_tool(
            "get_account_details", {"account_id": "acc_syn_hdfc_001"}
        )
        assert res_details.structured_content["data"]["account"]["bank_name"] == "HDFC Bank"
        assert "encrypted_account_number" not in str(res_details.structured_content)

        # 3. get_account_balance
        res_bal = await server.call_tool("get_account_balance", {"account_id": "acc_syn_icici_002"})
        assert res_bal.structured_content["data"]["balance"]["currency"] == "INR"
        assert res_bal.structured_content["data"]["balance"]["current_balance"] > 0

        # 4. get_transactions
        res_txns = await server.call_tool(
            "get_transactions",
            {
                "account_id": "acc_syn_hdfc_001",
                "start_date": start_30,
                "end_date": today_iso,
                "limit": 25,
            },
        )
        assert 1 <= res_txns.structured_content["data"]["returned_count"] <= 25

        # 5. search_transactions
        res_search = await server.call_tool(
            "search_transactions", {"query": "Swiggy", "date_range": "90d"}
        )
        assert res_search.structured_content["data"]["matched_count"] >= 1

        # 6. get_transaction_summary
        res_sum = await server.call_tool(
            "get_transaction_summary", {"account_id": "acc_syn_hdfc_001", "period": "90d"}
        )
        assert res_sum.structured_content["data"]["total_debits"] > 0

        # 7. analyse_monthly_spending
        res_monthly = await server.call_tool("analyse_monthly_spending", {})
        assert len(res_monthly.structured_content["data"]["categories"]) >= 4

        # 8. categorise_transactions
        res_cat = await server.call_tool("categorise_transactions", {"limit": 30})
        assert res_cat.structured_content["data"]["classified_count"] > 0

        # 9. detect_recurring_payments
        res_rec = await server.call_tool("detect_recurring_payments", {})
        assert len(res_rec.structured_content["data"]["subscriptions"]) >= 5

        # 10. detect_unusual_transactions
        res_unu = await server.call_tool("detect_unusual_transactions", {})
        assert res_unu.structured_content["data"]["flagged_count"] >= 2

        # 11. generate_cashflow_report
        res_cf = await server.call_tool("generate_cashflow_report", {"period": "180d"})
        assert len(res_cf.structured_content["data"]["monthly_cashflow"]) >= 5

        # 12. compare_monthly_spending
        res_cmp = await server.call_tool("compare_monthly_spending", {})
        assert len(res_cmp.structured_content["data"]["category_comparisons"]) >= 4

        # 13. get_consent_status
        res_cs = await server.call_tool("get_consent_status", {})
        assert res_cs.structured_content["consent"]["has_active_consent"] is True

        # 14. get_consent_expiry
        res_ce = await server.call_tool("get_consent_expiry", {})
        assert res_ce.structured_content["remaining_days"] > 0

        # 15. revoke_data_access
        res_rev = await server.call_tool(
            "revoke_data_access", {"reason": "Completed Phase 3 MCP audit check"}
        )
        assert res_rev.structured_content["revoked"] is True
        assert res_rev.structured_content["status"] == "REVOKED"

    # Verify all 15 tool invocations were recorded and hash-chained in AuditLog
    valid_chain, count, err = AuditService.verify_chain(db_session)
    assert valid_chain is True, err
    assert count == 15


def test_strict_input_validation_blocks_sql_injection_and_bad_dates(
    db_session: Session,
    aarav_mcp_token: str,
) -> None:
    with mcp_auth_context(aarav_mcp_token):
        # SQL injection attempt in search_transactions returns 0 rows safely without SQL error
        safe_res = tool_search_transactions("'; DROP TABLE transactions; --", date_range="90d")
        assert safe_res["data"]["matched_count"] == 0

        # Path traversal / SQL chars in account_id rejected by strict regex
        with pytest.raises(InputValidationError):
            tool_get_transactions(
                account_id="../etc/passwd;DROP",
                start_date="2026-11-01",
                end_date="2026-11-15",
            )

        # Inverted date range rejected
        with pytest.raises(InputValidationError):
            tool_get_transactions(
                account_id="acc_syn_hdfc_001",
                start_date="2026-11-20",
                end_date="2026-11-01",
            )

    assert_tool_registry_compliant(ALLOWED_MCP_TOOLS)

"""Strict static MCP tool allowlist and write-capability prohibition guards."""

from __future__ import annotations

import re
from collections.abc import Iterable

from app.core.exceptions import ReadOnlyViolationError

# Exact 15 permitted MCP tools — no other tool may be exposed by the server.
ALLOWED_MCP_TOOLS: frozenset[str] = frozenset(
    {
        # Account tools
        "list_accounts",
        "get_account_details",
        "get_account_balance",
        # Transaction tools
        "get_transactions",
        "search_transactions",
        "get_transaction_summary",
        # Analytics tools
        "analyse_monthly_spending",
        "categorise_transactions",
        "detect_recurring_payments",
        "detect_unusual_transactions",
        "generate_cashflow_report",
        "compare_monthly_spending",
        # Consent tools
        "get_consent_status",
        "get_consent_expiry",
        "revoke_data_access",
    }
)

# Forbidden banking mutation verbs in tool names
PROHIBITED_TOOL_VERBS_RE = re.compile(
    r"(?i)(?:^|_)(?:transfer|pay|payment|send|wire|remit|withdraw|deposit|debit|credit|"
    r"create_account|delete_account|update_account|modify|mutate|execute_sql|run_sql|"
    r"beneficiary|mandate|approve_payment|upi_pay|neft|imps|rtgs)(?:_|$)"
)


def assert_tool_registry_compliant(registered_tool_names: Iterable[str]) -> None:
    """Verify registered MCP tools match the static read-only allowlist with zero write tools."""
    names = set(registered_tool_names)

    for name in names:
        if PROHIBITED_TOOL_VERBS_RE.search(name):
            raise ReadOnlyViolationError(
                f"SECURITY VIOLATION: Prohibited write-capable tool '{name}' detected in registry."
            )

    unexpected = sorted(names - ALLOWED_MCP_TOOLS)
    if unexpected:
        raise ReadOnlyViolationError(
            f"SECURITY VIOLATION: Non-allowlisted MCP tool(s) detected: {unexpected}"
        )

    missing = sorted(ALLOWED_MCP_TOOLS - names)
    if missing:
        raise RuntimeError(
            f"Incomplete MCP tool registration; missing allowlisted tools: {missing}"
        )

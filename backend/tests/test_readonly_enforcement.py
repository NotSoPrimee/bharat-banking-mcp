"""Tests verifying read-only session guards, tool allowlist bounds, and audit log immutability."""

from __future__ import annotations

import hashlib
import inspect
import json
from datetime import UTC, datetime, timedelta
from decimal import Decimal

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import readonly_mcp_session
from app.core.exceptions import AuditLogTamperError, ReadOnlyViolationError
from app.mcp.allowlist import ALLOWED_MCP_TOOLS, assert_tool_registry_compliant
from app.mcp.server import (
    create_mcp_server,
    mcp_auth_context,
    tool_list_accounts,
)
from app.models.entities import AuditLog, BankAccount, Transaction
from app.providers.base import BankingDataProvider
from app.providers.synthetic import SyntheticBankingProvider


def _financial_state_fingerprint(session: Session) -> str:
    """Compute SHA-256 digest of every BankAccount balance/status and every Transaction row."""
    accounts = session.scalars(select(BankAccount).order_by(BankAccount.id.asc())).all()
    txns = session.scalars(select(Transaction).order_by(Transaction.id.asc())).all()

    snapshot = {
        "accounts": [
            {
                "id": a.id,
                "balance": str(a.current_balance),
                "available": str(a.available_balance),
                "status": a.status,
                "masked": a.masked_account_number,
            }
            for a in accounts
        ],
        "transaction_count": len(txns),
        "transactions_digest": hashlib.sha256(
            "|".join(
                f"{t.id}:{t.account_id}:{t.txn_type}:{t.amount}:{t.balance_after}" for t in txns
            ).encode("utf-8")
        ).hexdigest(),
    }
    return hashlib.sha256(json.dumps(snapshot, sort_keys=True).encode("utf-8")).hexdigest()


def test_provider_interfaces_expose_zero_write_methods() -> None:
    forbidden_prefixes = (
        "create",
        "insert",
        "update",
        "delete",
        "remove",
        "transfer",
        "pay",
        "send",
        "withdraw",
        "deposit",
        "debit",
        "credit",
        "mutate",
        "modify",
        "execute",
    )
    for cls in (BankingDataProvider, SyntheticBankingProvider):
        public_methods = [
            name
            for name, _ in inspect.getmembers(cls, predicate=inspect.isfunction)
            if not name.startswith("_")
        ]
        for method_name in public_methods:
            assert not method_name.startswith(forbidden_prefixes), (
                f"Write-like method '{method_name}' found on {cls.__name__}"
            )


@pytest.mark.parametrize(
    "malicious_tool_name",
    [
        "transfer_funds",
        "send_upi_payment",
        "initiate_neft",
        "pay_merchant",
        "withdraw_cash",
        "update_account_balance",
        "delete_account",
        "add_beneficiary",
        "execute_sql",
        "arbitrary_http_fetch",
    ],
)
def test_allowlist_verifier_rejects_any_write_or_unlisted_tool(
    malicious_tool_name: str,
) -> None:
    polluted_registry = set(ALLOWED_MCP_TOOLS) | {malicious_tool_name}
    with pytest.raises(ReadOnlyViolationError):
        assert_tool_registry_compliant(polluted_registry)


def test_orm_readonly_session_guard_blocks_financial_mutations(
    db_session: Session,
) -> None:
    # Attempting to modify an account balance inside `readonly_mcp_session` aborts before flush
    with pytest.raises(ReadOnlyViolationError), readonly_mcp_session() as ro_session:
        account = ro_session.get(BankAccount, "acc_syn_hdfc_001")
        assert account is not None
        account.current_balance = account.current_balance + Decimal("999999.00")
        ro_session.commit()

    # Attempting to delete a transaction inside `readonly_mcp_session` aborts before flush
    with pytest.raises(ReadOnlyViolationError), readonly_mcp_session() as ro_session:
        txn = ro_session.scalar(select(Transaction).limit(1))
        assert txn is not None
        ro_session.delete(txn)
        ro_session.commit()


def test_audit_log_immutability_blocks_update_and_delete(
    db_session: Session,
    aarav_mcp_token: str,
) -> None:
    with mcp_auth_context(aarav_mcp_token):
        tool_list_accounts()

    entry = db_session.scalar(select(AuditLog).limit(1))
    assert entry is not None

    entry.decision = "TAMPERED"
    with pytest.raises(AuditLogTamperError):
        db_session.commit()
    db_session.rollback()

    entry_again = db_session.scalar(select(AuditLog).limit(1))
    assert entry_again is not None
    db_session.delete(entry_again)
    with pytest.raises(AuditLogTamperError):
        db_session.commit()
    db_session.rollback()


@pytest.mark.asyncio
async def test_executing_every_mcp_tool_preserves_financial_records_bit_for_bit(
    db_session: Session,
    aarav_mcp_token: str,
) -> None:
    before_hash = _financial_state_fingerprint(db_session)
    server = create_mcp_server()
    today = datetime.now(UTC).date()

    with mcp_auth_context(aarav_mcp_token):
        await server.call_tool("list_accounts", {})
        await server.call_tool("get_account_details", {"account_id": "acc_syn_hdfc_001"})
        await server.call_tool("get_account_balance", {"account_id": "acc_syn_hdfc_001"})
        await server.call_tool(
            "get_transactions",
            {
                "account_id": "acc_syn_hdfc_001",
                "start_date": (today - timedelta(days=30)).isoformat(),
                "end_date": today.isoformat(),
            },
        )
        await server.call_tool("search_transactions", {"query": "UPI", "date_range": "30d"})
        await server.call_tool(
            "get_transaction_summary", {"account_id": "acc_syn_hdfc_001", "period": "30d"}
        )
        await server.call_tool("analyse_monthly_spending", {})
        await server.call_tool("categorise_transactions", {"limit": 20})
        await server.call_tool("detect_recurring_payments", {})
        await server.call_tool("detect_unusual_transactions", {})
        await server.call_tool("generate_cashflow_report", {"period": "90d"})
        await server.call_tool("compare_monthly_spending", {})
        await server.call_tool("get_consent_status", {})
        await server.call_tool("get_consent_expiry", {})
        await server.call_tool("revoke_data_access", {"reason": "Read-only invariance check"})

    db_session.expire_all()
    after_hash = _financial_state_fingerprint(db_session)
    assert before_hash == after_hash

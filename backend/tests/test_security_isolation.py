"""Tests for cross-user account isolation, token scope checks, rate limits, and FastAPI routes."""

from __future__ import annotations

from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.exceptions import (
    AccountAccessDeniedError,
    AuthenticationError,
    AuthorizationError,
    RateLimitExceededError,
)
from app.main import create_app
from app.mcp.server import (
    mcp_auth_context,
    tool_analyse_monthly_spending,
    tool_get_account_balance,
    tool_get_account_details,
    tool_get_transactions,
    tool_list_accounts,
    tool_search_transactions,
)
from app.providers.synthetic import (
    DEMO_PRIMARY_EMAIL,
    DEMO_PRIMARY_PASSWORD,
    DEMO_PRIMARY_USER_ID,
)
from app.security.auth import create_access_token, revoke_token_jti
from app.security.rate_limiter import SlidingWindowRateLimiter


def test_cross_tenant_account_isolation_blocks_idor(
    db_session: Session,
    aarav_mcp_token: str,
    priya_mcp_token: str,
) -> None:
    # Aarav sees only his 3 accounts and cannot read Priya's Axis account (acc_syn_axis_101)
    with mcp_auth_context(aarav_mcp_token):
        aarav_accounts = tool_list_accounts()["data"]["accounts"]
        aarav_ids = {a["account_id"] for a in aarav_accounts}
        assert aarav_ids == {"acc_syn_hdfc_001", "acc_syn_icici_002", "acc_syn_sbi_003"}

        with pytest.raises(AccountAccessDeniedError):
            tool_get_account_details("acc_syn_axis_101")

        with pytest.raises(AccountAccessDeniedError):
            tool_get_account_balance("acc_syn_axis_101")

        with pytest.raises(AccountAccessDeniedError):
            tool_get_transactions("acc_syn_axis_101", "2026-10-01", "2026-11-01")

        # Global search across Aarav's accounts never leaks Priya's Kochi Digital Labs salary
        search_leak = tool_search_transactions("Kochi Digital Labs", date_range="365d")
        assert search_leak["data"]["matched_count"] == 0

    # Conversely, Priya sees only her Axis account and cannot read Aarav's HDFC account
    with mcp_auth_context(priya_mcp_token):
        priya_accounts = tool_list_accounts()["data"]["accounts"]
        assert [a["account_id"] for a in priya_accounts] == ["acc_syn_axis_101"]

        with pytest.raises(AccountAccessDeniedError):
            tool_get_account_details("acc_syn_hdfc_001")


def test_token_scopes_expiry_and_write_scope_prohibition(db_session: Session) -> None:
    # Minting any write/payment/transfer scope is rejected at the auth layer
    for forbidden_scope in ("payments:write", "funds:transfer", "accounts:delete", "upi:pay"):
        with pytest.raises(AuthorizationError):
            create_access_token(
                user_id=DEMO_PRIMARY_USER_ID,
                email=DEMO_PRIMARY_EMAIL,
                scopes=[forbidden_scope],
            )

    # Narrowly scoped token (`accounts:read` only) cannot invoke `balances:read` or `analytics:read`
    narrow_token, _, jti = create_access_token(
        user_id=DEMO_PRIMARY_USER_ID,
        email=DEMO_PRIMARY_EMAIL,
        scopes=["accounts:read"],
    )
    with mcp_auth_context(narrow_token):
        assert tool_list_accounts()["data"]["account_count"] == 3
        with pytest.raises(AuthorizationError):
            tool_get_account_balance("acc_syn_hdfc_001")
        with pytest.raises(AuthorizationError):
            tool_analyse_monthly_spending()

    # Revoking token JTI immediately invalidates subsequent MCP requests
    revoke_token_jti(jti)
    with mcp_auth_context(narrow_token), pytest.raises(AuthenticationError):
        tool_list_accounts()

    # Expired JWT fails closed
    expired_token, _, _ = create_access_token(
        user_id=DEMO_PRIMARY_USER_ID,
        email=DEMO_PRIMARY_EMAIL,
        scopes=["accounts:read"],
        expires_delta=timedelta(seconds=-10),
    )
    with mcp_auth_context(expired_token), pytest.raises(AuthenticationError):
        tool_list_accounts()

    # Missing token fails closed
    with mcp_auth_context(""), pytest.raises(AuthenticationError):
        tool_list_accounts()


def test_sliding_window_rate_limiter_enforces_quota() -> None:
    limiter = SlidingWindowRateLimiter(max_requests=4, window_seconds=60, redis_url="")
    for _ in range(4):
        limiter.check("usr_test:claude")
    with pytest.raises(RateLimitExceededError):
        limiter.check("usr_test:claude")


def test_fastapi_endpoints_security_headers_and_oauth_flow(db_session: Session) -> None:
    app = create_app()
    client = TestClient(app)

    health = client.get("/api/v1/health")
    assert health.status_code == 200
    assert health.json()["read_only_enforced"] is True
    assert health.headers["X-Frame-Options"] == "DENY"
    assert health.headers["X-Content-Type-Options"] == "nosniff"
    assert "no-store" in health.headers["Cache-Control"]

    # Unauthenticated financial endpoint returns 401
    unauth = client.get("/api/v1/accounts")
    assert unauth.status_code == 401

    # OAuth2 Password flow succeeds with valid credentials
    tok_res = client.post(
        "/api/v1/auth/token",
        data={"username": DEMO_PRIMARY_EMAIL, "password": DEMO_PRIMARY_PASSWORD},
    )
    assert tok_res.status_code == 200
    bearer = tok_res.json()["access_token"]
    headers = {"Authorization": f"Bearer {bearer}"}

    overview = client.get("/api/v1/overview", headers=headers)
    assert overview.status_code == 200
    assert overview.json()["consent_active"] is True
    assert len(overview.json()["accounts"]) == 3

    txns = client.get("/api/v1/transactions?query=Swiggy&date_range=90d", headers=headers)
    assert txns.status_code == 200
    assert txns.json()["returned_count"] >= 1

    analytics = client.get("/api/v1/analytics", headers=headers)
    assert analytics.status_code == 200
    assert "monthly_spending" in analytics.json()

    mcp_status = client.get("/api/v1/mcp/status", headers=headers)
    assert mcp_status.status_code == 200
    assert mcp_status.json()["write_tools_count"] == 0
    assert mcp_status.json()["allowlisted_tools_count"] == 15

"""Phase 4 tests: Consent expiry, revocation, partial-account scoping, and HMAC integrity."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.orm import Session

from app.consent.service import ConsentService
from app.core.exceptions import (
    AccountAccessDeniedError,
    ConsentExpiredError,
    ConsentIntegrityError,
    ConsentRevokedError,
    ConsentScopeError,
)
from app.mcp.server import (
    mcp_auth_context,
    tool_analyse_monthly_spending,
    tool_get_account_balance,
    tool_get_consent_status,
    tool_list_accounts,
    tool_revoke_data_access,
)
from app.providers.synthetic import DEMO_PRIMARY_USER_ID
from app.security.auth import ALL_READONLY_SCOPES


def test_expired_consent_blocks_all_financial_tools(
    db_session: Session,
    aarav_mcp_token: str,
) -> None:
    past = datetime.now(UTC) - timedelta(hours=2)
    ConsentService.create_consent(
        db_session,
        user_id=DEMO_PRIMARY_USER_ID,
        allowed_account_ids=["acc_syn_hdfc_001"],
        scopes=sorted(ALL_READONLY_SCOPES),
        granted_at=past - timedelta(days=30),
        expires_at=past,
    )

    with mcp_auth_context(aarav_mcp_token):
        status = tool_get_consent_status()["consent"]
        assert status["has_active_consent"] is False
        assert status["status"] == "EXPIRED"

        with pytest.raises(ConsentExpiredError):
            tool_list_accounts()

        with pytest.raises(ConsentExpiredError):
            tool_get_account_balance("acc_syn_hdfc_001")


def test_revoked_consent_blocks_subsequent_reads_immediately(
    db_session: Session,
    aarav_mcp_token: str,
) -> None:
    with mcp_auth_context(aarav_mcp_token):
        assert tool_list_accounts()["data"]["account_count"] == 3
        rev = tool_revoke_data_access(reason="User tested emergency kill-switch")
        assert rev["revoked"] is True

        with pytest.raises(ConsentRevokedError):
            tool_list_accounts()

        with pytest.raises(ConsentRevokedError):
            tool_analyse_monthly_spending()


def test_partial_account_and_partial_scope_consent_enforcement(
    db_session: Session,
    aarav_mcp_token: str,
) -> None:
    # User consents ONLY to HDFC account and ONLY for accounts:read + balances:read (not analytics)
    ConsentService.create_consent(
        db_session,
        user_id=DEMO_PRIMARY_USER_ID,
        allowed_account_ids=["acc_syn_hdfc_001"],
        scopes=["accounts:read", "balances:read", "consent:read"],
    )

    with mcp_auth_context(aarav_mcp_token):
        listed = tool_list_accounts()["data"]["accounts"]
        assert [a["account_id"] for a in listed] == ["acc_syn_hdfc_001"]

        # Unconsented account owned by same user is blocked
        with pytest.raises(AccountAccessDeniedError):
            tool_get_account_balance("acc_syn_icici_002")

        # Unconsented scope (`analytics:read`) is blocked even though JWT carries all scopes
        with pytest.raises(ConsentScopeError):
            tool_analyse_monthly_spending()


def test_tampered_consent_artefact_fails_hmac_signature_verification(
    db_session: Session,
    aarav_mcp_token: str,
) -> None:
    artefact = ConsentService.get_latest_consent(db_session, DEMO_PRIMARY_USER_ID)
    assert artefact is not None

    # Simulate database tampering extending consent expiry by 365 days without signing secret
    artefact.expires_at = artefact.expires_at + timedelta(days=365)
    db_session.commit()

    with mcp_auth_context(aarav_mcp_token), pytest.raises(ConsentIntegrityError):
        tool_list_accounts()

"""FastAPI v1 routes for OAuth2 auth, financial views, consent governance, and MCP status."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, Depends, Form, Query
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.analytics.engine import (
    analyse_monthly_spending,
    compare_monthly_spending,
    detect_recurring_payments,
    detect_unusual_transactions,
    generate_cashflow_report,
    parse_date_range_spec,
)
from app.api.deps import get_current_context
from app.consent.service import ConsentService
from app.core.config import get_settings
from app.core.database import get_db
from app.core.exceptions import AuthenticationError, AuthorizationError
from app.mcp.allowlist import ALLOWED_MCP_TOOLS
from app.mcp.serializers import (
    serialize_account_details,
    serialize_account_summary,
    serialize_transaction,
)
from app.models.entities import BankAccount, User
from app.models.schemas import (
    CreateConsentRequest,
    RevokeConsentRequest,
    TokenResponse,
)
from app.providers.registry import get_banking_provider
from app.providers.synthetic import DEMO_PRIMARY_EMAIL
from app.security.audit import AuditService
from app.security.auth import (
    ALL_READONLY_SCOPES,
    SecurityContext,
    create_access_token,
    revoke_token_jti,
    validate_requested_scopes,
)
from app.security.crypto import verify_password

router = APIRouter()


class DemoLoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    persona: Literal["aarav", "priya"] = "aarav"


class MintMcpTokenRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    client_id: str = Field(default="claude-desktop", min_length=2, max_length=64)
    expires_minutes: int = Field(default=60, ge=5, le=1440)
    scopes: list[str] = Field(default_factory=lambda: sorted(ALL_READONLY_SCOPES))


# ---------------------------------------------------------------------------
# Health & Integrity
# ---------------------------------------------------------------------------


@router.get("/health")
def health_check(session: Session = Depends(get_db)) -> dict[str, Any]:
    """Return service health, read-only posture, and cryptographic audit chain status."""
    chain_ok, audit_count, chain_err = AuditService.verify_chain(session)
    return {
        "status": "healthy" if chain_ok else "degraded",
        "service": "bharat-banking-mcp",
        "read_only_enforced": True,
        "allowlisted_mcp_tools_count": len(ALLOWED_MCP_TOOLS),
        "audit_chain_valid": chain_ok,
        "audit_events_count": audit_count,
        "audit_chain_error": chain_err,
        "default_provider": get_settings().default_banking_provider,
        "timestamp": datetime.now(UTC).isoformat(),
    }


# ---------------------------------------------------------------------------
# Authentication & Scoped MCP Token Issuance
# ---------------------------------------------------------------------------


@router.post("/auth/token", response_model=TokenResponse)
def login_oauth2_token(
    username: str = Form(...),
    password: str = Form(...),
    scope: str = Form(default=""),
    session: Session = Depends(get_db),
) -> TokenResponse:
    """OAuth 2.0 Password Bearer token endpoint issuing short-lived read-only JWTs."""
    user = session.scalar(select(User).where(User.email == username.strip().lower()))
    if user is None or not user.is_active or not verify_password(password, user.password_hash):
        AuditService.record(
            session,
            user_id=username.strip().lower()[:64] or "unknown",
            actor_type="dashboard_user",
            client_id="oauth2-password-flow",
            tool_name="auth.token",
            action="auth.login.failed",
            arguments={"username": username},
            decision="DENIED",
            denial_reason="Invalid credentials",
        )
        raise AuthenticationError("Invalid email or password.")

    requested_scopes = scope.split() if scope.strip() else sorted(ALL_READONLY_SCOPES)
    validated_scopes = validate_requested_scopes(requested_scopes)

    token, expires_in, _ = create_access_token(
        user_id=user.id,
        email=user.email,
        role=user.role,
        scopes=validated_scopes,
        client_id="dashboard-web",
        actor_type="dashboard_user",
    )
    AuditService.record(
        session,
        user_id=user.id,
        actor_type="dashboard_user",
        client_id="dashboard-web",
        tool_name="auth.token",
        action="auth.login.succeeded",
        arguments={"scopes": validated_scopes},
        decision="ALLOWED",
    )
    return TokenResponse(
        access_token=token,
        expires_in_seconds=expires_in,
        user_id=user.id,
        full_name=user.full_name,
        scopes=validated_scopes,
    )


@router.post("/auth/demo-login", response_model=TokenResponse)
def demo_persona_login(
    body: DemoLoginRequest,
    session: Session = Depends(get_db),
) -> TokenResponse:
    """Development/Sandbox quick login for synthetic personas (disabled in production)."""
    settings = get_settings()
    if settings.app_env == "production":
        raise AuthorizationError("Demo persona quick-login is disabled in production.")

    target_email = DEMO_PRIMARY_EMAIL if body.persona == "aarav" else "priya.nair@bharatmcp.example"
    user = session.scalar(select(User).where(User.email == target_email))
    if user is None:
        raise AuthenticationError("Synthetic demo dataset is not seeded.")

    scopes = sorted(ALL_READONLY_SCOPES)
    token, expires_in, _ = create_access_token(
        user_id=user.id,
        email=user.email,
        role=user.role,
        scopes=scopes,
        client_id="dashboard-demo",
        actor_type="dashboard_user",
    )
    AuditService.record(
        session,
        user_id=user.id,
        actor_type="dashboard_user",
        client_id="dashboard-demo",
        tool_name="auth.demo_login",
        action=f"auth.demo_login.{body.persona}",
        arguments={"persona": body.persona},
        decision="ALLOWED",
    )
    return TokenResponse(
        access_token=token,
        expires_in_seconds=expires_in,
        user_id=user.id,
        full_name=user.full_name,
        scopes=scopes,
    )


@router.post("/auth/mcp-token", response_model=TokenResponse)
def mint_mcp_client_token(
    body: MintMcpTokenRequest,
    ctx: SecurityContext = Depends(get_current_context),
    session: Session = Depends(get_db),
) -> TokenResponse:
    """Mint a scoped, short-lived MCP bearer token for Claude Desktop or Claude Code."""
    user = session.get(User, ctx.user_id)
    if user is None:
        raise AuthenticationError("Authenticated user not found.")

    validated_scopes = validate_requested_scopes(body.scopes)
    token, expires_in, _ = create_access_token(
        user_id=user.id,
        email=user.email,
        role=user.role,
        scopes=validated_scopes,
        client_id=body.client_id,
        actor_type="mcp_agent",
        expires_delta=timedelta(minutes=body.expires_minutes),
    )
    AuditService.record(
        session,
        user_id=user.id,
        actor_type="dashboard_user",
        client_id=body.client_id,
        tool_name="auth.mint_mcp_token",
        action="auth.mint_mcp_token",
        arguments={"client_id": body.client_id, "expires_minutes": body.expires_minutes},
        decision="ALLOWED",
    )
    return TokenResponse(
        access_token=token,
        expires_in_seconds=expires_in,
        user_id=user.id,
        full_name=user.full_name,
        scopes=validated_scopes,
    )


@router.post("/auth/logout")
def logout_token(
    ctx: SecurityContext = Depends(get_current_context),
    session: Session = Depends(get_db),
) -> dict[str, Any]:
    """Revoke current access token JTI immediately."""
    revoke_token_jti(ctx.token_jti)
    AuditService.record(
        session,
        user_id=ctx.user_id,
        actor_type=ctx.actor_type,
        client_id=ctx.client_id,
        tool_name="auth.logout",
        action="auth.logout",
        decision="ALLOWED",
    )
    return {"revoked": True}


# ---------------------------------------------------------------------------
# Dashboard Financial Views (Consent-Enforced & Sanitized)
# ---------------------------------------------------------------------------


@router.get("/overview")
def get_dashboard_overview(
    ctx: SecurityContext = Depends(get_current_context),
    session: Session = Depends(get_db),
) -> dict[str, Any]:
    """Aggregate KPIs, recent sanitized activity, and cashflow trend for Overview page."""
    ctx.require_scope("accounts:read")
    consent_status = ConsentService.get_status(session, ctx.user_id)

    if not consent_status.has_active_consent:
        return {
            "consent": consent_status.model_dump(mode="json"),
            "consent_active": False,
            "total_balance_inr": 0.0,
            "monthly_spending_inr": 0.0,
            "monthly_income_inr": 0.0,
            "monthly_investments_inr": 0.0,
            "savings_estimate_inr": 0.0,
            "savings_rate_pct": 0.0,
            "accounts": [],
            "recent_transactions": [],
            "monthly_cashflow": [],
        }

    verified = ConsentService.enforce(session, user_id=ctx.user_id, required_scope="accounts:read")
    provider = get_banking_provider(verified.provider_type)
    accounts = provider.list_accounts(session, user_id=ctx.user_id, consent=verified)
    txns = provider.get_transactions(session, user_id=ctx.user_id, consent=verified)

    monthly = analyse_monthly_spending(txns)
    s_180, e_180 = parse_date_range_spec("180d")
    txns_180 = [t for t in txns if s_180 <= t.value_date <= e_180]
    cashflow = generate_cashflow_report(
        txns_180, period_label="180d", start_date=s_180, end_date=e_180
    )

    recent_serialized = [serialize_transaction(t)[0] for t in txns[:10]]
    total_balance = round(sum(float(a.current_balance) for a in accounts), 2)

    return {
        "consent": consent_status.model_dump(mode="json"),
        "consent_active": True,
        "active_month": monthly["month"],
        "total_balance_inr": total_balance,
        "monthly_spending_inr": monthly.get("consumption_spending", 0.0),
        "monthly_income_inr": monthly.get("total_income", 0.0),
        "monthly_investments_inr": monthly.get("investments_and_sips", 0.0),
        "savings_estimate_inr": monthly.get("net_savings", 0.0),
        "savings_rate_pct": monthly.get("savings_rate_pct", 0.0),
        "accounts": [serialize_account_summary(a) for a in accounts],
        "recent_transactions": recent_serialized,
        "monthly_cashflow": cashflow["monthly_cashflow"],
    }


@router.get("/accounts")
def list_consented_accounts(
    ctx: SecurityContext = Depends(get_current_context),
    session: Session = Depends(get_db),
) -> dict[str, Any]:
    """List consented bank accounts with detailed masked metadata."""
    ctx.require_scope("accounts:read")
    verified = ConsentService.enforce(session, user_id=ctx.user_id, required_scope="accounts:read")
    provider = get_banking_provider(verified.provider_type)
    accounts = provider.list_accounts(session, user_id=ctx.user_id, consent=verified)
    return {
        "consent_id": verified.consent_id,
        "provider_type": verified.provider_type,
        "total_balance_inr": round(sum(float(a.current_balance) for a in accounts), 2),
        "accounts": [serialize_account_details(a) for a in accounts],
    }


@router.get("/accounts/{account_id}")
def get_single_account_with_statements(
    account_id: str,
    ctx: SecurityContext = Depends(get_current_context),
    session: Session = Depends(get_db),
) -> dict[str, Any]:
    """Return single consented account details and reconciled monthly statements."""
    ctx.require_scope("accounts:read")
    verified = ConsentService.enforce(
        session,
        user_id=ctx.user_id,
        required_scope="accounts:read",
        account_id=account_id,
    )
    provider = get_banking_provider(verified.provider_type)
    account = provider.get_account_details(
        session, user_id=ctx.user_id, account_id=account_id, consent=verified
    )
    statements = provider.get_statements(
        session, user_id=ctx.user_id, account_id=account_id, consent=verified
    )
    return {
        "account": serialize_account_details(account),
        "statements": [
            {
                "month": s.month_label,
                "period_start": s.period_start.isoformat(),
                "period_end": s.period_end.isoformat(),
                "opening_balance": float(s.opening_balance),
                "closing_balance": float(s.closing_balance),
                "total_credits": float(s.total_credits),
                "total_debits": float(s.total_debits),
                "transaction_count": s.transaction_count,
            }
            for s in statements
        ],
    }


@router.get("/transactions")
def list_and_filter_transactions(
    account_id: str | None = Query(default=None),
    query: str | None = Query(default=None, max_length=120),
    category: str | None = Query(default=None, max_length=64),
    channel: str | None = Query(default=None, max_length=24),
    txn_type: Literal["DEBIT", "CREDIT"] | None = Query(default=None),
    date_range: str = Query(default="90d", max_length=40),
    start_date: date | None = Query(default=None),
    end_date: date | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=200),
    ctx: SecurityContext = Depends(get_current_context),
    session: Session = Depends(get_db),
) -> dict[str, Any]:
    """Search and filter sanitized, PII-redacted transactions within consented bounds."""
    ctx.require_scope("transactions:read")
    verified = ConsentService.enforce(
        session,
        user_id=ctx.user_id,
        required_scope="transactions:read",
        account_id=account_id if account_id else None,
    )
    provider = get_banking_provider(verified.provider_type)

    if start_date and end_date:
        s_date, e_date = start_date, end_date
    else:
        s_date, e_date = parse_date_range_spec(date_range)

    if query and query.strip():
        txns = provider.search_transactions(
            session,
            user_id=ctx.user_id,
            consent=verified,
            query=query.strip(),
            start_date=s_date,
            end_date=e_date,
            account_id=account_id if account_id else None,
            limit=200,
        )
    else:
        txns = provider.get_transactions(
            session,
            user_id=ctx.user_id,
            consent=verified,
            account_id=account_id if account_id else None,
            start_date=s_date,
            end_date=e_date,
            limit=None,
        )

    if category:
        txns = [t for t in txns if t.category.lower() == category.strip().lower()]
    if channel:
        txns = [t for t in txns if t.channel.upper() == channel.strip().upper()]
    if txn_type:
        txns = [t for t in txns if t.txn_type == txn_type]

    all_categories = sorted({t.category for t in txns})
    capped = txns[:limit]
    serialized = [serialize_transaction(t)[0] for t in capped]

    return {
        "total_matched": len(txns),
        "returned_count": len(serialized),
        "start_date": s_date.isoformat(),
        "end_date": e_date.isoformat(),
        "available_categories": all_categories,
        "transactions": serialized,
    }


@router.get("/analytics")
def get_analytics_suite(
    month: str | None = Query(default=None),
    account_id: str | None = Query(default=None),
    ctx: SecurityContext = Depends(get_current_context),
    session: Session = Depends(get_db),
) -> dict[str, Any]:
    """Return full deterministic analytics bundle for the Analytics dashboard page."""
    ctx.require_scope("analytics:read")
    verified = ConsentService.enforce(
        session,
        user_id=ctx.user_id,
        required_scope="analytics:read",
        account_id=account_id if account_id else None,
    )
    provider = get_banking_provider(verified.provider_type)
    txns = provider.get_transactions(
        session,
        user_id=ctx.user_id,
        consent=verified,
        account_id=account_id if account_id else None,
    )

    available_months = sorted({t.value_date.strftime("%Y-%m") for t in txns}, reverse=True)
    monthly = analyse_monthly_spending(txns, target_month=month)
    recurring = detect_recurring_payments(txns)
    s_90, e_90 = parse_date_range_spec("90d")
    txns_90 = [t for t in txns if s_90 <= t.value_date <= e_90]
    unusual = detect_unusual_transactions(txns_90)
    s_365, e_365 = parse_date_range_spec("365d")
    cashflow = generate_cashflow_report(txns, period_label="365d", start_date=s_365, end_date=e_365)
    comparison = compare_monthly_spending(txns)

    return {
        "available_months": available_months,
        "monthly_spending": monthly,
        "recurring_payments": recurring,
        "unusual_transactions": unusual,
        "cashflow_report": cashflow,
        "month_comparison": comparison,
    }


# ---------------------------------------------------------------------------
# AI / MCP Integration Metadata
# ---------------------------------------------------------------------------


_TOOL_CATALOG: tuple[dict[str, Any], ...] = (
    {
        "name": "list_accounts",
        "group": "Accounts",
        "scope": "accounts:read",
        "read_only": True,
        "description": "List all consented bank accounts with masked numbers and balances.",
    },
    {
        "name": "get_account_details",
        "group": "Accounts",
        "scope": "accounts:read",
        "read_only": True,
        "description": "Retrieve masked branch, IFSC, status, and freshness for one account.",
    },
    {
        "name": "get_account_balance",
        "group": "Accounts",
        "scope": "balances:read",
        "read_only": True,
        "description": "Fetch current and available INR balance snapshot.",
    },
    {
        "name": "get_transactions",
        "group": "Transactions",
        "scope": "transactions:read",
        "read_only": True,
        "description": "Retrieve sanitized transactions within a consented date range.",
    },
    {
        "name": "search_transactions",
        "group": "Transactions",
        "scope": "transactions:read",
        "read_only": True,
        "description": "Parameterized keyword search across merchant, category, channel, and narration.",
    },
    {
        "name": "get_transaction_summary",
        "group": "Transactions",
        "scope": "transactions:read",
        "read_only": True,
        "description": "Summarise credits, debits, net flow, channels, and top categories.",
    },
    {
        "name": "analyse_monthly_spending",
        "group": "Analytics",
        "scope": "analytics:read",
        "read_only": True,
        "description": "Compute monthly spending breakdown, income, SIPs, and savings rate.",
    },
    {
        "name": "categorise_transactions",
        "group": "Analytics",
        "scope": "analytics:read",
        "read_only": True,
        "description": "Classify transactions against deterministic Indian merchant taxonomy.",
    },
    {
        "name": "detect_recurring_payments",
        "group": "Analytics",
        "scope": "analytics:read",
        "read_only": True,
        "description": "Detect recurring OTT subscriptions, rent, utility bills, SIPs, and salary.",
    },
    {
        "name": "detect_unusual_transactions",
        "group": "Analytics",
        "scope": "analytics:read",
        "read_only": True,
        "description": "Flag statistical Z-score outliers, late-night high-value debits, and spam remarks.",
    },
    {
        "name": "generate_cashflow_report",
        "group": "Analytics",
        "scope": "analytics:read",
        "read_only": True,
        "description": "Produce monthly external inflow vs consumption vs SIP investment time series.",
    },
    {
        "name": "compare_monthly_spending",
        "group": "Analytics",
        "scope": "analytics:read",
        "read_only": True,
        "description": "Compare total and category-level spending deltas across two months.",
    },
    {
        "name": "get_consent_status",
        "group": "Consent",
        "scope": "consent:read",
        "read_only": True,
        "description": "Inspect active consent artefact scopes, accounts, date window, and HMAC status.",
    },
    {
        "name": "get_consent_expiry",
        "group": "Consent",
        "scope": "consent:read",
        "read_only": True,
        "description": "Check remaining consent validity in days and seconds.",
    },
    {
        "name": "revoke_data_access",
        "group": "Consent",
        "scope": "consent:revoke",
        "read_only": False,
        "description": "Emergency privacy kill-switch revoking AI financial data access immediately.",
    },
)


@router.get("/mcp/status")
def get_mcp_integration_status(
    ctx: SecurityContext = Depends(get_current_context),
    session: Session = Depends(get_db),
) -> dict[str, Any]:
    """Return MCP server capabilities, allowlist catalog, and Claude Desktop setup snippets."""
    consent = ConsentService.get_status(session, ctx.user_id)
    backend_dir = Path(__file__).resolve().parents[2].as_posix()
    return {
        "server_name": "bharat-banking-mcp",
        "protocol_version": "MCP 2025-06-18 / FastMCP 4.x",
        "status": "READY" if consent.has_active_consent else "CONSENT_REQUIRED",
        "read_only_guarantee": "ARCHITECTURALLY_ENFORCED",
        "write_tools_count": 0,
        "allowlisted_tools_count": len(ALLOWED_MCP_TOOLS),
        "consent_active": consent.has_active_consent,
        "consent_id": consent.consent_id,
        "consent_expires_at": consent.expires_at.isoformat() if consent.expires_at else None,
        "tools": list(_TOOL_CATALOG),
        "backend_path": backend_dir,
        "claude_desktop_template": {
            "mcpServers": {
                "bharat-banking": {
                    "command": f"{backend_dir}/.venv/Scripts/python.exe",
                    "args": ["-m", "app.mcp.server", "--transport", "stdio"],
                    "cwd": backend_dir,
                    "env": {
                        "BHARAT_MCP_ACCESS_TOKEN": "<MINT_SHORT_LIVED_TOKEN_BELOW>",
                    },
                }
            }
        },
        "docker_claude_desktop_template": {
            "mcpServers": {
                "bharat-banking": {
                    "command": "docker",
                    "args": [
                        "exec",
                        "-i",
                        "-e",
                        "BHARAT_MCP_ACCESS_TOKEN=<MINT_SHORT_LIVED_TOKEN_BELOW>",
                        "bharat-banking-backend",
                        "python",
                        "-m",
                        "app.mcp.server",
                        "--transport",
                        "stdio",
                    ],
                }
            }
        },
    }


# ---------------------------------------------------------------------------
# Privacy, Consent & Tamper-Evident Audit Trail
# ---------------------------------------------------------------------------


@router.get("/security/consents")
def get_privacy_and_consents(
    ctx: SecurityContext = Depends(get_current_context),
    session: Session = Depends(get_db),
) -> dict[str, Any]:
    """Return active consent, historical consent trail, and owned accounts catalog."""
    ctx.require_scope("consent:read")
    current = ConsentService.get_status(session, ctx.user_id)
    history = ConsentService.list_consents(session, ctx.user_id)

    # Owned accounts catalog allows user to re-grant or narrow consent even after revocation
    owned_accounts = session.scalars(
        select(BankAccount)
        .where(BankAccount.user_id == ctx.user_id)
        .order_by(BankAccount.bank_name.asc())
    ).all()

    return {
        "active_consent": current.model_dump(mode="json"),
        "consent_history": [c.model_dump(mode="json") for c in history],
        "owned_accounts": [
            {
                "account_id": a.id,
                "bank_name": a.bank_name,
                "account_type": a.account_type,
                "masked_account_number": a.masked_account_number,
                "provider_type": a.provider_type,
                "is_synthetic": a.is_synthetic,
            }
            for a in owned_accounts
        ],
        "available_providers": [
            {
                "id": "SYNTHETIC",
                "name": "Synthetic Indian Banking Environment",
                "status": "CONNECTED",
                "description": "1,200+ deterministic fictional UPI/NEFT/IMPS/NACH records (labeled synthetic).",
            },
            {
                "id": "AA_SANDBOX",
                "name": "ReBIT / Sahamati Account Aggregator Sandbox (v2.0.0)",
                "status": "SANDBOX_READY",
                "description": "Mock FIP/AA sandbox implementing ReBIT DEPOSIT v2.0.0 & detached JWS verification.",
            },
        ],
    }


@router.post("/security/consents")
def create_or_renew_consent(
    body: CreateConsentRequest,
    ctx: SecurityContext = Depends(get_current_context),
    session: Session = Depends(get_db),
) -> dict[str, Any]:
    """Issue a new signed, scoped read-only ConsentArtefact for the authenticated user."""
    if ctx.actor_type != "dashboard_user":
        raise AuthorizationError("Only interactive account holders can grant new data consent.")

    artefact = ConsentService.create_consent(
        session,
        user_id=ctx.user_id,
        allowed_account_ids=body.allowed_account_ids,
        scopes=body.scopes,
        provider_type=body.provider_type,
        purpose_text=body.purpose_text,
        duration_days=body.duration_days,
        historical_days=body.historical_days,
    )
    AuditService.record(
        session,
        user_id=ctx.user_id,
        actor_type=ctx.actor_type,
        client_id=ctx.client_id,
        tool_name="consent.grant",
        action="consent.created",
        arguments={
            "accounts": body.allowed_account_ids,
            "scopes": body.scopes,
            "duration_days": body.duration_days,
            "provider_type": body.provider_type,
        },
        consent_id=artefact.id,
        decision="ALLOWED",
        records_returned=1,
    )
    return {"consent": ConsentService.get_status(session, ctx.user_id).model_dump(mode="json")}


@router.post("/security/consents/revoke")
def revoke_user_consent(
    body: RevokeConsentRequest,
    ctx: SecurityContext = Depends(get_current_context),
    session: Session = Depends(get_db),
) -> dict[str, Any]:
    """Immediately revoke active financial data access consent."""
    ctx.require_scope("consent:revoke")
    updated = ConsentService.revoke(
        session,
        user_id=ctx.user_id,
        consent_id=body.consent_id,
        reason=body.reason,
    )
    AuditService.record(
        session,
        user_id=ctx.user_id,
        actor_type=ctx.actor_type,
        client_id=ctx.client_id,
        tool_name="consent.revoke",
        action="consent.revoked",
        arguments={"consent_id": body.consent_id, "reason": body.reason},
        consent_id=updated.consent_id,
        decision="ALLOWED",
        records_returned=1,
    )
    return {"consent": updated.model_dump(mode="json")}


@router.get("/security/audit-logs")
def get_user_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    decision: Literal["ALLOWED", "DENIED"] | None = Query(default=None),
    ctx: SecurityContext = Depends(get_current_context),
    session: Session = Depends(get_db),
) -> dict[str, Any]:
    """Return user-scoped immutable audit trail and hash-chain verification report."""
    ctx.require_scope("consent:read")
    entries = AuditService.list_for_user(session, ctx.user_id, limit=limit, decision=decision)
    chain_valid, total_checked, chain_error = AuditService.verify_chain(session)
    return {
        "chain_integrity": {
            "valid": chain_valid,
            "total_records_verified": total_checked,
            "error": chain_error,
            "algorithm": "SHA-256 append-only hash chain",
        },
        "logs": [e.model_dump(mode="json") for e in entries],
    }

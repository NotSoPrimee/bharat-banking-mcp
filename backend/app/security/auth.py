"""OAuth 2.0 / JWT short-lived access tokens, RBAC, and scoped MCP identity contexts."""

from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import jwt

from app.core.config import get_settings
from app.core.exceptions import AuthenticationError, AuthorizationError

ISSUER = "bharat-banking-mcp"

ALL_READONLY_SCOPES: frozenset[str] = frozenset(
    {
        "accounts:read",
        "balances:read",
        "transactions:read",
        "analytics:read",
        "consent:read",
        "consent:revoke",
    }
)

FORBIDDEN_SCOPE_KEYWORDS: tuple[str, ...] = (
    "write",
    "transfer",
    "pay",
    "mutate",
    "delete",
    "withdraw",
    "deposit",
    "execute",
    "admin:write",
)

_revoked_jtis_lock = threading.Lock()
_revoked_jtis: set[str] = set()


@dataclass(frozen=True, slots=True)
class SecurityContext:
    """Immutable authenticated caller identity for every API and MCP invocation."""

    user_id: str
    email: str
    role: str
    scopes: frozenset[str]
    client_id: str
    actor_type: str  # "mcp_agent" | "dashboard_user"
    token_jti: str

    def require_scope(self, scope: str) -> None:
        """Raise AuthorizationError if caller lacks the required read-only scope."""
        if scope not in self.scopes:
            raise AuthorizationError(f"Access token does not grant required scope '{scope}'.")


def validate_requested_scopes(scopes: list[str] | set[str] | frozenset[str]) -> list[str]:
    """Ensure only explicit read-only and consent scopes can ever be minted."""
    normalized = sorted({s.strip().lower() for s in scopes if s.strip()})
    if not normalized:
        raise AuthorizationError("At least one read-only scope must be requested.")
    for scope in normalized:
        if any(bad in scope for bad in FORBIDDEN_SCOPE_KEYWORDS):
            raise AuthorizationError(
                f"Prohibited write-capable scope '{scope}' rejected by security policy."
            )
        if scope not in ALL_READONLY_SCOPES:
            raise AuthorizationError(f"Unknown or unsupported scope '{scope}'.")
    return normalized


def create_access_token(
    *,
    user_id: str,
    email: str,
    role: str = "account_holder",
    scopes: list[str] | frozenset[str] | None = None,
    client_id: str = "dashboard-web",
    actor_type: str = "dashboard_user",
    expires_delta: timedelta | None = None,
) -> tuple[str, int, str]:
    """Mint a signed, short-lived JWT access token. Returns (jwt_str, expires_in_sec, jti)."""
    settings = get_settings()
    validated_scopes = validate_requested_scopes(
        scopes if scopes is not None else ALL_READONLY_SCOPES
    )
    now = datetime.now(UTC)
    if expires_delta is None:
        minutes = (
            settings.mcp_agent_token_expire_minutes
            if actor_type == "mcp_agent"
            else settings.access_token_expire_minutes
        )
        expires_delta = timedelta(minutes=minutes)

    exp = now + expires_delta
    jti = f"jti_{uuid.uuid4().hex}"
    payload = {
        "sub": user_id,
        "email": email,
        "role": role,
        "scopes": validated_scopes,
        "client_id": client_id,
        "actor_type": actor_type,
        "jti": jti,
        "iss": ISSUER,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    encoded = jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)
    return encoded, int(expires_delta.total_seconds()), jti


def revoke_token_jti(jti: str) -> None:
    """Immediately blacklist a token JTI in memory."""
    with _revoked_jtis_lock:
        _revoked_jtis.add(jti)


def verify_access_token(token: str) -> SecurityContext:
    """Verify JWT signature, expiry, issuer, revocation status, and read-only scope bounds."""
    if not token or not token.strip():
        raise AuthenticationError("Missing bearer access token.")

    settings = get_settings()
    raw = token.strip()
    if raw.lower().startswith("bearer "):
        raw = raw[7:].strip()

    try:
        payload = jwt.decode(
            raw,
            settings.jwt_secret_key,
            algorithms=[settings.jwt_algorithm],
            issuer=ISSUER,
            options={"require": ["sub", "exp", "iat", "jti", "iss", "scopes"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise AuthenticationError("Access token has expired. Please re-authenticate.") from exc
    except jwt.InvalidTokenError as exc:
        raise AuthenticationError("Invalid or malformed access token.") from exc

    jti = str(payload["jti"])
    with _revoked_jtis_lock:
        if jti in _revoked_jtis:
            raise AuthenticationError("Access token has been revoked.")

    raw_scopes = payload.get("scopes", [])
    if not isinstance(raw_scopes, list):
        raise AuthenticationError("Malformed token scopes claim.")

    validated_scopes = validate_requested_scopes(raw_scopes)
    return SecurityContext(
        user_id=str(payload["sub"]),
        email=str(payload.get("email", "")),
        role=str(payload.get("role", "account_holder")),
        scopes=frozenset(validated_scopes),
        client_id=str(payload.get("client_id", "unknown-client")),
        actor_type=str(payload.get("actor_type", "mcp_agent")),
        token_jti=jti,
    )

"""ReBIT / Sahamati-inspired Consent Artefact lifecycle & cryptographic verification."""

from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.exceptions import (
    AccountAccessDeniedError,
    ConsentExpiredError,
    ConsentIntegrityError,
    ConsentRequiredError,
    ConsentRevokedError,
    ConsentScopeError,
)
from app.models.entities import BankAccount, ConsentArtefact
from app.models.schemas import ConsentStatusDTO
from app.security.auth import validate_requested_scopes


@dataclass(frozen=True, slots=True)
class VerifiedConsent:
    """Verified, active consent context enforced on every financial query."""

    consent_id: str
    user_id: str
    provider_type: str
    scopes: frozenset[str]
    allowed_account_ids: frozenset[str]
    data_range_from: date
    data_range_to: date
    expires_at: datetime

    def ensure_account_allowed(self, account_id: str) -> None:
        """Verify that `account_id` is explicitly covered by this consent."""
        if account_id not in self.allowed_account_ids:
            raise AccountAccessDeniedError(
                f"Account '{account_id}' is not authorized by active consent '{self.consent_id}'."
            )

    def clamp_date_window(
        self, requested_start: date | None, requested_end: date | None
    ) -> tuple[date, date]:
        """Intersect requested date bounds with the consent's authorized historical window."""
        eff_start = (
            max(requested_start, self.data_range_from)
            if requested_start is not None
            else self.data_range_from
        )
        eff_end = (
            min(requested_end, self.data_range_to)
            if requested_end is not None
            else self.data_range_to
        )
        return eff_start, eff_end


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def compute_consent_signature(
    *,
    consent_id: str,
    user_id: str,
    provider_type: str,
    purpose_code: str,
    scopes: list[str],
    allowed_account_ids: list[str],
    data_range_from: date,
    data_range_to: date,
    granted_at: datetime,
    expires_at: datetime,
) -> str:
    """Compute HMAC-SHA256 integrity signature over immutable consent terms."""
    secret = get_settings().consent_signing_secret.encode("utf-8")
    payload = json.dumps(
        {
            "consent_id": consent_id,
            "user_id": user_id,
            "provider_type": provider_type,
            "purpose_code": purpose_code,
            "scopes": sorted(scopes),
            "allowed_account_ids": sorted(allowed_account_ids),
            "data_range_from": data_range_from.isoformat(),
            "data_range_to": data_range_to.isoformat(),
            "granted_at": _ensure_utc(granted_at).replace(microsecond=0).isoformat(),
            "expires_at": _ensure_utc(expires_at).replace(microsecond=0).isoformat(),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    digest = hmac.new(secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"hmac-sha256:{digest}"


class ConsentService:
    """Lifecycle management and real-time verification for user ConsentArtefacts."""

    @staticmethod
    def create_consent(
        session: Session,
        *,
        user_id: str,
        allowed_account_ids: list[str],
        scopes: list[str],
        provider_type: str = "SYNTHETIC",
        aa_handle: str = "aarav@finvu-sandbox",
        purpose_code: str = "103",
        purpose_text: str = "Read-only AI Personal Finance Analytics & Cash-Flow Insights",
        duration_days: int = 30,
        historical_days: int = 365,
        granted_at: datetime | None = None,
        expires_at: datetime | None = None,
    ) -> ConsentArtefact:
        """Create and cryptographically sign a new ConsentArtefact for `user_id`."""
        validated_scopes = validate_requested_scopes(scopes)

        # Verify every account actually belongs to this user
        owned_accounts = set(
            session.scalars(select(BankAccount.id).where(BankAccount.user_id == user_id)).all()
        )
        requested_accounts = sorted(set(allowed_account_ids))
        if not requested_accounts or not set(requested_accounts).issubset(owned_accounts):
            raise AccountAccessDeniedError(
                "Cannot grant consent for accounts not owned by the authenticated user."
            )

        # Supersede any prior ACTIVE consents for the same user so there is one clear active policy
        existing_active = session.scalars(
            select(ConsentArtefact).where(
                ConsentArtefact.user_id == user_id,
                ConsentArtefact.status == "ACTIVE",
            )
        ).all()
        now = (granted_at or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
        for prior in existing_active:
            prior.status = "REVOKED"
            prior.revoked_at = now
            prior.revocation_reason = "Superseded by newly issued consent artefact"

        eff_expires = (
            _ensure_utc(expires_at).replace(microsecond=0)
            if expires_at is not None
            else (now + timedelta(days=duration_days))
        )
        today = now.date()
        range_from = today - timedelta(days=historical_days)
        range_to = today + timedelta(days=duration_days)
        consent_id = f"cons_{uuid.uuid4().hex[:20]}"

        signature = compute_consent_signature(
            consent_id=consent_id,
            user_id=user_id,
            provider_type=provider_type,
            purpose_code=purpose_code,
            scopes=validated_scopes,
            allowed_account_ids=requested_accounts,
            data_range_from=range_from,
            data_range_to=range_to,
            granted_at=now,
            expires_at=eff_expires,
        )

        artefact = ConsentArtefact(
            id=consent_id,
            user_id=user_id,
            provider_type=provider_type,
            aa_handle=aa_handle,
            status="ACTIVE",
            purpose_code=purpose_code,
            purpose_text=purpose_text,
            scopes_json=json.dumps(validated_scopes),
            allowed_account_ids_json=json.dumps(requested_accounts),
            data_range_from=range_from,
            data_range_to=range_to,
            frequency_limit_per_hour=120,
            granted_at=now,
            expires_at=eff_expires,
            revoked_at=None,
            revocation_reason=None,
            digital_signature=signature,
        )
        session.add(artefact)
        session.commit()
        session.refresh(artefact)
        return artefact

    @staticmethod
    def _verify_signature(artefact: ConsentArtefact) -> bool:
        try:
            scopes = json.loads(artefact.scopes_json)
            accounts = json.loads(artefact.allowed_account_ids_json)
            expected = compute_consent_signature(
                consent_id=artefact.id,
                user_id=artefact.user_id,
                provider_type=artefact.provider_type,
                purpose_code=artefact.purpose_code,
                scopes=scopes,
                allowed_account_ids=accounts,
                data_range_from=artefact.data_range_from,
                data_range_to=artefact.data_range_to,
                granted_at=artefact.granted_at,
                expires_at=artefact.expires_at,
            )
            return hmac.compare_digest(expected, artefact.digital_signature)
        except Exception:
            return False

    @staticmethod
    def get_latest_consent(session: Session, user_id: str) -> ConsentArtefact | None:
        """Fetch the effective current consent artefact for user (ignoring superseded rows)."""
        active = session.scalar(
            select(ConsentArtefact)
            .where(ConsentArtefact.user_id == user_id, ConsentArtefact.status == "ACTIVE")
            .order_by(desc(ConsentArtefact.granted_at))
            .limit(1)
        )
        if active is not None:
            return active
        non_superseded = session.scalar(
            select(ConsentArtefact)
            .where(
                ConsentArtefact.user_id == user_id,
                (
                    ConsentArtefact.revocation_reason.is_(None)
                    | (
                        ConsentArtefact.revocation_reason
                        != "Superseded by newly issued consent artefact"
                    )
                ),
            )
            .order_by(desc(ConsentArtefact.granted_at))
            .limit(1)
        )
        if non_superseded is not None:
            return non_superseded
        return session.scalar(
            select(ConsentArtefact)
            .where(ConsentArtefact.user_id == user_id)
            .order_by(desc(ConsentArtefact.granted_at))
            .limit(1)
        )

    @staticmethod
    def list_consents(session: Session, user_id: str) -> list[ConsentStatusDTO]:
        """List all consent artefacts for `user_id`."""
        rows = session.scalars(
            select(ConsentArtefact)
            .where(ConsentArtefact.user_id == user_id)
            .order_by(desc(ConsentArtefact.granted_at))
        ).all()
        now = datetime.now(UTC)
        results: list[ConsentStatusDTO] = []
        for row in rows:
            sig_ok = ConsentService._verify_signature(row)
            eff_status = row.status
            if eff_status == "ACTIVE" and _ensure_utc(row.expires_at) <= now:
                eff_status = "EXPIRED"
            results.append(
                ConsentStatusDTO(
                    has_active_consent=(eff_status == "ACTIVE" and sig_ok),
                    consent_id=row.id,
                    status=eff_status,
                    provider_type=row.provider_type,
                    aa_handle=row.aa_handle,
                    purpose_code=row.purpose_code,
                    purpose_text=row.purpose_text,
                    scopes=json.loads(row.scopes_json),
                    allowed_account_ids=json.loads(row.allowed_account_ids_json),
                    data_range_from=row.data_range_from,
                    data_range_to=row.data_range_to,
                    granted_at=_ensure_utc(row.granted_at),
                    expires_at=_ensure_utc(row.expires_at),
                    revoked_at=_ensure_utc(row.revoked_at) if row.revoked_at else None,
                    revocation_reason=row.revocation_reason,
                    signature_valid=sig_ok,
                )
            )
        return results

    @staticmethod
    def get_status(session: Session, user_id: str) -> ConsentStatusDTO:
        """Return structured current consent status for `user_id`."""
        artefact = ConsentService.get_latest_consent(session, user_id)
        if artefact is None:
            return ConsentStatusDTO(
                has_active_consent=False,
                consent_id=None,
                status="NONE",
                provider_type=None,
                aa_handle=None,
                purpose_code=None,
                purpose_text=None,
                scopes=[],
                allowed_account_ids=[],
                data_range_from=None,
                data_range_to=None,
                granted_at=None,
                expires_at=None,
                revoked_at=None,
                revocation_reason=None,
                signature_valid=False,
            )

        now = datetime.now(UTC)
        sig_valid = ConsentService._verify_signature(artefact)
        eff_status = artefact.status
        if eff_status == "ACTIVE" and _ensure_utc(artefact.expires_at) <= now:
            eff_status = "EXPIRED"

        return ConsentStatusDTO(
            has_active_consent=(eff_status == "ACTIVE" and sig_valid),
            consent_id=artefact.id,
            status=eff_status,
            provider_type=artefact.provider_type,
            aa_handle=artefact.aa_handle,
            purpose_code=artefact.purpose_code,
            purpose_text=artefact.purpose_text,
            scopes=json.loads(artefact.scopes_json),
            allowed_account_ids=json.loads(artefact.allowed_account_ids_json),
            data_range_from=artefact.data_range_from,
            data_range_to=artefact.data_range_to,
            granted_at=_ensure_utc(artefact.granted_at),
            expires_at=_ensure_utc(artefact.expires_at),
            revoked_at=_ensure_utc(artefact.revoked_at) if artefact.revoked_at else None,
            revocation_reason=artefact.revocation_reason,
            signature_valid=sig_valid,
        )

    @staticmethod
    def enforce(
        session: Session,
        *,
        user_id: str,
        required_scope: str,
        account_id: str | None = None,
    ) -> VerifiedConsent:
        """Synchronously verify active, non-expired, signed consent before any financial read."""
        artefact = ConsentService.get_latest_consent(session, user_id)
        if artefact is None:
            raise ConsentRequiredError(
                "No financial data consent exists for this user. Grant consent in the dashboard."
            )

        if artefact.status == "REVOKED":
            raise ConsentRevokedError(
                f"Data access consent '{artefact.id}' was revoked by the account holder."
            )

        if artefact.status == "PAUSED":
            raise ConsentRequiredError(f"Data access consent '{artefact.id}' is currently paused.")

        now = datetime.now(UTC)
        expires_utc = _ensure_utc(artefact.expires_at)
        if artefact.status == "EXPIRED" or expires_utc <= now:
            if artefact.status == "ACTIVE":
                artefact.status = "EXPIRED"
                session.commit()
            raise ConsentExpiredError(
                f"Data access consent '{artefact.id}' expired at {expires_utc.isoformat()}."
            )

        if not ConsentService._verify_signature(artefact):
            raise ConsentIntegrityError(
                f"Cryptographic signature verification failed for consent '{artefact.id}'."
            )

        scopes = frozenset(json.loads(artefact.scopes_json))
        if required_scope not in scopes:
            raise ConsentScopeError(
                f"Active consent '{artefact.id}' does not permit scope '{required_scope}'."
            )

        allowed_accounts = frozenset(json.loads(artefact.allowed_account_ids_json))
        verified = VerifiedConsent(
            consent_id=artefact.id,
            user_id=user_id,
            provider_type=artefact.provider_type,
            scopes=scopes,
            allowed_account_ids=allowed_accounts,
            data_range_from=artefact.data_range_from,
            data_range_to=artefact.data_range_to,
            expires_at=expires_utc,
        )
        if account_id is not None:
            verified.ensure_account_allowed(account_id)

        return verified

    @staticmethod
    def revoke(
        session: Session,
        *,
        user_id: str,
        consent_id: str | None = None,
        reason: str = "Revoked by account holder",
    ) -> ConsentStatusDTO:
        """Immediately and irreversibly revoke active data access consent for `user_id`."""
        stmt = select(ConsentArtefact).where(ConsentArtefact.user_id == user_id)
        if consent_id:
            stmt = stmt.where(ConsentArtefact.id == consent_id)
        else:
            stmt = stmt.where(ConsentArtefact.status == "ACTIVE")

        targets = list(session.scalars(stmt).all())
        if not targets:
            latest = ConsentService.get_latest_consent(session, user_id)
            if latest is None:
                raise ConsentRequiredError("No consent artefact found to revoke.")
            return ConsentService.get_status(session, user_id)

        now = datetime.now(UTC).replace(microsecond=0)
        clean_reason = (reason or "Revoked by account holder").strip()[:240]
        for target in targets:
            if target.status != "REVOKED":
                target.status = "REVOKED"
                target.revoked_at = now
                target.revocation_reason = clean_reason
        session.commit()
        return ConsentService.get_status(session, user_id)

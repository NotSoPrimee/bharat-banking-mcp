"""Tamper-evident, SHA-256 hash-chained append-only audit logging service."""

from __future__ import annotations

import hashlib
import json
import threading
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.models.entities import AuditLog
from app.models.schemas import AuditLogDTO
from app.security.sanitizer import redact_sensitive_pii

GENESIS_HASH = "0" * 64
_audit_chain_lock = threading.Lock()


def _canonical_entry_digest(
    *,
    prev_hash: str,
    event_id: str,
    timestamp_iso: str,
    user_id: str,
    actor_type: str,
    client_id: str,
    tool_name: str,
    action: str,
    arguments_json: str,
    consent_id: str | None,
    decision: str,
    denial_reason: str | None,
    records_returned: int,
    injection_detected: bool,
) -> str:
    """Compute deterministic SHA-256 hash linking an audit record to its predecessor."""
    canonical = json.dumps(
        {
            "prev_hash": prev_hash,
            "event_id": event_id,
            "timestamp": timestamp_iso,
            "user_id": user_id,
            "actor_type": actor_type,
            "client_id": client_id,
            "tool_name": tool_name,
            "action": action,
            "arguments_json": arguments_json,
            "consent_id": consent_id,
            "decision": decision,
            "denial_reason": denial_reason,
            "records_returned": records_returned,
            "injection_detected": injection_detected,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _sanitize_arguments(arguments: dict[str, Any] | None) -> str:
    """Redact secrets/PII from tool arguments before persisting to the audit log."""
    if not arguments:
        return "{}"
    safe_map: dict[str, Any] = {}
    sensitive_keys = {"token", "access_token", "password", "secret", "authorization"}
    for key, val in arguments.items():
        if key.lower() in sensitive_keys:
            safe_map[key] = "[REDACTED]"
        elif isinstance(val, str):
            safe_map[key] = redact_sensitive_pii(val)[:200]
        elif isinstance(val, (int, float, bool)) or val is None:
            safe_map[key] = val
        else:
            safe_map[key] = redact_sensitive_pii(str(val))[:200]
    return json.dumps(safe_map, sort_keys=True, separators=(",", ":"))


class AuditService:
    """Service for appending and cryptographically verifying immutable audit logs."""

    @staticmethod
    def record(
        session: Session,
        *,
        user_id: str,
        actor_type: str,
        client_id: str,
        tool_name: str,
        action: str,
        arguments: dict[str, Any] | None = None,
        consent_id: str | None = None,
        decision: str,
        denial_reason: str | None = None,
        records_returned: int = 0,
        injection_detected: bool = False,
        latency_ms: float = 0.0,
    ) -> AuditLog:
        """Append a new hash-chained audit record and commit immediately."""
        with _audit_chain_lock:
            latest = session.scalar(select(AuditLog).order_by(desc(AuditLog.id)).limit(1))
            prev_hash = latest.entry_hash if latest is not None else GENESIS_HASH

            now = datetime.now(UTC).replace(microsecond=0)
            event_id = f"aud_{uuid.uuid4().hex}"
            arguments_json = _sanitize_arguments(arguments)

            entry_hash = _canonical_entry_digest(
                prev_hash=prev_hash,
                event_id=event_id,
                timestamp_iso=now.isoformat(),
                user_id=user_id,
                actor_type=actor_type,
                client_id=client_id,
                tool_name=tool_name,
                action=action,
                arguments_json=arguments_json,
                consent_id=consent_id,
                decision=decision,
                denial_reason=denial_reason,
                records_returned=records_returned,
                injection_detected=injection_detected,
            )

            entry = AuditLog(
                event_id=event_id,
                timestamp=now,
                user_id=user_id,
                actor_type=actor_type,
                client_id=client_id,
                tool_name=tool_name,
                action=action,
                arguments_json=arguments_json,
                consent_id=consent_id,
                decision=decision,
                denial_reason=denial_reason,
                records_returned=records_returned,
                injection_detected=injection_detected,
                latency_ms=round(latency_ms, 2),
                prev_hash=prev_hash,
                entry_hash=entry_hash,
            )
            session.add(entry)
            session.commit()
            session.refresh(entry)
            return entry

    @staticmethod
    def verify_chain(session: Session) -> tuple[bool, int, str | None]:
        """Verify cryptographic hash chain across the entire audit table.

        Returns (is_valid, checked_count, error_message).
        """
        rows = list(session.scalars(select(AuditLog).order_by(AuditLog.id.asc())).all())
        expected_prev = GENESIS_HASH
        for idx, row in enumerate(rows, start=1):
            if row.prev_hash != expected_prev:
                return (
                    False,
                    idx,
                    f"Chain link broken at audit id={row.id}: expected prev_hash={expected_prev}",
                )
            ts = row.timestamp
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=UTC)
            recomputed = _canonical_entry_digest(
                prev_hash=row.prev_hash,
                event_id=row.event_id,
                timestamp_iso=ts.astimezone(UTC).replace(microsecond=0).isoformat(),
                user_id=row.user_id,
                actor_type=row.actor_type,
                client_id=row.client_id,
                tool_name=row.tool_name,
                action=row.action,
                arguments_json=row.arguments_json,
                consent_id=row.consent_id,
                decision=row.decision,
                denial_reason=row.denial_reason,
                records_returned=row.records_returned,
                injection_detected=row.injection_detected,
            )
            if recomputed != row.entry_hash:
                return (
                    False,
                    idx,
                    f"Entry hash mismatch at audit id={row.id}",
                )
            expected_prev = row.entry_hash
        return True, len(rows), None

    @staticmethod
    def list_for_user(
        session: Session,
        user_id: str,
        *,
        limit: int = 100,
        decision: str | None = None,
    ) -> list[AuditLogDTO]:
        """Return recent audit events scoped strictly to `user_id`."""
        stmt = select(AuditLog).where(AuditLog.user_id == user_id)
        if decision:
            stmt = stmt.where(AuditLog.decision == decision.upper())
        stmt = stmt.order_by(desc(AuditLog.id)).limit(min(limit, 500))
        rows = session.scalars(stmt).all()
        result: list[AuditLogDTO] = []
        for row in rows:
            try:
                parsed_args = json.loads(row.arguments_json)
            except Exception:
                parsed_args = {}
            result.append(
                AuditLogDTO(
                    id=row.id,
                    event_id=row.event_id,
                    timestamp=row.timestamp,
                    user_id=row.user_id,
                    actor_type=row.actor_type,
                    client_id=row.client_id,
                    tool_name=row.tool_name,
                    action=row.action,
                    arguments=parsed_args,
                    consent_id=row.consent_id,
                    decision=row.decision,
                    denial_reason=row.denial_reason,
                    records_returned=row.records_returned,
                    injection_detected=row.injection_detected,
                    latency_ms=row.latency_ms,
                    prev_hash=row.prev_hash,
                    entry_hash=row.entry_hash,
                )
            )
        return result

"""SQLAlchemy 2.0 ORM entities for Bharat Banking MCP."""

from __future__ import annotations

from datetime import UTC, date, datetime
from decimal import Decimal

from sqlalchemy import (
    Boolean,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base


def utc_now() -> datetime:
    """Return timezone-aware UTC datetime."""
    return datetime.now(UTC)


class User(Base):
    """Authenticated platform user owning financial accounts and consents."""

    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(160), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(40), default="account_holder", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )

    accounts: Mapped[list[BankAccount]] = relationship(
        "BankAccount", back_populates="user", lazy="selectin"
    )
    consents: Mapped[list[ConsentArtefact]] = relationship(
        "ConsentArtefact", back_populates="user", lazy="selectin"
    )


class BankAccount(Base):
    """Read-only bank deposit account metadata with encrypted full identifier."""

    __tablename__ = "bank_accounts"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="RESTRICT"), index=True, nullable=False
    )
    provider_type: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    fip_id: Mapped[str] = mapped_column(String(64), nullable=False)
    bank_name: Mapped[str] = mapped_column(String(120), nullable=False)
    account_type: Mapped[str] = mapped_column(String(32), nullable=False)
    masked_account_number: Mapped[str] = mapped_column(String(32), nullable=False)
    encrypted_account_number: Mapped[str] = mapped_column(Text, nullable=False)
    ifsc_code: Mapped[str] = mapped_column(String(16), nullable=False)
    branch_name: Mapped[str] = mapped_column(String(160), nullable=False)
    holder_name: Mapped[str] = mapped_column(String(160), nullable=False)
    currency: Mapped[str] = mapped_column(String(8), default="INR", nullable=False)
    current_balance: Mapped[Decimal] = mapped_column(Numeric(14, 2), nullable=False)
    available_balance: Mapped[Decimal] = mapped_column(Numeric(14, 2), nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="ACTIVE", nullable=False)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    linked_acc_ref: Mapped[str] = mapped_column(String(96), nullable=False)
    data_freshness_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )

    user: Mapped[User] = relationship("User", back_populates="accounts")
    transactions: Mapped[list[Transaction]] = relationship(
        "Transaction", back_populates="account", lazy="noload"
    )


class Transaction(Base):
    """Immutable financial transaction record."""

    __tablename__ = "transactions"
    __table_args__ = (
        Index("ix_transactions_user_date", "user_id", "value_date"),
        Index("ix_transactions_account_date", "account_id", "value_date"),
        Index("ix_transactions_user_category", "user_id", "category"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    account_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("bank_accounts.id", ondelete="RESTRICT"), index=True, nullable=False
    )
    user_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="RESTRICT"), index=True, nullable=False
    )
    txn_timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), index=True, nullable=False
    )
    value_date: Mapped[date] = mapped_column(Date, index=True, nullable=False)
    txn_type: Mapped[str] = mapped_column(String(16), nullable=False)  # DEBIT | CREDIT
    channel: Mapped[str] = mapped_column(String(24), nullable=False)  # UPI | NEFT | IMPS | NACH ...
    amount: Mapped[Decimal] = mapped_column(Numeric(14, 2), nullable=False)
    balance_after: Mapped[Decimal] = mapped_column(Numeric(14, 2), nullable=False)
    currency: Mapped[str] = mapped_column(String(8), default="INR", nullable=False)
    merchant_name: Mapped[str] = mapped_column(String(160), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    subcategory: Mapped[str] = mapped_column(String(64), nullable=False)
    upi_vpa: Mapped[str | None] = mapped_column(String(120), nullable=True)
    reference_id: Mapped[str] = mapped_column(String(64), nullable=False)
    narration: Mapped[str] = mapped_column(String(500), nullable=False)
    is_recurring: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    provider_type: Mapped[str] = mapped_column(String(32), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )

    account: Mapped[BankAccount] = relationship("BankAccount", back_populates="transactions")


class Statement(Base):
    """Monthly reconciled statement summary for a bank account."""

    __tablename__ = "statements"
    __table_args__ = (Index("ix_statements_account_month", "account_id", "month_label"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    account_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("bank_accounts.id", ondelete="RESTRICT"), index=True, nullable=False
    )
    user_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="RESTRICT"), index=True, nullable=False
    )
    month_label: Mapped[str] = mapped_column(String(16), nullable=False)  # YYYY-MM
    period_start: Mapped[date] = mapped_column(Date, nullable=False)
    period_end: Mapped[date] = mapped_column(Date, nullable=False)
    opening_balance: Mapped[Decimal] = mapped_column(Numeric(14, 2), nullable=False)
    closing_balance: Mapped[Decimal] = mapped_column(Numeric(14, 2), nullable=False)
    total_credits: Mapped[Decimal] = mapped_column(Numeric(14, 2), nullable=False)
    total_debits: Mapped[Decimal] = mapped_column(Numeric(14, 2), nullable=False)
    transaction_count: Mapped[int] = mapped_column(Integer, nullable=False)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class ConsentArtefact(Base):
    """Cryptographically signed, RBI AA-aligned user consent artefact governing AI data access."""

    __tablename__ = "consent_artefacts"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="RESTRICT"), index=True, nullable=False
    )
    provider_type: Mapped[str] = mapped_column(String(32), nullable=False)
    aa_handle: Mapped[str] = mapped_column(String(120), nullable=False)
    status: Mapped[str] = mapped_column(String(24), index=True, nullable=False)
    purpose_code: Mapped[str] = mapped_column(String(16), default="103", nullable=False)
    purpose_text: Mapped[str] = mapped_column(String(255), nullable=False)
    scopes_json: Mapped[str] = mapped_column(Text, nullable=False)
    allowed_account_ids_json: Mapped[str] = mapped_column(Text, nullable=False)
    data_range_from: Mapped[date] = mapped_column(Date, nullable=False)
    data_range_to: Mapped[date] = mapped_column(Date, nullable=False)
    frequency_limit_per_hour: Mapped[int] = mapped_column(Integer, default=120, nullable=False)
    granted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revocation_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    digital_signature: Mapped[str] = mapped_column(String(255), nullable=False)

    user: Mapped[User] = relationship("User", back_populates="consents")


class AuditLog(Base):
    """Append-only, SHA-256 hash-chained audit trail of every MCP and consent event."""

    __tablename__ = "audit_logs"
    __table_args__ = (Index("ix_audit_logs_user_ts", "user_id", "timestamp"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, index=True, nullable=False
    )
    user_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    actor_type: Mapped[str] = mapped_column(String(32), nullable=False)
    client_id: Mapped[str] = mapped_column(String(96), nullable=False)
    tool_name: Mapped[str] = mapped_column(String(96), index=True, nullable=False)
    action: Mapped[str] = mapped_column(String(96), nullable=False)
    arguments_json: Mapped[str] = mapped_column(Text, nullable=False)
    consent_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    decision: Mapped[str] = mapped_column(String(16), nullable=False)  # ALLOWED | DENIED
    denial_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    records_returned: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    injection_detected: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)

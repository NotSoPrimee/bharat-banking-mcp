"""Abstract read-only BankingDataProvider interface.

ARCHITECTURAL INVARIANT:
This interface defines exclusively read operations. No method for fund transfers,
payment initiation, beneficiary creation, standing instruction changes, or account
mutation may ever be added to this protocol.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import date
from typing import Protocol, runtime_checkable

from sqlalchemy.orm import Session

from app.consent.service import VerifiedConsent
from app.models.entities import BankAccount, Statement, Transaction


@runtime_checkable
class ReadOnlyProviderProtocol(Protocol):
    """Runtime-checkable protocol verifying absence of write capabilities."""

    provider_name: str
    is_synthetic: bool


class BankingDataProvider(ABC):
    """Provider-independent read-only interface for financial data retrieval."""

    provider_name: str = "abstract"
    is_synthetic: bool = True

    @abstractmethod
    def list_accounts(
        self,
        session: Session,
        *,
        user_id: str,
        consent: VerifiedConsent,
    ) -> list[BankAccount]:
        """List bank accounts owned by `user_id` and permitted by `consent`."""

    @abstractmethod
    def get_account_details(
        self,
        session: Session,
        *,
        user_id: str,
        account_id: str,
        consent: VerifiedConsent,
    ) -> BankAccount:
        """Fetch single account details if owned by `user_id` and covered by `consent`."""

    @abstractmethod
    def get_account_balance(
        self,
        session: Session,
        *,
        user_id: str,
        account_id: str,
        consent: VerifiedConsent,
    ) -> BankAccount:
        """Fetch latest account balance snapshot."""

    @abstractmethod
    def get_transactions(
        self,
        session: Session,
        *,
        user_id: str,
        consent: VerifiedConsent,
        account_id: str | None = None,
        start_date: date | None = None,
        end_date: date | None = None,
        limit: int | None = None,
    ) -> list[Transaction]:
        """Fetch chronological transactions clamped to `consent`'s account & date bounds."""

    @abstractmethod
    def search_transactions(
        self,
        session: Session,
        *,
        user_id: str,
        consent: VerifiedConsent,
        query: str,
        start_date: date | None = None,
        end_date: date | None = None,
        account_id: str | None = None,
        limit: int = 50,
    ) -> list[Transaction]:
        """Parameterized case-insensitive search over merchant, category, channel, and narration."""

    @abstractmethod
    def get_statements(
        self,
        session: Session,
        *,
        user_id: str,
        account_id: str,
        consent: VerifiedConsent,
    ) -> list[Statement]:
        """Fetch reconciled monthly account statements."""

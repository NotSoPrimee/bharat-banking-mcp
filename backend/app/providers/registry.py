"""Provider registry resolving active read-only banking data adapters."""

from __future__ import annotations

from app.core.config import get_settings
from app.providers.base import BankingDataProvider
from app.providers.synthetic import SyntheticBankingProvider


def get_banking_provider(provider_type: str | None = None) -> BankingDataProvider:
    """Resolve the requested read-only BankingDataProvider implementation."""
    key = (provider_type or get_settings().default_banking_provider).strip().upper()
    if key in ("AA_SANDBOX", "ACCOUNT_AGGREGATOR", "AA"):
        from app.providers.account_aggregator import AccountAggregatorSandboxProvider

        return AccountAggregatorSandboxProvider()
    return SyntheticBankingProvider()

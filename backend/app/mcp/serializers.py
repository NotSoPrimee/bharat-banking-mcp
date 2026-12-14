"""Minimized, PII-redacted, prompt-injection-sanitized serializers for LLM output."""

from __future__ import annotations

from typing import Any

from app.models.entities import BankAccount, Transaction
from app.models.schemas import (
    SANDBOX_LABEL,
    SYNTHETIC_LABEL,
    UNTRUSTED_FRAMING_NOTICE,
    AccountBalanceDTO,
    AccountDetailsDTO,
    AccountSummaryDTO,
    TransactionDTO,
)
from app.security.sanitizer import mask_ifsc, mask_upi_vpa, sanitize_untrusted_text


def _data_label(is_synthetic: bool) -> str:
    return SYNTHETIC_LABEL if is_synthetic else SANDBOX_LABEL


def serialize_account_summary(account: BankAccount) -> dict[str, Any]:
    """Project BankAccount to minimized summary without encrypted fields or internal user IDs."""
    dto = AccountSummaryDTO(
        account_id=account.id,
        bank_name=sanitize_untrusted_text(account.bank_name, max_length=120).text,
        account_type=account.account_type,
        masked_account_number=account.masked_account_number,
        currency=account.currency,
        current_balance=float(account.current_balance),
        status=account.status,
        provider_type=account.provider_type,
        is_synthetic=account.is_synthetic,
        data_label=_data_label(account.is_synthetic),
        data_freshness_at=account.data_freshness_at,
    )
    return dto.model_dump(mode="json")


def serialize_account_details(account: BankAccount) -> dict[str, Any]:
    """Project BankAccount details with masked account number and partially masked IFSC."""
    dto = AccountDetailsDTO(
        account_id=account.id,
        bank_name=sanitize_untrusted_text(account.bank_name, max_length=120).text,
        account_type=account.account_type,
        masked_account_number=account.masked_account_number,
        currency=account.currency,
        current_balance=float(account.current_balance),
        available_balance=float(account.available_balance),
        status=account.status,
        provider_type=account.provider_type,
        is_synthetic=account.is_synthetic,
        data_label=_data_label(account.is_synthetic),
        data_freshness_at=account.data_freshness_at,
        ifsc_masked=mask_ifsc(account.ifsc_code),
        branch_name=sanitize_untrusted_text(account.branch_name, max_length=140).text,
        holder_name=sanitize_untrusted_text(account.holder_name, max_length=120).text,
        linked_acc_ref=account.linked_acc_ref,
    )
    return dto.model_dump(mode="json")


def serialize_account_balance(account: BankAccount) -> dict[str, Any]:
    """Project minimized balance snapshot."""
    dto = AccountBalanceDTO(
        account_id=account.id,
        bank_name=sanitize_untrusted_text(account.bank_name, max_length=120).text,
        masked_account_number=account.masked_account_number,
        currency=account.currency,
        current_balance=float(account.current_balance),
        available_balance=float(account.available_balance),
        as_of=account.data_freshness_at,
        is_synthetic=account.is_synthetic,
        data_label=_data_label(account.is_synthetic),
    )
    return dto.model_dump(mode="json")


def serialize_transaction(txn: Transaction) -> tuple[dict[str, Any], bool]:
    """Sanitize narration & merchant name, redact PII, and return (json_dict, injection_detected)."""
    merch_res = sanitize_untrusted_text(txn.merchant_name, max_length=140)
    narr_res = sanitize_untrusted_text(txn.narration, max_length=240)
    inj = merch_res.injection_detected or narr_res.injection_detected

    dto = TransactionDTO(
        transaction_id=txn.id,
        account_id=txn.account_id,
        timestamp=txn.txn_timestamp,
        value_date=txn.value_date,
        type=txn.txn_type,  # type: ignore[arg-type]
        channel=txn.channel,
        amount=float(txn.amount),
        balance_after=float(txn.balance_after),
        currency=txn.currency,
        merchant_name=merch_res.text,
        category=txn.category,
        subcategory=txn.subcategory,
        upi_vpa_masked=mask_upi_vpa(txn.upi_vpa),
        reference_id=txn.reference_id,
        narration=narr_res.text,
        is_recurring=txn.is_recurring,
        is_synthetic=txn.is_synthetic,
        security_sanitized=(inj or merch_res.redacted_pii or narr_res.redacted_pii),
    )
    return dto.model_dump(mode="json"), inj


def wrap_untrusted_financial_payload(
    payload: dict[str, Any],
    *,
    is_synthetic: bool = True,
) -> dict[str, Any]:
    """Attach data-classification and untrusted-counterparty framing metadata for LLM safety."""
    return {
        "meta": {
            "read_only": True,
            "data_classification": _data_label(is_synthetic),
            "security_framing": UNTRUSTED_FRAMING_NOTICE,
        },
        "data": payload,
    }

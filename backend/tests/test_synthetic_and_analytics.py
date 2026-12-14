"""Phase 2 verification tests: synthetic Indian banking environment & deterministic analytics."""

from __future__ import annotations

from decimal import Decimal

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.analytics.engine import (
    analyse_monthly_spending,
    categorise_transactions_batch,
    compare_monthly_spending,
    detect_recurring_payments,
    detect_unusual_transactions,
    generate_cashflow_report,
)
from app.consent.service import ConsentService
from app.models.entities import BankAccount, Statement, Transaction
from app.providers.synthetic import DEMO_PRIMARY_USER_ID, SyntheticBankingProvider
from app.security.crypto import FieldEncryptor


def test_synthetic_dataset_exceeds_1000_transactions_and_encrypts_at_rest(
    db_session: Session,
) -> None:
    total_txns = db_session.scalar(select(func.count(Transaction.id))) or 0
    aarav_txns = (
        db_session.scalar(
            select(func.count(Transaction.id)).where(Transaction.user_id == DEMO_PRIMARY_USER_ID)
        )
        or 0
    )
    assert total_txns >= 1100
    assert aarav_txns >= 1000

    # Verify every synthetic account masks display numbers and encrypts raw account numbers
    encryptor = FieldEncryptor()
    accounts = list(db_session.scalars(select(BankAccount)).all())
    assert len(accounts) == 4
    for acc in accounts:
        assert acc.is_synthetic is True
        assert acc.masked_account_number.startswith("XXXX-XXXX-")
        assert acc.encrypted_account_number != acc.masked_account_number
        decrypted = encryptor.decrypt(acc.encrypted_account_number)
        assert decrypted.endswith(acc.masked_account_number[-4:])
        assert len(decrypted) >= 12


def test_statements_and_balances_reconcile_to_the_paisa(db_session: Session) -> None:
    statements = list(
        db_session.scalars(
            select(Statement)
            .where(Statement.account_id == "acc_syn_hdfc_001")
            .order_by(Statement.month_label.asc())
        ).all()
    )
    assert len(statements) >= 12
    for stmt in statements:
        expected_close = (stmt.opening_balance + stmt.total_credits - stmt.total_debits).quantize(
            Decimal("0.01")
        )
        assert stmt.closing_balance == expected_close

    latest_stmt = statements[-1]
    hdfc = db_session.get(BankAccount, "acc_syn_hdfc_001")
    assert hdfc is not None
    assert hdfc.current_balance == latest_stmt.closing_balance


def test_analytics_engine_calculations(db_session: Session) -> None:
    provider = SyntheticBankingProvider()
    consent = ConsentService.enforce(
        db_session, user_id=DEMO_PRIMARY_USER_ID, required_scope="analytics:read"
    )
    txns = provider.get_transactions(db_session, user_id=DEMO_PRIMARY_USER_ID, consent=consent)
    assert len(txns) >= 1000

    monthly = analyse_monthly_spending(txns)
    assert monthly["currency"] == "INR"
    assert len(monthly["categories"]) >= 5

    recurring = detect_recurring_payments(txns)
    sub_names = {s["merchant_name"] for s in recurring["subscriptions"]}
    assert "Netflix India" in sub_names
    assert "Spotify India" in sub_names
    assert recurring["monthly_subscription_total"] > 1000.0
    assert len(recurring["recurring_income"]) >= 1

    anomalies = detect_unusual_transactions(txns)
    assert anomalies["flagged_count"] >= 3
    flagged_merchants = {a["merchant_name"] for a in anomalies["unusual_transactions"]}
    assert "Imagine Apple Authorised Reseller" in flagged_merchants

    cashflow = generate_cashflow_report(
        txns,
        period_label="365d",
        start_date=consent.data_range_from,
        end_date=consent.data_range_to,
    )
    assert cashflow["total_income"] > 1_500_000.0
    assert len(cashflow["monthly_cashflow"]) >= 12

    comparison = compare_monthly_spending(txns)
    assert len(comparison["category_comparisons"]) >= 5

    categorised = categorise_transactions_batch(txns, limit=60)
    assert categorised["classified_count"] == 60

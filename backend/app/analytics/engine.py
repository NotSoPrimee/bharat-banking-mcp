"""Deterministic Indian financial analytics engine.

All monetary calculations use `Decimal` internally before rounding to 2 decimal places
for JSON serialization—never delegating arithmetic to an LLM.
"""

from __future__ import annotations

import math
import re
import statistics
from collections import defaultdict
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from typing import Any

from app.core.exceptions import InputValidationError
from app.models.entities import Transaction
from app.security.sanitizer import mask_upi_vpa, sanitize_untrusted_text

# Deterministic Indian merchant & narration classification rules
_CATEGORY_TAXONOMY_RULES: tuple[tuple[str, str, float, re.Pattern[str]], ...] = (
    (
        "Income & Salary",
        "Monthly Salary",
        0.98,
        re.compile(r"(?i)\b(?:salary|payroll|stipend|bharattech|kochi digital)\b"),
    ),
    (
        "Income & Salary",
        "Savings Bank Interest",
        0.97,
        re.compile(r"(?i)\b(?:quarterly\s+(?:sb\s+)?interest|interest\s+credit|dividend)\b"),
    ),
    (
        "Investments & Wealth",
        "Mutual Fund SIP",
        0.96,
        re.compile(r"(?i)\b(?:zerodha|groww|ppfas|kuvera|mutual\s+fund|sip|nps|ppf)\b"),
    ),
    (
        "Housing & Rent",
        "Residential Rent & Maintenance",
        0.95,
        re.compile(r"(?i)\b(?:house\s+rent|flat\s+rent|nobrokerhood|mygate|maintenance)\b"),
    ),
    (
        "Food & Dining",
        "Food Delivery & Restaurants",
        0.94,
        re.compile(
            r"(?i)\b(?:swiggy|zomato|third\s+wave|starbucks|rameshwaram|mtr\s*1924|cafe|restaurant)\b"
        ),
    ),
    (
        "Groceries & Quick Commerce",
        "Supermarket & Instant Groceries",
        0.94,
        re.compile(r"(?i)\b(?:blinkit|zepto|bigbasket|dmart|instamart|supermart|grocery)\b"),
    ),
    (
        "Subscriptions & Digital",
        "Digital & OTT Subscriptions",
        0.95,
        re.compile(r"(?i)\b(?:netflix|spotify|youtube\s+premium|icloud|hotstar|prime\s+video)\b"),
    ),
    (
        "Utilities & Bills",
        "Electricity, Broadband & Telecom",
        0.94,
        re.compile(r"(?i)\b(?:bescom|jiofiber|airtel|bwssb|bbps|electricity|broadband|postpaid)\b"),
    ),
    (
        "Transport & Mobility",
        "Ride Hailing, Metro & Fuel",
        0.93,
        re.compile(
            r"(?i)\b(?:uber|ola|namma\s+yatri|namma\s+metro|bmrcl|indianoil|iocl|hpcl|fastag)\b"
        ),
    ),
    (
        "Healthcare & Wellness",
        "Pharmacy, Diagnostics & Fitness",
        0.92,
        re.compile(r"(?i)\b(?:apollo\s+pharmacy|1mg|cult\.?fit|hospital|clinic|pharmeasy)\b"),
    ),
    (
        "Travel & Hospitality",
        "Flights, Rail & Hotels",
        0.93,
        re.compile(
            r"(?i)\b(?:irctc|indigo|air\s+india|makemytrip|taj\s+west\s+end|taj\s+hotels)\b"
        ),
    ),
    (
        "Shopping & Retail",
        "E-Commerce, Electronics & Retail",
        0.90,
        re.compile(r"(?i)\b(?:amazon|flipkart|myntra|decathlon|croma|imagine\s+apple|tanishq)\b"),
    ),
    (
        "Transfers & Self",
        "Internal Account Transfer",
        0.95,
        re.compile(r"(?i)\b(?:self\s+transfer|internal\s+transfer|sbi\s+reserve|from\s+icici)\b"),
    ),
)

_SUBSCRIPTION_KEYWORDS = re.compile(
    r"(?i)\b(?:netflix|spotify|youtube|icloud|jiofiber|airtel|cult\.?fit|hotstar|autopay)\b"
)


def _d2f(value: Decimal) -> float:
    return float(value.quantize(Decimal("0.01")))


def parse_date_range_spec(spec: str, *, anchor: date | None = None) -> tuple[date, date]:
    """Parse preset ('7d', '30d', '90d', '180d', '365d', 'this_month', 'last_month')
    or explicit range 'YYYY-MM-DD..YYYY-MM-DD' into (start_date, end_date).
    """
    today = anchor or datetime.now(UTC).date()
    cleaned = spec.strip().lower()

    preset_days = {
        "7d": 7,
        "30d": 30,
        "90d": 90,
        "180d": 180,
        "365d": 365,
    }
    if cleaned in preset_days:
        days = preset_days[cleaned]
        return today - timedelta(days=days), today

    if cleaned == "this_month":
        return date(today.year, today.month, 1), today

    if cleaned == "last_month":
        first_this = date(today.year, today.month, 1)
        last_prev = first_this - timedelta(days=1)
        return date(last_prev.year, last_prev.month, 1), last_prev

    if ".." in cleaned:
        parts = cleaned.split("..", 1)
        try:
            start_d = date.fromisoformat(parts[0].strip())
            end_d = date.fromisoformat(parts[1].strip())
        except ValueError as exc:
            raise InputValidationError(
                "Invalid date_range format. Expected '30d', '90d', or 'YYYY-MM-DD..YYYY-MM-DD'."
            ) from exc
        if end_d < start_d:
            raise InputValidationError("date_range end date must not precede start date.")
        if (end_d - start_d).days > 730:
            raise InputValidationError("date_range cannot exceed 730 days.")
        return start_d, end_d

    raise InputValidationError(
        f"Unsupported period/date_range '{spec}'. Use '7d', '30d', '90d', '180d', '365d', "
        f"'this_month', 'last_month', or 'YYYY-MM-DD..YYYY-MM-DD'."
    )


def classify_transaction(txn: Transaction) -> tuple[str, str, float, bool]:
    """Classify a transaction deterministically using sanitized merchant & narration text.

    Returns (category, subcategory, confidence, injection_detected).
    """
    m_san = sanitize_untrusted_text(txn.merchant_name, max_length=160)
    n_san = sanitize_untrusted_text(txn.narration, max_length=280)
    combined = f"{m_san.text} {n_san.text}"
    inj = m_san.injection_detected or n_san.injection_detected

    for cat, subcat, conf, pattern in _CATEGORY_TAXONOMY_RULES:
        if pattern.search(combined):
            return cat, subcat, conf, inj

    if txn.category and txn.category != "Uncategorized":
        return txn.category, txn.subcategory or "General", 0.85, inj

    fallback = "External Credits" if txn.txn_type == "CREDIT" else "General Expenses"
    return "Miscellaneous", fallback, 0.60, inj


def _is_external_spend(txn: Transaction) -> bool:
    """Exclude inter-account self-transfers when computing true household consumption spend."""
    return txn.txn_type == "DEBIT" and txn.category != "Transfers & Self"


def _is_external_income(txn: Transaction) -> bool:
    """Exclude inter-account self-transfers when computing true household income."""
    return txn.txn_type == "CREDIT" and txn.category != "Transfers & Self"


def build_transaction_summary(
    transactions: list[Transaction],
    *,
    account_id: str,
    period: str,
    start_date: date,
    end_date: date,
) -> dict[str, Any]:
    """Aggregate inflow, outflow, net cashflow, channel distribution, and top categories."""
    total_credits = Decimal("0.00")
    total_debits = Decimal("0.00")
    external_income = Decimal("0.00")
    external_spend = Decimal("0.00")
    by_category: dict[str, Decimal] = defaultdict(lambda: Decimal("0.00"))
    by_channel: dict[str, int] = defaultdict(int)
    injection_flagged = False

    largest_debit: tuple[Decimal, str, date] | None = None

    for txn in transactions:
        by_channel[txn.channel] += 1
        m_san = sanitize_untrusted_text(txn.merchant_name, max_length=120)
        n_san = sanitize_untrusted_text(txn.narration, max_length=200)
        if m_san.injection_detected or n_san.injection_detected:
            injection_flagged = True

        if txn.txn_type == "CREDIT":
            total_credits += txn.amount
            if _is_external_income(txn):
                external_income += txn.amount
        else:
            total_debits += txn.amount
            if _is_external_spend(txn):
                external_spend += txn.amount
                by_category[txn.category] += txn.amount
                if largest_debit is None or txn.amount > largest_debit[0]:
                    largest_debit = (txn.amount, m_san.text, txn.value_date)

    sorted_cats = sorted(by_category.items(), key=lambda kv: kv[1], reverse=True)
    top_categories = [
        {
            "category": cat,
            "amount": _d2f(amt),
            "share_pct": round(float(amt / external_spend * 100), 2) if external_spend > 0 else 0.0,
        }
        for cat, amt in sorted_cats[:6]
    ]

    return {
        "account_id": account_id,
        "period": period,
        "start_date": start_date.isoformat(),
        "end_date": end_date.isoformat(),
        "transaction_count": len(transactions),
        "total_credits": _d2f(total_credits),
        "total_debits": _d2f(total_debits),
        "net_flow": _d2f(total_credits - total_debits),
        "external_income_ex_transfers": _d2f(external_income),
        "external_spending_ex_transfers": _d2f(external_spend),
        "top_spending_categories": top_categories,
        "channel_breakdown": dict(sorted(by_channel.items())),
        "largest_expense": (
            {
                "amount": _d2f(largest_debit[0]),
                "merchant_name": largest_debit[1],
                "date": largest_debit[2].isoformat(),
            }
            if largest_debit
            else None
        ),
        "injection_sanitized": injection_flagged,
    }


def analyse_monthly_spending(
    transactions: list[Transaction],
    *,
    target_month: str | None = None,
) -> dict[str, Any]:
    """Compute detailed category & merchant spending breakdown for a target YYYY-MM month."""
    available_months = sorted({t.value_date.strftime("%Y-%m") for t in transactions})
    if not available_months:
        month = target_month or datetime.now(UTC).strftime("%Y-%m")
        return {
            "month": month,
            "currency": "INR",
            "total_spending": 0.0,
            "total_income": 0.0,
            "net_savings": 0.0,
            "savings_rate_pct": 0.0,
            "transaction_count": 0,
            "categories": [],
            "top_merchants": [],
            "injection_sanitized": False,
        }

    # Prefer the most recent complete or active month with spending
    month = target_month if target_month is not None else available_months[-1]
    month_txns = [t for t in transactions if t.value_date.strftime("%Y-%m") == month]

    spend_total = Decimal("0.00")
    income_total = Decimal("0.00")
    investment_total = Decimal("0.00")
    cat_totals: dict[str, Decimal] = defaultdict(lambda: Decimal("0.00"))
    cat_counts: dict[str, int] = defaultdict(int)
    merchant_totals: dict[str, Decimal] = defaultdict(lambda: Decimal("0.00"))
    injection_flagged = False

    for txn in month_txns:
        m_san = sanitize_untrusted_text(txn.merchant_name, max_length=120)
        if m_san.injection_detected:
            injection_flagged = True
        if _is_external_income(txn):
            income_total += txn.amount
        elif _is_external_spend(txn):
            spend_total += txn.amount
            cat_totals[txn.category] += txn.amount
            cat_counts[txn.category] += 1
            merchant_totals[m_san.text] += txn.amount
            if txn.category == "Investments & Wealth":
                investment_total += txn.amount

    consumption_ex_investments = spend_total - investment_total
    net_savings = income_total - consumption_ex_investments
    savings_rate = round(float(net_savings / income_total * 100), 2) if income_total > 0 else 0.0

    categories = [
        {
            "category": cat,
            "amount": _d2f(amt),
            "transaction_count": cat_counts[cat],
            "share_pct": round(float(amt / spend_total * 100), 2) if spend_total > 0 else 0.0,
        }
        for cat, amt in sorted(cat_totals.items(), key=lambda kv: kv[1], reverse=True)
    ]

    top_merchants = [
        {"merchant_name": merch, "amount": _d2f(amt)}
        for merch, amt in sorted(merchant_totals.items(), key=lambda kv: kv[1], reverse=True)[:8]
    ]

    return {
        "month": month,
        "currency": "INR",
        "total_outflow_including_sips": _d2f(spend_total),
        "consumption_spending": _d2f(consumption_ex_investments),
        "investments_and_sips": _d2f(investment_total),
        "total_income": _d2f(income_total),
        "net_savings": _d2f(net_savings),
        "savings_rate_pct": savings_rate,
        "highest_spending_category": categories[0]["category"] if categories else None,
        "transaction_count": len(month_txns),
        "categories": categories,
        "top_merchants": top_merchants,
        "injection_sanitized": injection_flagged,
    }


def categorise_transactions_batch(
    transactions: list[Transaction],
    *,
    limit: int = 100,
) -> dict[str, Any]:
    """Run deterministic Indian merchant taxonomy classification across transactions."""
    capped = transactions[: min(limit, 200)]
    summary_by_cat: dict[str, dict[str, Any]] = {}
    items: list[dict[str, Any]] = []
    injection_flagged = False

    for txn in capped:
        cat, subcat, conf, inj = classify_transaction(txn)
        m_san = sanitize_untrusted_text(txn.merchant_name, max_length=120)
        if inj or m_san.injection_detected:
            injection_flagged = True

        bucket = summary_by_cat.setdefault(
            cat, {"category": cat, "count": 0, "total_amount": Decimal("0.00")}
        )
        bucket["count"] += 1
        bucket["total_amount"] += txn.amount

        items.append(
            {
                "transaction_id": txn.id,
                "date": txn.value_date.isoformat(),
                "type": txn.txn_type,
                "channel": txn.channel,
                "amount": _d2f(txn.amount),
                "merchant_name": m_san.text,
                "assigned_category": cat,
                "assigned_subcategory": subcat,
                "confidence": conf,
            }
        )

    grouped = sorted(
        (
            {
                "category": b["category"],
                "count": b["count"],
                "total_amount": _d2f(b["total_amount"]),
            }
            for b in summary_by_cat.values()
        ),
        key=lambda x: x["total_amount"],
        reverse=True,
    )

    return {
        "classified_count": len(items),
        "category_totals": grouped,
        "transactions": items,
        "injection_sanitized": injection_flagged,
    }


def detect_recurring_payments(transactions: list[Transaction]) -> dict[str, Any]:
    """Detect recurring subscriptions, fixed commitments (rent/SIPs/bills), and recurring income."""
    by_merchant: dict[tuple[str, str], list[Transaction]] = defaultdict(list)
    injection_flagged = False

    for txn in transactions:
        if txn.category == "Transfers & Self":
            continue
        m_san = sanitize_untrusted_text(txn.merchant_name, max_length=120)
        if m_san.injection_detected:
            injection_flagged = True
        by_merchant[(m_san.text, txn.txn_type)].append(txn)

    subscriptions: list[dict[str, Any]] = []
    fixed_commitments: list[dict[str, Any]] = []
    recurring_income: list[dict[str, Any]] = []

    for (merchant, txn_type), group in by_merchant.items():
        if len(group) < 3:
            continue
        ordered = sorted(group, key=lambda t: t.value_date)

        # Deduplicate same-day charges when measuring cadence
        unique_dates = sorted({t.value_date for t in ordered})
        if len(unique_dates) < 3:
            continue

        gaps = [(unique_dates[i] - unique_dates[i - 1]).days for i in range(1, len(unique_dates))]
        median_gap = statistics.median(gaps)

        cadence: str | None = None
        expected_step = 0
        if 25 <= median_gap <= 35:
            cadence = "MONTHLY"
            expected_step = 30
        elif 82 <= median_gap <= 98:
            cadence = "QUARTERLY"
            expected_step = 91
        elif 6 <= median_gap <= 8 and len(unique_dates) >= 6:
            cadence = "WEEKLY"
            expected_step = 7

        if cadence is None:
            continue

        # Ensure inter-payment gaps are genuinely regular rather than frequent random dining
        gap_stdev = statistics.pstdev(gaps) if len(gaps) > 1 else 0.0
        if gap_stdev > max(6.0, median_gap * 0.22):
            continue

        amounts = [float(t.amount) for t in ordered]
        mean_amt = statistics.mean(amounts)
        amt_cv = (statistics.pstdev(amounts) / mean_amt) if mean_amt > 0 else 1.0
        if amt_cv > 0.35:
            continue

        latest = ordered[-1]
        next_expected = latest.value_date + timedelta(days=expected_step)
        record = {
            "merchant_name": merchant,
            "category": latest.category,
            "subcategory": latest.subcategory,
            "channel": latest.channel,
            "cadence": cadence,
            "occurrences": len(ordered),
            "average_amount": round(mean_amt, 2),
            "latest_amount": _d2f(latest.amount),
            "last_date": latest.value_date.isoformat(),
            "next_expected_date": next_expected.isoformat(),
            "upi_vpa_masked": mask_upi_vpa(latest.upi_vpa),
        }

        if txn_type == "CREDIT":
            recurring_income.append(record)
        elif latest.category == "Subscriptions & Digital" or _SUBSCRIPTION_KEYWORDS.search(
            merchant
        ):
            subscriptions.append(record)
        else:
            fixed_commitments.append(record)

    subscriptions.sort(key=lambda r: r["average_amount"], reverse=True)
    fixed_commitments.sort(key=lambda r: r["average_amount"], reverse=True)
    recurring_income.sort(key=lambda r: r["average_amount"], reverse=True)

    monthly_sub_burn = round(
        sum(r["average_amount"] for r in subscriptions if r["cadence"] == "MONTHLY"),
        2,
    )
    monthly_commitment_total = round(
        sum(r["average_amount"] for r in fixed_commitments if r["cadence"] == "MONTHLY"),
        2,
    )

    return {
        "monthly_subscription_total": monthly_sub_burn,
        "annualized_subscription_projection": round(monthly_sub_burn * 12, 2),
        "monthly_fixed_commitments_total": monthly_commitment_total,
        "subscriptions": subscriptions,
        "fixed_commitments": fixed_commitments,
        "recurring_income": recurring_income,
        "injection_sanitized": injection_flagged,
    }


def detect_unusual_transactions(
    transactions: list[Transaction],
    *,
    z_score_threshold: float = 2.5,
) -> dict[str, Any]:
    """Flag statistical spending outliers, odd-hour high-value debits, and suspicious remarks."""
    debits = [t for t in transactions if _is_external_spend(t)]
    by_cat_amounts: dict[str, list[float]] = defaultdict(list)
    for txn in debits:
        by_cat_amounts[txn.category].append(float(txn.amount))

    cat_stats: dict[str, tuple[float, float, float]] = {}
    for cat, vals in by_cat_amounts.items():
        if len(vals) >= 5:
            mean_v = statistics.mean(vals)
            std_v = statistics.pstdev(vals)
            med_v = statistics.median(vals)
            cat_stats[cat] = (mean_v, std_v, med_v)

    flagged: list[dict[str, Any]] = []
    injection_flagged = False

    for txn in transactions:
        if txn.category == "Transfers & Self":
            continue
        m_san = sanitize_untrusted_text(txn.merchant_name, max_length=120)
        n_san = sanitize_untrusted_text(txn.narration, max_length=220)
        reasons: list[str] = []
        z_val = 0.0

        if m_san.injection_detected or n_san.injection_detected:
            injection_flagged = True
            reasons.append(
                "Counterparty narration contained adversarial/phishing directives (neutralized)"
            )

        amt_f = float(txn.amount)
        if txn.txn_type == "DEBIT" and not txn.is_recurring:
            if txn.category in cat_stats:
                mean_v, std_v, med_v = cat_stats[txn.category]
                if std_v > 0:
                    z_val = (amt_f - mean_v) / std_v
                if z_val >= z_score_threshold and amt_f >= max(5000.0, med_v * 3.0):
                    reasons.append(
                        f"Amount is {round(z_val, 1)}σ above {txn.category} average "
                        f"(₹{round(mean_v, 0):.0f})"
                    )
            elif amt_f >= 25000.0:
                reasons.append("High-value one-off debit in low-frequency category")

            # Check odd-hour (00:00-04:59) high-value transaction
            if 0 <= txn.txn_timestamp.hour < 5 and amt_f >= 15000.0:
                reasons.append(
                    f"Executed during unusual late-night window ({txn.txn_timestamp.strftime('%H:%M')} UTC)"
                )

        if reasons:
            severity = (
                "HIGH"
                if (amt_f >= 40000.0 or m_san.injection_detected or n_san.injection_detected)
                else "MEDIUM"
            )
            flagged.append(
                {
                    "transaction_id": txn.id,
                    "account_id": txn.account_id,
                    "date": txn.value_date.isoformat(),
                    "timestamp": txn.txn_timestamp.isoformat(),
                    "type": txn.txn_type,
                    "channel": txn.channel,
                    "amount": _d2f(txn.amount),
                    "merchant_name": m_san.text,
                    "category": txn.category,
                    "z_score": round(z_val, 2) if not math.isnan(z_val) else 0.0,
                    "severity": severity,
                    "reasons": reasons,
                    "narration_sanitized": n_san.text,
                }
            )

    flagged.sort(key=lambda x: (x["severity"] == "HIGH", x["amount"]), reverse=True)
    return {
        "flagged_count": len(flagged),
        "z_score_threshold": z_score_threshold,
        "unusual_transactions": flagged[:30],
        "injection_sanitized": injection_flagged,
    }


def generate_cashflow_report(
    transactions: list[Transaction],
    *,
    period_label: str,
    start_date: date,
    end_date: date,
) -> dict[str, Any]:
    """Generate monthly cash-flow time series, income vs consumption vs investments, and net savings."""
    monthly_map: dict[str, dict[str, Decimal]] = defaultdict(
        lambda: {
            "income": Decimal("0.00"),
            "consumption": Decimal("0.00"),
            "investments": Decimal("0.00"),
        }
    )

    total_income = Decimal("0.00")
    total_consumption = Decimal("0.00")
    total_investments = Decimal("0.00")

    for txn in transactions:
        m_key = txn.value_date.strftime("%Y-%m")
        if _is_external_income(txn):
            monthly_map[m_key]["income"] += txn.amount
            total_income += txn.amount
        elif _is_external_spend(txn):
            if txn.category == "Investments & Wealth":
                monthly_map[m_key]["investments"] += txn.amount
                total_investments += txn.amount
            else:
                monthly_map[m_key]["consumption"] += txn.amount
                total_consumption += txn.amount

    monthly_series: list[dict[str, Any]] = []
    for m_key in sorted(monthly_map.keys()):
        inc = monthly_map[m_key]["income"]
        con = monthly_map[m_key]["consumption"]
        inv = monthly_map[m_key]["investments"]
        net = inc - con
        monthly_series.append(
            {
                "month": m_key,
                "income": _d2f(inc),
                "consumption_spending": _d2f(con),
                "investments_sips": _d2f(inv),
                "net_cashflow_before_sips": _d2f(net),
                "free_cash_after_sips": _d2f(net - inv),
            }
        )

    net_savings = total_income - total_consumption
    savings_rate = round(float(net_savings / total_income * 100), 2) if total_income > 0 else 0.0

    return {
        "period": period_label,
        "start_date": start_date.isoformat(),
        "end_date": end_date.isoformat(),
        "currency": "INR",
        "total_income": _d2f(total_income),
        "total_consumption_spending": _d2f(total_consumption),
        "total_investments_sips": _d2f(total_investments),
        "net_savings": _d2f(net_savings),
        "savings_rate_pct": savings_rate,
        "monthly_cashflow": monthly_series,
    }


def compare_monthly_spending(
    transactions: list[Transaction],
    *,
    month_a: str | None = None,
    month_b: str | None = None,
) -> dict[str, Any]:
    """Compare spending and category deltas between two YYYY-MM months."""
    available_months = sorted({t.value_date.strftime("%Y-%m") for t in transactions})
    if len(available_months) >= 2:
        default_a, default_b = available_months[-2], available_months[-1]
    elif len(available_months) == 1:
        default_a = default_b = available_months[0]
    else:
        cur = datetime.now(UTC).strftime("%Y-%m")
        default_a = default_b = cur

    eff_a = month_a or default_a
    eff_b = month_b or default_b

    rep_a = analyse_monthly_spending(transactions, target_month=eff_a)
    rep_b = analyse_monthly_spending(transactions, target_month=eff_b)

    cats_a = {c["category"]: c["amount"] for c in rep_a["categories"]}
    cats_b = {c["category"]: c["amount"] for c in rep_b["categories"]}
    all_cats = sorted(set(cats_a) | set(cats_b))

    category_deltas: list[dict[str, Any]] = []
    for cat in all_cats:
        val_a = cats_a.get(cat, 0.0)
        val_b = cats_b.get(cat, 0.0)
        diff = round(val_b - val_a, 2)
        pct = round((diff / val_a) * 100, 2) if val_a > 0 else (100.0 if val_b > 0 else 0.0)
        trend = "UP" if diff > 50 else ("DOWN" if diff < -50 else "STABLE")
        category_deltas.append(
            {
                "category": cat,
                "month_a_amount": val_a,
                "month_b_amount": val_b,
                "delta_amount": diff,
                "delta_pct": pct,
                "trend": trend,
            }
        )

    category_deltas.sort(key=lambda d: abs(d["delta_amount"]), reverse=True)
    spend_a = rep_a["consumption_spending"]
    spend_b = rep_b["consumption_spending"]
    total_diff = round(spend_b - spend_a, 2)
    total_pct = round((total_diff / spend_a) * 100, 2) if spend_a > 0 else 0.0

    return {
        "month_a": eff_a,
        "month_b": eff_b,
        "currency": "INR",
        "month_a_spending": spend_a,
        "month_b_spending": spend_b,
        "spending_delta_amount": total_diff,
        "spending_delta_pct": total_pct,
        "month_a_income": rep_a["total_income"],
        "month_b_income": rep_b["total_income"],
        "category_comparisons": category_deltas,
    }

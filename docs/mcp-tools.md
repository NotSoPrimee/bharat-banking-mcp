# Bharat Banking MCP — Tool Specification & Reference

Bharat Banking MCP exposes **15 strictly allowlisted tools** over the Model Context Protocol (`stdio` and `HTTP/SSE`).

> [!IMPORTANT]
> **Zero Write-Capability Guarantee:** No tool exists to initiate UPI payments, NEFT/IMPS/RTGS transfers, add beneficiaries, alter standing instructions, or mutate bank accounts or transactions. Attempting to invoke any unlisted tool fails immediately at the allowlist gate and records an immutable `DENIED` audit entry.

---

## 1. Security Requirements Across All Tools

- **Identity Resolution:** Caller identity (`user_id`) is never accepted as a tool argument. It is cryptographically resolved from `BHARAT_MCP_ACCESS_TOKEN` (short-lived JWT).
- **Consent Verification:** All 12 financial and analytics tools require an `ACTIVE`, non-expired, HMAC-signed `ConsentArtefact` granting the tool's scope and covering the requested `account_id`.
- **Untrusted Counterparty Framing:** All financial responses are wrapped in `{ "meta": { "read_only": true, "data_classification": "...", "security_framing": "..." }, "data": { ... } }`, with PII redacted and prompt-injection patterns neutralized.

---

## 2. Account Tools (`accounts:read`, `balances:read`)

### `list_accounts()`
Lists all bank accounts owned by the authenticated user and covered by the active consent artefact.
- **Arguments:** None
- **Required Scope:** `accounts:read`
- **Returns:** `account_count`, `total_balance_inr`, and list of masked `AccountSummaryDTO` items (`XXXX-XXXX-4821`).

### `get_account_details(account_id: str)`
Returns masked account metadata, branch, partially masked IFSC (`HDFC0XX0240`), holder name, and freshness timestamp.
- **Arguments:**
  - `account_id` (`^[a-zA-Z0-9_-]{3,64}$`, required)
- **Required Scope:** `accounts:read`

### `get_account_balance(account_id: str)`
Returns current and available INR balance snapshot for a single consented bank account.
- **Arguments:**
  - `account_id` (`str`, required)
- **Required Scope:** `balances:read`

---

## 3. Transaction Tools (`transactions:read`)

### `get_transactions(account_id: str, start_date: str, end_date: str, limit: int = 100)`
Fetches chronological transactions for `account_id` within `[start_date, end_date]` (clamped to the consent artefact's permitted historical window).
- **Arguments:**
  - `account_id` (`str`, required)
  - `start_date` (`YYYY-MM-DD`, required)
  - `end_date` (`YYYY-MM-DD`, required; window <= 366 days)
  - `limit` (`int`, `1..200`, default `100`)
- **Required Scope:** `transactions:read`

### `search_transactions(query: str, date_range: str = "90d", account_id: str | None = None, limit: int = 50)`
Parameterized case-insensitive search across merchant names, categories, channels, and sanitized narrations.
- **Arguments:**
  - `query` (`str`, `1..120` chars, control characters rejected, SQL wildcards escaped)
  - `date_range` (`"7d"` | `"30d"` | `"90d"` | `"180d"` | `"365d"` | `"this_month"` | `"last_month"` | `"YYYY-MM-DD..YYYY-MM-DD"`)
  - `account_id` (`str | None`, optional)
  - `limit` (`int`, `1..200`, default `50`)
- **Required Scope:** `transactions:read`

### `get_transaction_summary(account_id: str, period: str = "30d")`
Computes total credits, total debits, net cash flow, external income/spending (excluding self-transfers), channel distribution, top spending categories, and largest expense.
- **Arguments:**
  - `account_id` (`str`, required)
  - `period` (`"7d"` | `"30d"` | `"90d"` | `"180d"` | `"365d"` | `"this_month"` | `"last_month"`)
- **Required Scope:** `transactions:read`

---

## 4. Financial Analytics Tools (`analytics:read`)

### `analyse_monthly_spending(month: str | None = None, account_id: str | None = None)`
Computes deterministic `Decimal`-backed monthly consumption spending, SIP investments, external income, net savings, savings rate percentage, category shares, and top merchants.

### `categorise_transactions(account_id: str | None = None, date_range: str = "30d", limit: int = 100)`
Classifies transactions against the Indian merchant & narration taxonomy (`Food & Dining`, `Groceries & Quick Commerce`, `Housing & Rent`, `Investments & Wealth`, `Utilities & Bills`, `Subscriptions & Digital`, `Transport & Mobility`, etc.) with confidence scores.

### `detect_recurring_payments(account_id: str | None = None, lookback_days: int = 365)`
Detects cadence-consistent (`WEEKLY`, `MONTHLY`, `QUARTERLY`) subscriptions (Netflix, Spotify, YouTube Premium, JioFiber, Cult.fit), fixed commitments (house rent, NACH SIPs, electricity), and recurring income (NEFT salary credits, quarterly interest), predicting `next_expected_date`.

### `detect_unusual_transactions(account_id: str | None = None, lookback_days: int = 90, z_score_threshold: float = 2.5)`
Identifies statistical category spending outliers (`Z >= threshold`), late-night (`00:00–04:59`) high-value transactions, and counterparty narrations flagged for adversarial/phishing directives.

### `generate_cashflow_report(period: str = "180d", account_id: str | None = None)`
Produces a month-by-month cash-flow statement tracking external income, consumption spending, mutual fund SIPs, net savings before SIPs, and free cash flow after SIPs.

### `compare_monthly_spending(month_a: str | None = None, month_b: str | None = None, account_id: str | None = None)`
Compares two `YYYY-MM` months across total consumption spend, income, and per-category absolute (`delta_amount`) and percentage (`delta_pct`) trends (`UP`, `DOWN`, `STABLE`).

---

## 5. Consent Governance Tools (`consent:read`, `consent:revoke`)

### `get_consent_status()`
Returns current consent status (`ACTIVE`, `EXPIRED`, `REVOKED`, `NONE`), consented scopes, allowed account IDs, permitted date window, and HMAC signature verification result.

### `get_consent_expiry()`
Returns exact UTC expiry timestamp, remaining seconds, and remaining days for active consent.

### `revoke_data_access(reason: str = "Revoked by user via AI assistant")`
Immediately and irreversibly transitions active consent to `REVOKED`. All subsequent financial tool calls fail closed with `CONSENT_REVOKED`. Never modifies bank balances, accounts, or transaction records.

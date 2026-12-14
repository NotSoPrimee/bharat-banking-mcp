# Contributing

Contributions, bug reports, and security reviews are welcome.

## Design rules

Pull requests touching `backend/app/` must keep these constraints intact:

1. **Read-only banking surface:** Do not add tools, endpoints, or provider methods that initiate payments, UPI collect/push requests, fund transfers, beneficiary edits, or account/transaction mutations. `ALLOWED_MCP_TOOLS` in `backend/app/mcp/allowlist.py` is locked by `tests/test_readonly_enforcement.py`.
2. **No scraping or credential collection:** Do not add scrapers for retail net-banking portals, and never prompt for or store banking passwords, MPINs, card details, SMS OTPs, or UPI PINs.
3. **Token-derived user identity:** MCP tool functions must never accept `user_id` as an input parameter. Resolve the caller from `SecurityContext` (`verify_access_token`).
4. **Consent & read-only session wrapper:** All financial queries must go through `ConsentService.enforce(...)` inside `readonly_mcp_session()`.
5. **Sanitize counterparty text:** Pass merchant names, VPAs, and narrations through `sanitize_untrusted_text(...)` and `redact_sensitive_pii(...)` before returning data to an MCP client.
6. **Audit logging:** Log both allowed and denied tool calls via `AuditService.record(...)`.

## Development setup

### Backend (Python 3.12+)
```bash
cd backend
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows: .venv\Scripts\activate
pip install -e ".[dev]"

python ../scripts/seed_synthetic.py

ruff check .
ruff format --check .
mypy app
pytest -v
```

### Frontend (Node.js 20+)
```bash
cd frontend
npm install
npm run typecheck
npm run build
npm run dev
```

## Implementing a new provider adapter

1. Subclass `BankingDataProvider` in `backend/app/providers/base.py` and implement the six read methods (`list_accounts`, `get_account_details`, `get_account_balance`, `get_transactions`, `search_transactions`, `get_statements`).
2. Intersect every query with `VerifiedConsent.allowed_account_ids` and `VerifiedConsent.clamp_date_window(...)`.
3. Restrict any outbound HTTP requests to HTTPS endpoints on an explicit hostname allowlist.
4. Add unit tests covering cross-user isolation, consent revocation, and read-only session enforcement.

## Pre-PR checks

- `ruff check .` and `ruff format --check .` pass
- `mypy app` passes
- `pytest -v` passes
- `python scripts/verify_mcp_stdio.py` succeeds
- `npm run typecheck && npm run build` succeeds in `frontend/`

# Contributing to Bharat Banking MCP

Thank you for contributing to **Bharat Banking MCP**—open-source, strictly read-only financial infrastructure connecting India's banking data ecosystem to AI assistants.

Because this project operates at the boundary between personal financial data and Large Language Models (LLMs), **security and correctness always take precedence over feature velocity**.

---

## 1. Non-Negotiable Architectural Invariants

Every pull request must preserve the following invariants:

1. **Zero Write-Capability Rule:**
   - Never add tools, endpoints, or provider methods capable of initiating UPI push/collect requests, NEFT/IMPS/RTGS transfers, beneficiary changes, mandate creation, or balance/transaction mutations.
   - `ALLOWED_MCP_TOOLS` in `backend/app/mcp/allowlist.py` is frozen and guarded by automated tests (`tests/test_readonly_enforcement.py`).
2. **No Screen-Scraping or Credential Harvesting:**
   - Adapters must never scrape internet banking websites or accept banking passwords, MPINs, debit card details, SMS OTPs, or UPI PINs.
3. **Zero-Trust Identity & Mandatory Consent:**
   - Never accept `user_id` as an MCP tool argument. Always derive identity from `SecurityContext` (`verify_access_token`).
   - Every financial read must pass `ConsentService.enforce(...)` and run inside `readonly_mcp_session()`.
4. **Untrusted Counterparty Input:**
   - All merchant names, UPI VPAs, and transaction narrations must pass through `sanitize_untrusted_text(...)` and `redact_sensitive_pii(...)` before serialization.
5. **Immutable Audit Trail:**
   - Every allowed and denied tool execution must append a hash-chained entry via `AuditService.record(...)`.

---

## 2. Local Development Setup

### Backend (`Python 3.12+`)
```bash
cd backend
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows: .venv\Scripts\activate
pip install -e ".[dev]"

# Seed 1,200+ synthetic Indian banking records
python ../scripts/seed_synthetic.py

# Run quality gates
ruff check .
ruff format --check .
mypy app
pytest -v
```

### Frontend (`Node.js 20+`)
```bash
cd frontend
npm install
npm run typecheck
npm run build
npm run dev
```

---

## 3. Adding a New Banking Provider Adapter

1. Subclass `BankingDataProvider` (`backend/app/providers/base.py`).
2. Implement only the 6 read-only methods (`list_accounts`, `get_account_details`, `get_account_balance`, `get_transactions`, `search_transactions`, `get_statements`).
3. Ensure every query intersects results against `VerifiedConsent.allowed_account_ids` and `VerifiedConsent.clamp_date_window(...)`.
4. Add outbound hostnames (HTTPS only) to an explicit domain allowlist to prevent SSRF.
5. Add unit and integration tests covering tenant isolation, read-only invariance, and error handling.

---

## 4. Pull Request Checklist

- [ ] `ruff check .` and `ruff format --check .` pass with zero warnings.
- [ ] `mypy app` passes with zero errors.
- [ ] `pytest -v` passes 100% (including new tests for any added behavior).
- [ ] `python scripts/verify_mcp_stdio.py` succeeds over live JSON-RPC `stdio`.
- [ ] `npm run typecheck && npm run build` succeeds in `frontend/`.
- [ ] Documentation in `docs/` updated to reflect any schema or tool changes.

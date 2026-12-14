# Account Aggregator (ReBIT v2.0.0) Sandbox Adapter

> [!WARNING]
> Bharat Banking MCP is open-source developer software. It is not an RBI-licensed NBFC-Account Aggregator or regulated Financial Information User (FIU), and it does not claim RBI approval or Sahamati certification. Connecting to production Account Aggregator infrastructure in India requires a regulated FIU license (RBI, SEBI, IRDAI, or PFRDA), Sahamati membership, mutual TLS certificates, and Central Registry onboarding.

## Background

India's Account Aggregator (AA) ecosystem, defined under the RBI NBFC-AA Master Directions and ReBIT technical specifications, splits data sharing across three roles:

- **FIP (Financial Information Provider):** Banks, mutual fund RTAs, insurers, GSTN, and NPS CRA holding customer financial records.
- **AA (Account Aggregator):** Consent manager (e.g., Finvu, OneMoney, Anumati, CAMSfinserv, Setu AA) that routes end-to-end encrypted payloads without decrypting them.
- **FIU (Financial Information User):** Consumer requesting read-only financial data against a customer-approved consent artefact.

Because ReBIT FIU APIs only cover consent negotiation and encrypted FI retrieval, an AA adapter has zero payment-initiation surface area.

## What `account_aggregator.py` implements

`backend/app/providers/account_aggregator.py` provides `AccountAggregatorSandboxProvider` behind the same `BankingDataProvider` interface used by the synthetic ledger:

```mermaid
sequenceDiagram
    participant FIU as Bharat Banking MCP (FIU Adapter)
    participant AA as AA Sandbox Gateway
    participant FIP as Sandbox Bank FIP

    FIU->>FIU: Generate ephemeral SECP256R1 ECDH keypair + nonce
    FIU->>AA: POST /FI/request (Consent ID, FIDataRange, KeyMaterial, x-jws-signature)
    AA->>FIP: Forward request + FIU public key
    FIP->>FIP: Ephemeral ECDH + HKDF-SHA256 + AES-256-GCM encrypt DEPOSIT JSON
    FIP->>AA: Encrypted FI payload + FIP KeyMaterial
    FIU->>AA: Fetch FI session
    AA-->>FIU: Encrypted FI response + detached x-jws-signature
    FIU->>FIU: Verify x-jws-signature, derive ECDH shared secret, decrypt AES-256-GCM
    FIU->>FIU: Parse ReBIT DEPOSIT v2.0.0 -> sanitize & serve read-only MCP tools
```

### Key details

- **Ephemeral ECDH + AES-256-GCM (`KeyMaterial` flow):** Uses `SECP256R1` ECDH key exchange and `HKDF-SHA256` to derive a per-session 256-bit `AESGCM` key (`encrypt_fi_payload` / `decrypt_fi_payload`).
- **Detached JWS (`x-jws-signature`):** Signs and verifies RFC 7515 detached signatures (`header..signature`) over canonical JSON payloads.
- **ReBIT `DEPOSIT` v2.0.0 schema normalization:** Parses `Account` (`type="deposit"`, `Profile.Holders`, `Summary`, `Transactions.Transaction`) into normalized read-only `BankAccount` and `Transaction` objects without writing to the database during `readonly_mcp_session()`.
- **Two adapter modes:**
  - `AA_ADAPTER_MODE=mock_sandbox` (default): Runs `MockSahamatiSandboxGateway` in-process so development and CI tests exercise the full ECDH + JWS + ReBIT `DEPOSIT` flow offline.
  - `AA_ADAPTER_MODE=remote_sandbox`: Uses `RemoteSahamatiSandboxGateway`, enforcing `https://` and an explicit hostname allowlist (`ALLOWED_AA_SANDBOX_HOSTS`) to prevent SSRF, and failing closed with `ProviderIntegrationError` when sandbox credentials (`AA_CLIENT_ID`, `AA_CLIENT_SECRET`) are still set to placeholders.

## Explicit non-goals

- No screen-scraping or browser automation against net-banking websites.
- No collection or storage of net-banking passwords, MPINs, card numbers/CVVs, SMS OTPs, or UPI PINs.

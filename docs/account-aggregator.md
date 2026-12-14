# India Account Aggregator (ReBIT / Sahamati) Architecture & Integration Guide

> [!WARNING]
> **Regulatory Disclaimer:** Bharat Banking MCP is open-source developer infrastructure. It is **not** an RBI-licensed NBFC-Account Aggregator or regulated Financial Information User (FIU), and does not claim RBI approval or Sahamati certification. Connecting to production Account Aggregator rails in India requires a regulated FIU license (RBI, SEBI, IRDAI, or PFRDA), Sahamati ecosystem participation, mutual TLS certificates, and Sahamati Central Registry onboarding.

---

## 1. Ecosystem Overview

India's **Account Aggregator (AA)** framework, governed by the **Reserve Bank of India (NBFC-AA Master Directions)** and technical standards published by **ReBIT (Reserve Bank Information Technology Pvt. Ltd.)** and coordinated by **Sahamati**, separates financial data sharing into three distinct roles:

1. **FIP (Financial Information Provider):** Banks, NBFCs, Mutual Fund RTAs, Insurers, GSTN, and NPS CRA holding customer records.
2. **AA (Account Aggregator):** RBI-licensed consent manager (e.g., Finvu, OneMoney, Anumati, CAMSfinserv, NADL, Setu AA) that routes encrypted data blindly without being able to decrypt it.
3. **FIU (Financial Information User):** Regulated entity requesting read-only financial data with explicit customer consent.

Crucially, **Account Aggregators are strictly read-only data fiduciaries**—the ReBIT AA specification provides zero endpoints for initiating fund transfers or debiting accounts, aligning naturally with Bharat Banking MCP's core principle.

---

## 2. ReBIT v2.0.0 Cryptographic & API Flow Implemented

`backend/app/providers/account_aggregator.py` implements the ReBIT FIU API v2.0.0 architecture behind `AccountAggregatorGateway` and `AccountAggregatorSandboxProvider`:

```mermaid
sequenceDiagram
    autonumber
    participant MCP as Bharat Banking MCP (FIU Adapter)
    participant AA as Account Aggregator Sandbox
    participant FIP as Mock / Sandbox Bank FIP

    MCP->>MCP: Generate ephemeral ECDH (SECP256R1) KeyMaterial + Nonce
    MCP->>AA: POST /FI/request (Consent ID, FIDataRange, FIU DHPublicKey, x-jws-signature)
    AA->>FIP: Forward FI request & FIU DHPublicKey
    FIP->>FIP: Generate ephemeral FIP ECDH keypair, derive HKDF-SHA256 + AES-256-GCM key
    FIP->>AA: Encrypted ReBIT v2.0.0 DEPOSIT payload + FIP KeyMaterial
    MCP->>AA: GET/POST /FI/fetch
    AA-->>MCP: Encrypted FI response + detached x-jws-signature
    MCP->>MCP: 1. Verify x-jws-signature
    MCP->>MCP: 2. Derive ECDH shared secret & decrypt AES-256-GCM DEPOSIT payload
    MCP->>MCP: 3. Sanitize narrations, redact PII & serve read-only MCP tools
```

### Supported Technical Components
- **Detached JWS Verification (`x-jws-signature`):** RFC 7515 detached signatures (`header..signature`) verify request and response integrity.
- **End-to-End Ephemeral ECDH + AES-256-GCM Encryption:** Implements the ReBIT `KeyMaterial` / Rahasya pattern using `SECP256R1` key agreement and `HKDF-SHA256` key derivation so intermediate relays never observe plaintext financial data.
- **ReBIT `DEPOSIT` v2.0.0 Schema Parser:** Parses `http://api.rebit.org.in/FISchema/deposit` (`Account`, `Profile.Holders`, `Summary`, and `Transactions.Transaction`) into normalized read-only DTOs.
- **SSRF & Sandbox/Production Separation:**
  - `AA_ADAPTER_MODE=mock_sandbox` (default): Runs the deterministic in-process ReBIT v2.0.0 FIP + AA cryptographic simulator for development and CI tests.
  - `AA_ADAPTER_MODE=remote_sandbox`: Uses `RemoteSahamatiSandboxGateway` with strict HTTPS + hostname allowlisting (`ALLOWED_AA_SANDBOX_HOSTS`) and fails closed with `ProviderIntegrationError` if institutional sandbox credentials (`AA_CLIENT_ID`, `AA_CLIENT_SECRET`) are missing.

---

## 3. Prohibited Anti-Patterns

Bharat Banking MCP strictly prohibits and refuses to implement:
- Screen-scraping or headless browser automation of retail net-banking portals.
- Accepting, storing, or prompting for internet banking usernames/passwords, MPINs, debit card PINs, CVVs, SMS OTPs, or UPI PINs.
- Unverified outbound HTTP requests to non-allowlisted hosts.

# Bharat Banking MCP — System Architecture

> **Core Invariant:** *AI can understand your money, but cannot move your money.*

Bharat Banking MCP is an open-source, strictly read-only, consent-governed Model Context Protocol (MCP) infrastructure layer connecting Indian financial data ecosystems (Account Aggregator sandboxes and deterministic synthetic banking environments) to AI clients such as Claude Desktop, Claude Code, and MCP-compatible assistants.

---

## 1. High-Level Layered Architecture

```mermaid
flowchart TD
    subgraph Clients["AI & Human Clients"]
        CD["Claude Desktop (stdio / SSE)"]
        CC["Claude Code (stdio / HTTP)"]
        CG["Compatible MCP Clients"]
        UI["Next.js Institutional Dashboard"]
    end

    subgraph InterfaceLayer["Interface & Transport Layer"]
        MCP["FastMCP Server (15 Allowlisted Read-Only Tools)"]
        API["FastAPI REST API (/api/v1/*)"]
    end

    subgraph SecurityLayer["Security, Identity & Consent Layer"]
        AUTH["OAuth 2.0 / JWT & Scoped MCP Token Verifier"]
        RL["Sliding-Window Rate Limiter (Redis / In-Memory)"]
        CONSENT["Consent Engine (Scope, Account, Date Window & Expiry)"]
        GUARD["Read-Only ORM Session Guard (Blocks Financial Writes)"]
        SAN["Prompt-Injection Sanitizer & PII Redactor"]
        AUDIT["SHA-256 Hash-Chained Append-Only Audit Log"]
    end

    subgraph AbstractionLayer["Banking Data Abstraction Layer"]
        IFACE["BankingDataProvider Protocol (Read-Only Interface)"]
        SYN["Synthetic Banking Provider (1,000+ Deterministic Indian Txns)"]
        AASB["ReBIT / Sahamati AA Sandbox Adapter (v2.0.0 DEPOSIT)"]
        ANL["Deterministic Financial Analytics Engine"]
    end

    subgraph StorageLayer["Persistence & Cache Layer"]
        PG[("PostgreSQL 16 (Encrypted PII, Consents, Audit Chain)")]
        RD[("Redis 7 (Rate Limits & Session Revocation Cache)")]
    end

    CD --> MCP
    CC --> MCP
    CG --> MCP
    UI --> API

    MCP --> AUTH
    API --> AUTH
    AUTH --> RL
    RL --> CONSENT
    CONSENT --> GUARD
    GUARD --> ANL
    GUARD --> IFACE
    ANL --> IFACE

    IFACE --> SYN
    IFACE --> AASB
    SYN --> PG
    AASB --> PG

    IFACE --> SAN
    ANL --> SAN
    SAN --> AUDIT
    AUDIT --> PG
    RL --> RD
```

---

## 2. MCP Tool Execution Pipeline (Request Lifecycle)

Every single MCP tool invocation executes through a deterministic 8-stage security pipeline. No tool can bypass this pipeline or query SQLAlchemy models directly without an authenticated `SecurityContext`.

```mermaid
sequenceDiagram
    autonumber
    participant Agent as AI Client (Claude)
    participant MCP as FastMCP Server
    participant Sec as Security & Consent Gate
    participant Guard as Read-Only DB Guard
    participant Prov as Banking Provider / Analytics
    participant San as Sanitizer & PII Redactor
    participant Audit as Append-Only Audit Log

    Agent->>MCP: tools/call (e.g. get_transactions)
    MCP->>MCP: 1. Verify tool in ALLOWED_MCP_TOOLS & validate Pydantic args
    MCP->>Sec: 2. Resolve User Identity from Token (never from tool args)
    Sec->>Sec: 3. Check RBAC, OAuth Scope & Sliding-Window Rate Limit
    Sec->>Sec: 4. Verify ConsentArtefact Signature, Status=ACTIVE, Expiry & Account Scope
    alt Consent Invalid / Expired / Revoked / Unscoped
        Sec->>Audit: Append DENIED audit entry (hash-chained)
        Sec-->>Agent: Structured Permission/Consent Error (zero data leaked)
    else Consent Valid
        Sec->>Guard: 5. Open Read-Only Guarded Session
        Guard->>Prov: 6. Execute scoped query (user_id + consented account_ids + consented date window)
        Prov-->>San: Raw Domain DTOs
        San->>San: 7. Neutralize prompt-injection patterns, redact PII & minimize payload
        San->>Audit: 8. Append ALLOWED audit entry (SHA-256 chain)
        San-->>Agent: Minimized, redacted JSON + untrusted-data framing metadata
    end
```

---

## 3. Module Architecture (`backend/app/`)

| Package | Responsibility | Architectural Boundary |
| :--- | :--- | :--- |
| `app/core/` | Configuration (`pydantic-settings`), database engine/session lifecycle, custom domain exceptions, structured logging. | No external HTTP calls; environment-driven secrets only. |
| `app/models/` | SQLAlchemy 2.0 typed ORM entities (`User`, `BankAccount`, `Transaction`, `Statement`, `ConsentArtefact`, `AuditLog`) and Pydantic API/MCP schemas. | Encrypted storage columns for sensitive identifiers; immutable audit events. |
| `app/security/` | JWT/OAuth2 token minting & verification, AES-256-GCM / Fernet field encryption, RBAC & scope checks, sliding-window rate limiter, `ReadOnlySessionGuard`, `PromptInjectionSanitizer`, `SensitiveDataRedactor`, `AuditLogger`. | Enforces fail-closed defaults on every error path. |
| `app/consent/` | ReBIT-inspired `ConsentService`: consent creation, HMAC/JWS artefact signature verification, expiry evaluation, account & date-window intersection, instant revocation. | Only `ConsentArtefact` status (`REVOKED`) and `AuditLog` append are ever writable from MCP. |
| `app/providers/` | `BankingDataProvider` abstract read-only interface, `SyntheticBankingProvider` (1,000+ realistic Indian transactions clearly labeled `is_synthetic=True`), and `AccountAggregatorSandboxProvider` (ReBIT v2.0.0 `DEPOSIT` schema parser, JWS detached signature verifier, mock FIP/AA sandbox). | Zero write methods exist on `BankingDataProvider`. |
| `app/analytics/` | Pure, deterministic Python financial analytics: monthly spending aggregation, Indian merchant categorization engine, recurring payment & subscription cadence detection, robust Z-score/IQR anomaly detection, cash-flow reporting, month-over-month comparison. | Deterministic decimal arithmetic (`Decimal`) — never delegates math to an LLM. |
| `app/mcp/` | FastMCP server registration, static `ALLOWED_MCP_TOOLS` startup verifier, 15 read-only/consent tool handlers, stdio and HTTP/SSE entrypoints. | Rejects server startup if any non-allowlisted or write-capable tool is registered. |
| `app/api/` | FastAPI REST routers for the Next.js dashboard: auth, accounts, transactions, analytics, consent management, audit log inspection, MCP status & token minting, health probes. | Protected by OAuth2 Bearer JWTs, CORS allowlist, and security headers. |

---

## 4. Architectural Enforcement of Read-Only Banking

Rather than relying on prompt instructions ("please do not transfer money"), read-only behavior is enforced across **four independent architectural layers**:

1. **Capability Absence (Interface Level):** `BankingDataProvider` defines exclusively read methods (`list_accounts`, `get_account`, `get_balance`, `get_transactions`, `search_transactions`). No methods exist for payments, UPI collect/push, NEFT/IMPS/RTGS initiation, beneficiary management, or account mutation.
2. **Static Allowlist Gate (MCP Server Level):** `ALLOWED_MCP_TOOLS` enumerates the exact 15 permitted tool names. A startup invariant (`verify_tool_registry_safety`) inspects every registered FastMCP tool name and schema, aborting startup if an unknown tool or prohibited write verb (`transfer`, `pay`, `send`, `mutate`, `update`, `delete`, `withdraw`, `execute`) is detected.
3. **ORM Session Mutation Guard (Persistence Level):** During MCP tool execution, SQLAlchemy's `before_flush` hook (`ReadOnlySessionGuard`) inspects `session.new`, `session.dirty`, and `session.deleted`. Any mutation targeting `BankAccount`, `Transaction`, or `Statement` immediately aborts the transaction and raises `ReadOnlyViolationError`.
4. **Upstream Credential Isolation (Network Level):** Neither the Synthetic Provider nor the Account Aggregator FIU Adapter holds payment-initiation credentials (AA FIUs under RBI NBFC-AA Master Directions are strictly data-fetch consumers and cannot initiate fund transfers).

---

## 5. Data Storage & Encryption Model

- **PostgreSQL 16 (Primary Store):** Stores users, encrypted account metadata, synthetic/cached FI transactions, consent artefacts, and the hash-chained audit log. (Supports SQLite transparently for isolated unit tests and zero-Docker local evaluation.)
- **Encryption at Rest:** Full account numbers, customer references, and AA session material are encrypted at rest using authenticated symmetric encryption (`Fernet` / AES-128-CBC+HMAC-SHA256 or AES-256-GCM via `cryptography`) keyed from `ENCRYPTION_KEY`. Only pre-masked identifiers (`XXXX-XXXX-4821`) are stored in queryable display columns.
- **Redis 7 (Ephemeral Security State):** Stores per-user/per-token sliding-window rate-limit counters and instant token/consent revocation blacklists, with automatic thread-safe in-memory fallback when Redis is unavailable in local stdio mode.

---

## 6. Explicit Non-Goals & Regulatory Boundaries

- **No Payment Initiation:** No UPI, IMPS, NEFT, RTGS, card, or mandate execution will ever be supported.
- **No Screen Scraping or Credential Harvesting:** The system never asks for internet banking passwords, MPINs, UPI PINs, SMS OTPs, or debit card details.
- **No Claim of RBI Licensing:** Bharat Banking MCP is open-source developer software. Production connectivity to India's Account Aggregator network requires a licensed Financial Information User (FIU) entity regulated by RBI/SEBI/IRDAI/PFRDA, Sahamati certification, and mutual TLS + JWS keys.

# Architecture

Bharat Banking MCP sits between MCP clients (Claude Desktop, Claude Code) and Indian banking data sources (a deterministic synthetic ledger for local testing and a ReBIT v2.0.0 Account Aggregator sandbox adapter). Every financial read goes through token authentication, per-account consent verification, a read-only SQLAlchemy session guard, counterparty narration sanitization, and an append-only SHA-256 audit log.

## System layout

```mermaid
flowchart TD
    subgraph Clients["Clients"]
        CD["Claude Desktop (stdio)"]
        CC["Claude Code (stdio / HTTP)"]
        UI["Next.js Web Console"]
    end

    subgraph Transport["Transport Layer"]
        MCP["FastMCP Server (15 allowlisted tools)"]
        API["FastAPI REST API (/api/v1)"]
    end

    subgraph Controls["Security & Consent Controls"]
        AUTH["JWT & Scoped Token Verifier"]
        RL["Sliding-Window Rate Limiter"]
        CONSENT["Consent Service (scopes, accounts, date window, expiry)"]
        GUARD["Read-Only ORM Session Guard"]
        SAN["Narration Sanitizer & PII Masker"]
        AUDIT["SHA-256 Hash-Chained Audit Log"]
    end

    subgraph DataLayer["Providers & Analytics"]
        IFACE["BankingDataProvider ABC"]
        SYN["Synthetic Ledger (1,332 Indian txns)"]
        AASB["ReBIT v2.0.0 AA Sandbox Adapter"]
        ANL["Financial Analytics (Decimal)"]
    end

    subgraph Storage["Storage"]
        PG[("PostgreSQL 16 / SQLite")]
        RD[("Redis 7")]
    end

    CD & CC --> MCP
    UI --> API
    MCP & API --> AUTH --> RL --> CONSENT --> GUARD
    GUARD --> ANL & IFACE
    ANL --> IFACE
    IFACE --> SYN & AASB
    SYN & AUDIT --> PG
    IFACE & ANL --> SAN --> AUDIT
    RL --> RD
```

## Request lifecycle for an MCP tool call

```mermaid
sequenceDiagram
    participant Client as MCP Client
    participant MCP as FastMCP Server
    participant Gate as Auth + Consent Gate
    participant DB as Read-Only Session
    participant Prov as Provider / Analytics
    participant San as Sanitizer & Masker
    participant Audit as Audit Log

    Client->>MCP: tools/call (e.g. get_transactions)
    MCP->>MCP: Validate tool name against ALLOWED_MCP_TOOLS & Pydantic schema
    MCP->>Gate: Resolve user_id from bearer token
    Gate->>Gate: Check token scope, rate limit & HMAC-signed ConsentArtefact
    alt Invalid token, scope, or consent
        Gate->>Audit: Record DENIED event (hash-chained)
        Gate-->>Client: Typed error (no financial rows read)
    else Authorized
        Gate->>DB: Enter readonly_mcp_session()
        DB->>Prov: Query scoped by user_id, allowed_account_ids & clamped date window
        Prov-->>San: ORM records / computed totals
        San->>San: Strip injection directives, mask PII & cap payload size
        San->>Audit: Record ALLOWED event (hash-chained)
        San-->>Client: Minimized JSON response
    end
```

## Package layout (`backend/app/`)

| Package | Role |
| :--- | :--- |
| `app/core/` | Environment settings (`pydantic-settings`), SQLAlchemy engine/session setup, domain exceptions, `readonly_mcp_session` context manager. |
| `app/models/` | SQLAlchemy 2.0 ORM entities (`User`, `BankAccount`, `Transaction`, `Statement`, `ConsentArtefact`, `AuditLog`) and Pydantic v2 input/output schemas. |
| `app/security/` | HS256 JWT issuance/verification, Fernet field encryption, PBKDF2 password hashing, sliding-window rate limiter, narration sanitizer, PII redactor, and hash-chained audit service. |
| `app/consent/` | `ConsentService`: consent creation, HMAC-SHA256 verification, expiry checks, account allowlist checks, date-window clamping, and instant revocation. |
| `app/providers/` | `BankingDataProvider` abstract read-only interface, `SyntheticBankingProvider`, and `AccountAggregatorSandboxProvider` (ReBIT v2.0.0 `DEPOSIT` parser + ECDH/AES-GCM + detached JWS). |
| `app/analytics/` | `Decimal`-backed spending aggregation, rule-based Indian merchant classification, recurring subscription/bill cadence detection, Z-score outlier flagging, and cash-flow summaries. |
| `app/mcp/` | FastMCP server factory, static 15-tool allowlist verifier, minimized serializers, and `stdio` / `http` CLI runner. |
| `app/api/` | FastAPI routers backing the Next.js console (OAuth2 login, MCP token generation, overview, accounts, transactions, analytics, consent controls, audit log viewer). |

## How read-only behavior is enforced

Read-only guarantees do not depend on system prompts asking the model to behave:

1. **Provider interface:** `BankingDataProvider` only defines read methods (`list_accounts`, `get_account_details`, `get_account_balance`, `get_transactions`, `search_transactions`, `get_statements`).
2. **Static tool allowlist:** `ALLOWED_MCP_TOOLS` lists the exact 15 permitted tool names. At startup, `verify_mcp_server_registry` checks the live FastMCP registry and aborts if an unknown tool or write verb (`transfer`, `pay`, `withdraw`, `update`, `delete`, `execute_sql`) is registered.
3. **SQLAlchemy `before_flush` guard:** Inside `readonly_mcp_session()`, any flush containing new, dirty, or deleted `User`, `BankAccount`, `Transaction`, or `Statement` objects raises `ReadOnlyViolationError`. Only `AuditLog` inserts and `ConsentArtefact` transitions to `REVOKED`/`EXPIRED` can flush.
4. **Upstream data source design:** India's Account Aggregator FIU specification only supports encrypted data retrieval (`/Consent`, `/FI/request`, `/FI/fetch`) and cannot initiate fund transfers.

## Storage & encryption

- **Primary database:** PostgreSQL 16 in Docker Compose; falls back to SQLite for unit tests and local runs without Docker.
- **Field encryption at rest:** Raw account numbers and AA link references are encrypted using `cryptography.fernet.Fernet` keyed from `ENCRYPTION_KEY`. Only pre-masked strings (`XXXX-XXXX-4821`) are returned by serializers.
- **Rate limiting:** Redis sorted-set sliding window when `REDIS_URL` is reachable, with automatic fallback to a thread-safe in-memory deque per caller.

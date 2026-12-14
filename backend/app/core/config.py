"""Centralized environment configuration using Pydantic Settings."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

_ROOT_ENV = Path(__file__).resolve().parents[3] / ".env"
_BACKEND_ENV = Path(__file__).resolve().parents[2] / ".env"


class Settings(BaseSettings):
    """Typed application settings loaded from environment variables or .env."""

    model_config = SettingsConfigDict(
        env_file=(str(_ROOT_ENV), str(_BACKEND_ENV)),
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_env: Literal["development", "test", "staging", "production"] = "development"
    app_name: str = "Bharat Banking MCP"
    api_v1_prefix: str = "/api/v1"
    log_level: str = "INFO"

    # Persistence & Cache
    database_url: str = "sqlite:///./bharat_banking.db"
    redis_url: str = "redis://localhost:6379/0"

    # Authentication & Cryptography
    jwt_secret_key: str = Field(
        default="dev-only-change-me-jwt-signing-secret-key-bharat-banking-2026-min32b",
        min_length=32,
    )
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = Field(default=15, ge=1, le=120)
    mcp_agent_token_expire_minutes: int = Field(default=60, ge=1, le=1440)

    # 32-byte url-safe base64 Fernet key (44 ASCII chars)
    encryption_key: str = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="
    consent_signing_secret: str = Field(
        default="dev-only-change-me-consent-artefact-hmac-secret-2026-min32bytes",
        min_length=32,
    )

    # Provider selection
    default_banking_provider: Literal["synthetic", "aa_sandbox"] = "synthetic"
    auto_seed_synthetic_data: bool = True

    # Security limits & data minimisation
    rate_limit_requests_per_minute: int = Field(default=60, ge=1, le=1000)
    max_transactions_per_call: int = Field(default=200, ge=1, le=500)
    max_search_query_length: int = Field(default=120, ge=5, le=300)

    # Account Aggregator (ReBIT / Sahamati v2.0.0) settings
    aa_adapter_mode: Literal["mock_sandbox", "remote_sandbox"] = "mock_sandbox"
    aa_sandbox_base_url: str = "https://api.sandbox.sahamati.org.in/fiu/v2"
    aa_fiu_id: str = "FIU-BHARAT-MCP-SANDBOX"
    aa_client_id: str = "sandbox_client_id_placeholder"
    aa_client_secret: str = "sandbox_client_secret_placeholder"
    aa_jws_private_key_pem: str = ""
    aa_verify_tls: bool = True

    # Optional pre-configured MCP stdio token
    bharat_mcp_access_token: str = ""

    # CORS origins for Next.js dashboard
    cors_origins: list[str] = ["http://localhost:3000", "http://127.0.0.1:3000"]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings singleton."""
    return Settings()

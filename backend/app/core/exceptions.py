"""Domain and security exceptions for Bharat Banking MCP."""

from __future__ import annotations


class BharatBankingError(Exception):
    """Base exception for all Bharat Banking MCP errors."""

    code: str = "BHARAT_BANKING_ERROR"
    http_status: int = 400

    def __init__(self, message: str, *, code: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        if code is not None:
            self.code = code


class AuthenticationError(BharatBankingError):
    code = "AUTHENTICATION_FAILED"
    http_status = 401


class AuthorizationError(BharatBankingError):
    code = "INSUFFICIENT_PERMISSIONS"
    http_status = 403


class ConsentRequiredError(BharatBankingError):
    code = "CONSENT_REQUIRED"
    http_status = 403


class ConsentExpiredError(BharatBankingError):
    code = "CONSENT_EXPIRED"
    http_status = 403


class ConsentRevokedError(BharatBankingError):
    code = "CONSENT_REVOKED"
    http_status = 403


class ConsentIntegrityError(BharatBankingError):
    code = "CONSENT_SIGNATURE_INVALID"
    http_status = 403


class ConsentScopeError(BharatBankingError):
    code = "CONSENT_SCOPE_VIOLATION"
    http_status = 403


class AccountAccessDeniedError(BharatBankingError):
    code = "ACCOUNT_ACCESS_DENIED"
    http_status = 403


class ResourceNotFoundError(BharatBankingError):
    code = "RESOURCE_NOT_FOUND"
    http_status = 404


class InputValidationError(BharatBankingError):
    code = "INVALID_INPUT"
    http_status = 422


class RateLimitExceededError(BharatBankingError):
    code = "RATE_LIMIT_EXCEEDED"
    http_status = 429


class ReadOnlyViolationError(BharatBankingError):
    code = "READ_ONLY_VIOLATION"
    http_status = 403


class AuditLogTamperError(BharatBankingError):
    code = "AUDIT_LOG_IMMUTABLE"
    http_status = 403


class ProviderIntegrationError(BharatBankingError):
    code = "PROVIDER_INTEGRATION_ERROR"
    http_status = 502

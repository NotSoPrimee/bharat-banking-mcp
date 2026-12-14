"""Cryptographic helpers for field-level encryption at rest and password hashing."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import secrets

from cryptography.fernet import Fernet, InvalidToken

from app.core.config import get_settings

_PBKDF2_ITERATIONS = 260_000


def _derive_fernet_key(raw_key: str) -> bytes:
    """Normalize configured secret into a valid 32-byte URL-safe base64 Fernet key."""
    candidate = raw_key.strip().encode("utf-8")
    try:
        decoded = base64.urlsafe_b64decode(candidate)
        if len(decoded) == 32:
            return candidate
    except (binascii.Error, ValueError):
        digest = hashlib.sha256(candidate).digest()
        return base64.urlsafe_b64encode(digest)
    digest = hashlib.sha256(candidate).digest()
    return base64.urlsafe_b64encode(digest)


class FieldEncryptor:
    """Authenticated symmetric field encryption (AES-128-CBC + HMAC-SHA256 via Fernet)."""

    def __init__(self, secret_key: str | None = None) -> None:
        key_material = secret_key or get_settings().encryption_key
        self._fernet = Fernet(_derive_fernet_key(key_material))

    def encrypt(self, plaintext: str) -> str:
        """Encrypt sensitive string (e.g., raw account number) for DB storage."""
        return self._fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")

    def decrypt(self, ciphertext: str) -> str:
        """Decrypt ciphertext back to plaintext (restricted to internal non-LLM subsystems)."""
        try:
            return self._fernet.decrypt(ciphertext.encode("ascii")).decode("utf-8")
        except InvalidToken as exc:
            raise ValueError("Encrypted field integrity verification failed.") from exc


def mask_account_number(raw_account_number: str) -> str:
    """Return institutional masked account format: XXXX-XXXX-1234."""
    digits = "".join(ch for ch in raw_account_number if ch.isalnum())
    suffix = digits[-4:] if len(digits) >= 4 else digits
    return f"XXXX-XXXX-{suffix}"


def hash_password(password: str) -> str:
    """Hash user password using OWASP-recommended PBKDF2-HMAC-SHA256."""
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt),
        _PBKDF2_ITERATIONS,
    )
    return f"pbkdf2_sha256${_PBKDF2_ITERATIONS}${salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Constant-time verification of a password against stored PBKDF2 hash."""
    try:
        scheme, iter_str, salt, expected_hex = stored_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iterations = int(iter_str)
        dk = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            bytes.fromhex(salt),
            iterations,
        )
        return hmac.compare_digest(dk.hex(), expected_hex)
    except Exception:
        return False

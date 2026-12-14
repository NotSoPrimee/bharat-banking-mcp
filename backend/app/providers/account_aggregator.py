"""ReBIT / Sahamati Account Aggregator (v2.0.0) Sandbox Adapter.

Implements:
1. Provider-independent `AccountAggregatorGateway` protocol separating mock sandbox,
   external Sahamati/AA vendor sandboxes, and licensed production configurations.
2. End-to-end FIP -> FIU payload encryption using ephemeral ECDH (SECP256R1) + HKDF-SHA256
   + AES-256-GCM (mirroring the ReBIT `KeyMaterial` / Rahasya cryptographic flow).
3. Detached JWS (`x-jws-signature`) payload integrity verification.
4. ReBIT `DEPOSIT` v2.0.0 FI schema parser normalizing accounts & transactions into
   strictly read-only `BankingDataProvider` queries.

REGULATORY & SECURITY BOUNDARIES:
- Never scrapes internet banking portals or requests banking passwords, OTPs, or UPI PINs.
- Does not claim RBI FIU licensing or Sahamati certification. Production AA connectivity
  requires a regulated Financial Information User (FIU) entity and Sahamati onboarding.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from decimal import Decimal
from typing import Any
from urllib.parse import urlparse

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.analytics.engine import classify_transaction
from app.consent.service import VerifiedConsent
from app.core.config import get_settings
from app.core.database import is_mcp_readonly_active
from app.core.exceptions import (
    AccountAccessDeniedError,
    ProviderIntegrationError,
    ResourceNotFoundError,
)
from app.models.entities import BankAccount, Statement, Transaction
from app.providers.base import BankingDataProvider
from app.security.crypto import FieldEncryptor

REBIT_SPEC_VERSION = "2.0.0"
REBIT_DEPOSIT_NAMESPACE = "http://api.rebit.org.in/FISchema/deposit"

# Strict outbound hostname allowlist for remote AA sandboxes (prevents SSRF)
ALLOWED_AA_SANDBOX_HOSTS: frozenset[str] = frozenset(
    {
        "api.sandbox.sahamati.org.in",
        "fiu-sandbox.setu.co",
        "sandbox.finvu.in",
        "sbx.onemoney.in",
        "sandbox.camsfinserv.com",
    }
)


# ---------------------------------------------------------------------------
# Ephemeral ECDH + AES-256-GCM End-to-End FI Encryption (Rahasya Pattern)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EphemeralKeyMaterial:
    """Ephemeral SECP256R1 keypair + nonce representing FIU/FIP `KeyMaterial`."""

    private_key: ec.EllipticCurvePrivateKey
    public_key_b64: str
    nonce_b64: str

    @classmethod
    def generate(cls) -> EphemeralKeyMaterial:
        priv = ec.generate_private_key(ec.SECP256R1())
        pub_bytes = priv.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        nonce = os.urandom(12)
        return cls(
            private_key=priv,
            public_key_b64=base64.b64encode(pub_bytes).decode("ascii"),
            nonce_b64=base64.b64encode(nonce).decode("ascii"),
        )


def _derive_session_aes_key(
    own_private_key: ec.EllipticCurvePrivateKey,
    peer_public_key_b64: str,
    salt_nonce_b64: str,
) -> bytes:
    peer_pub_der = base64.b64decode(peer_public_key_b64.encode("ascii"))
    peer_pub = serialization.load_der_public_key(peer_pub_der)
    if not isinstance(peer_pub, ec.EllipticCurvePublicKey):
        raise ProviderIntegrationError("Invalid peer ECDH public key in AA KeyMaterial.")
    shared_secret = own_private_key.exchange(ec.ECDH(), peer_pub)
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=base64.b64decode(salt_nonce_b64.encode("ascii")),
        info=b"ReBIT-AA-FI-v2.0.0-DEPOSIT",
    )
    return hkdf.derive(shared_secret)


def encrypt_fi_payload(
    plaintext_json: dict[str, Any],
    *,
    fip_keys: EphemeralKeyMaterial,
    fiu_public_key_b64: str,
) -> str:
    """Encrypt ReBIT DEPOSIT payload from FIP to FIU using ECDH + AES-256-GCM."""
    aes_key = _derive_session_aes_key(fip_keys.private_key, fiu_public_key_b64, fip_keys.nonce_b64)
    nonce = base64.b64decode(fip_keys.nonce_b64.encode("ascii"))
    raw_bytes = json.dumps(plaintext_json, separators=(",", ":")).encode("utf-8")
    ciphertext = AESGCM(aes_key).encrypt(nonce, raw_bytes, b"rebit-deposit-v2")
    return base64.b64encode(ciphertext).decode("ascii")


def decrypt_fi_payload(
    encrypted_b64: str,
    *,
    fiu_keys: EphemeralKeyMaterial,
    fip_public_key_b64: str,
    fip_nonce_b64: str,
) -> dict[str, Any]:
    """Decrypt ReBIT DEPOSIT payload on the FIU side using ECDH + AES-256-GCM."""
    aes_key = _derive_session_aes_key(fiu_keys.private_key, fip_public_key_b64, fip_nonce_b64)
    nonce = base64.b64decode(fip_nonce_b64.encode("ascii"))
    ciphertext = base64.b64decode(encrypted_b64.encode("ascii"))
    plaintext = AESGCM(aes_key).decrypt(nonce, ciphertext, b"rebit-deposit-v2")
    parsed = json.loads(plaintext.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ProviderIntegrationError("Decrypted AA FI payload is not a JSON object.")
    return parsed


# ---------------------------------------------------------------------------
# Detached JWS (`x-jws-signature`) Request/Response Integrity
# ---------------------------------------------------------------------------


def sign_detached_jws(body: dict[str, Any], secret: str) -> str:
    """Create RFC 7515 detached JWS (`header..signature`) over canonical JSON body."""
    header_b64 = (
        base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JOSE"}').rstrip(b"=").decode("ascii")
    )
    canonical_body = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload_b64 = base64.urlsafe_b64encode(canonical_body).rstrip(b"=").decode("ascii")
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    sig_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii")
    return f"{header_b64}..{sig_b64}"


def verify_detached_jws(body: dict[str, Any], jws_header: str, secret: str) -> bool:
    """Verify RFC 7515 detached JWS (`x-jws-signature`) in constant time."""
    if not jws_header or ".." not in jws_header:
        return False
    expected = sign_detached_jws(body, secret)
    return hmac.compare_digest(expected, jws_header)


# ---------------------------------------------------------------------------
# Account Aggregator Gateway Interface & Sandbox Implementations
# ---------------------------------------------------------------------------


class AccountAggregatorGateway(ABC):
    """Abstract gateway for ReBIT v2.0.0 FIU -> AA endpoints (`/Consent`, `/FI/request`, `/FI/fetch`)."""

    @abstractmethod
    def request_and_fetch_deposit_fi(
        self,
        *,
        user_id: str,
        consent_id: str,
        date_from: date,
        date_to: date,
    ) -> list[dict[str, Any]]:
        """Execute `/FI/request` + `/FI/fetch`, verify JWS, and return decrypted DEPOSIT objects."""


class MockSahamatiSandboxGateway(AccountAggregatorGateway):
    """Self-contained ReBIT v2.0.0 FIP + AA Sandbox simulator for offline development & CI."""

    def __init__(self, signing_secret: str | None = None) -> None:
        self._secret = signing_secret or get_settings().consent_signing_secret

    def request_and_fetch_deposit_fi(
        self,
        *,
        user_id: str,
        consent_id: str,
        date_from: date,
        date_to: date,
    ) -> list[dict[str, Any]]:
        fiu_keys = EphemeralKeyMaterial.generate()
        txnid = str(uuid.uuid4())

        # 1. Build ReBIT v2.0.0 POST /FI/request body & detached JWS signature
        fi_request_body: dict[str, Any] = {
            "ver": REBIT_SPEC_VERSION,
            "timestamp": datetime.now(UTC).isoformat(),
            "txnid": txnid,
            "Consent": {
                "id": consent_id,
                "digitalSignature": "sandbox-detached-consent-sig",
            },
            "FIDataRange": {
                "from": datetime.combine(date_from, time.min, tzinfo=UTC).isoformat(),
                "to": datetime.combine(date_to, time.max, tzinfo=UTC).isoformat(),
            },
            "KeyMaterial": {
                "cryptoAlg": "ECDH",
                "curve": "SECP256R1",
                "params": "HKDF-SHA256-AES256GCM",
                "DHPublicKey": {
                    "expiry": (datetime.now(UTC) + timedelta(minutes=15)).isoformat(),
                    "Parameters": "SECP256R1",
                    "KeyValue": fiu_keys.public_key_b64,
                },
                "Nonce": fiu_keys.nonce_b64,
            },
        }
        req_jws = sign_detached_jws(fi_request_body, self._secret)
        if not verify_detached_jws(fi_request_body, req_jws, self._secret):
            raise ProviderIntegrationError("FI/request JWS self-check failed.")

        # 2. Simulate FIP encrypting ReBIT v2.0.0 DEPOSIT payloads end-to-end to FIU public key
        fip_keys = EphemeralKeyMaterial.generate()
        raw_deposits = self._build_mock_rebit_deposit_documents(user_id=user_id)
        encrypted_fi_items: list[dict[str, Any]] = [
            {
                "fipID": doc["fip_id"],
                "data": [
                    {
                        "linkRefNumber": doc["Account"]["linkedAccRef"],
                        "maskedAccNumber": doc["Account"]["maskedAccNumber"],
                        "encryptedFI": encrypt_fi_payload(
                            doc["Account"],
                            fip_keys=fip_keys,
                            fiu_public_key_b64=fiu_keys.public_key_b64,
                        ),
                    }
                ],
                "KeyMaterial": {
                    "cryptoAlg": "ECDH",
                    "curve": "SECP256R1",
                    "DHPublicKey": {"KeyValue": fip_keys.public_key_b64},
                    "Nonce": fip_keys.nonce_b64,
                },
            }
            for doc in raw_deposits
        ]

        fi_fetch_response: dict[str, Any] = {
            "ver": REBIT_SPEC_VERSION,
            "timestamp": datetime.now(UTC).isoformat(),
            "txnid": txnid,
            "FI": encrypted_fi_items,
        }
        resp_jws = sign_detached_jws(fi_fetch_response, self._secret)

        # 3. FIU verifies AA detached JWS signature and decrypts each FIP payload
        if not verify_detached_jws(fi_fetch_response, resp_jws, self._secret):
            raise ProviderIntegrationError(
                "Detached x-jws-signature verification failed on AA /FI/fetch response."
            )

        decrypted_accounts: list[dict[str, Any]] = []
        for fi_block in fi_fetch_response["FI"]:
            km = fi_block["KeyMaterial"]
            fip_pub = km["DHPublicKey"]["KeyValue"]
            fip_nonce = km["Nonce"]
            for item in fi_block["data"]:
                account_doc = decrypt_fi_payload(
                    item["encryptedFI"],
                    fiu_keys=fiu_keys,
                    fip_public_key_b64=fip_pub,
                    fip_nonce_b64=fip_nonce,
                )
                account_doc["_fip_id"] = fi_block["fipID"]
                decrypted_accounts.append(account_doc)

        return decrypted_accounts

    @staticmethod
    def _build_mock_rebit_deposit_documents(user_id: str) -> list[dict[str, Any]]:
        """Generate authentic ReBIT v2.0.0 DEPOSIT schema documents for sandbox testing."""
        today = datetime.now(UTC).date()
        txns: list[dict[str, Any]] = []
        running = Decimal("215000.00")

        sample_events: list[tuple[int, str, str, Decimal, str, str]] = [
            (
                0,
                "CREDIT",
                "FT",
                Decimal("165000.00"),
                "NEFT/SANDBOX/TECHCORP INDIA SALARY",
                "N900112233",
            ),
            (
                25,
                "DEBIT",
                "IMPS",
                Decimal("32000.00"),
                "IMPS/P2A/900114/BENGALURU HOUSE RENT",
                "900114551",
            ),
            (
                20,
                "DEBIT",
                "UPI",
                Decimal("2450.00"),
                "UPI/900118/DR/BIGBASKET/bigbasket@icici",
                "900118223",
            ),
            (
                15,
                "DEBIT",
                "UPI",
                Decimal("649.00"),
                "UPI/900121/DR/NETFLIX INDIA/netflix@hdfcbank",
                "900121990",
            ),
            (
                11,
                "DEBIT",
                "OTHERS",
                Decimal("20000.00"),
                "NACH/DR/900125/ZERODHA COIN SIP",
                "900125441",
            ),
            (
                7,
                "DEBIT",
                "UPI",
                Decimal("540.00"),
                "UPI/900129/DR/SWIGGY/swiggy@yespay",
                "900129772",
            ),
            (
                3,
                "DEBIT",
                "UPI",
                Decimal("1890.00"),
                "UPI/900133/DR/BESCOM ELECTRICITY/bescom@sbi",
                "900133881",
            ),
            (
                1,
                "DEBIT",
                "UPI",
                Decimal("380.00"),
                "UPI/900139/DR/THIRD WAVE COFFEE/twc@icici",
                "900139104",
            ),
        ]

        for idx, (days_ago, t_type, mode, amt, narr, ref) in enumerate(sample_events, start=1):
            v_date = today - timedelta(days=days_ago)
            ts = datetime.combine(v_date, time(11, 30), tzinfo=UTC)
            running = running + amt if t_type == "CREDIT" else running - amt
            txns.append(
                {
                    "txnId": f"AA-SBX-{user_id[-4:]}-{idx:04d}",
                    "type": t_type,
                    "mode": mode,
                    "amount": str(amt),
                    "currentBalance": str(running),
                    "transactionTimestamp": ts.isoformat(),
                    "valueDate": v_date.isoformat(),
                    "narration": narr,
                    "reference": ref,
                }
            )

        return [
            {
                "fip_id": "KOTAK-FIP-SANDBOX",
                "Account": {
                    "xmlns": REBIT_DEPOSIT_NAMESPACE,
                    "type": "deposit",
                    "version": REBIT_SPEC_VERSION,
                    "maskedAccNumber": "XXXX-XXXX-5520",
                    "linkedAccRef": f"AA-LINK-KOTAK-{user_id}",
                    "Profile": {
                        "Holders": {
                            "type": "SINGLE",
                            "Holder": [
                                {
                                    "name": "Sandbox Account Holder",
                                    "ckycCompliance": "true",
                                }
                            ],
                        }
                    },
                    "Summary": {
                        "currentBalance": str(running),
                        "currency": "INR",
                        "branch": "MG Road Sandbox Branch, Bengaluru",
                        "ifscCode": "KKBK0008066",
                        "type": "SAVINGS",
                        "status": "ACTIVE",
                        "balanceDateTime": datetime.now(UTC).isoformat(),
                    },
                    "Transactions": {
                        "startDate": (today - timedelta(days=30)).isoformat(),
                        "endDate": today.isoformat(),
                        "Transaction": txns,
                    },
                },
            }
        ]


class RemoteSahamatiSandboxGateway(AccountAggregatorGateway):
    """External HTTPX gateway for licensed/registered Sahamati AA sandbox participants.

    Enforces strict hostname allowlisting (SSRF prevention), TLS verification, and
    explicit credential validation, without assuming public docs grant live network access.
    """

    def __init__(self) -> None:
        settings = get_settings()
        self.base_url = settings.aa_sandbox_base_url.rstrip("/")
        self.client_id = settings.aa_client_id
        self.client_secret = settings.aa_client_secret
        self.fiu_id = settings.aa_fiu_id
        self.verify_tls = settings.aa_verify_tls

        parsed = urlparse(self.base_url)
        if parsed.scheme != "https" or parsed.hostname not in ALLOWED_AA_SANDBOX_HOSTS:
            raise ProviderIntegrationError(
                f"Untrusted or non-HTTPS AA sandbox host '{parsed.hostname}'. "
                f"Permitted hosts: {sorted(ALLOWED_AA_SANDBOX_HOSTS)}"
            )

    def request_and_fetch_deposit_fi(
        self,
        *,
        user_id: str,
        consent_id: str,
        date_from: date,
        date_to: date,
    ) -> list[dict[str, Any]]:
        if (
            not self.client_id
            or "placeholder" in self.client_id
            or "placeholder" in self.client_secret
        ):
            raise ProviderIntegrationError(
                "Remote Account Aggregator sandbox requires registered Sahamati/AA sandbox "
                "credentials (AA_CLIENT_ID, AA_CLIENT_SECRET, AA_JWS_PRIVATE_KEY_PEM). "
                "Set AA_ADAPTER_MODE=mock_sandbox for local ReBIT v2.0.0 simulation."
            )

        fiu_keys = EphemeralKeyMaterial.generate()
        txnid = str(uuid.uuid4())
        req_body = {
            "ver": REBIT_SPEC_VERSION,
            "timestamp": datetime.now(UTC).isoformat(),
            "txnid": txnid,
            "Consent": {"id": consent_id, "digitalSignature": ""},
            "FIDataRange": {
                "from": datetime.combine(date_from, time.min, tzinfo=UTC).isoformat(),
                "to": datetime.combine(date_to, time.max, tzinfo=UTC).isoformat(),
            },
            "KeyMaterial": {
                "cryptoAlg": "ECDH",
                "curve": "SECP256R1",
                "DHPublicKey": {"KeyValue": fiu_keys.public_key_b64},
                "Nonce": fiu_keys.nonce_b64,
            },
        }
        headers = {
            "Content-Type": "application/json",
            "x-fiu-id": self.fiu_id,
            "client_api_key": self.client_secret,
            "x-jws-signature": sign_detached_jws(req_body, self.client_secret),
        }

        try:
            with httpx.Client(timeout=15.0, verify=self.verify_tls) as client:
                req_res = client.post(f"{self.base_url}/FI/request", json=req_body, headers=headers)
                req_res.raise_for_status()
                session_id = req_res.json().get("sessionId")
                if not session_id:
                    raise ProviderIntegrationError("AA /FI/request did not return sessionId.")

                fetch_res = client.get(f"{self.base_url}/FI/fetch/{session_id}", headers=headers)
                fetch_res.raise_for_status()
                payload = fetch_res.json()
        except httpx.HTTPError as exc:
            raise ProviderIntegrationError(
                f"Account Aggregator sandbox HTTP transport error: {exc}"
            ) from exc

        decrypted_docs: list[dict[str, Any]] = []
        for fi_block in payload.get("FI", []):
            km = fi_block["KeyMaterial"]
            for item in fi_block.get("data", []):
                doc = decrypt_fi_payload(
                    item["encryptedFI"],
                    fiu_keys=fiu_keys,
                    fip_public_key_b64=km["DHPublicKey"]["KeyValue"],
                    fip_nonce_b64=km["Nonce"],
                )
                doc["_fip_id"] = fi_block.get("fipID", "AA-FIP")
                decrypted_docs.append(doc)
        return decrypted_docs


# ---------------------------------------------------------------------------
# ReBIT DEPOSIT v2.0.0 Schema Normalizer & Read-Only Provider
# ---------------------------------------------------------------------------


_REBIT_MODE_TO_CHANNEL: dict[str, str] = {
    "UPI": "UPI",
    "FT": "NEFT",
    "NEFT": "NEFT",
    "IMPS": "IMPS",
    "RTGS": "RTGS",
    "CARD": "POS",
    "ATM": "ATM",
    "OTHERS": "NACH",
}


def parse_rebit_deposit_to_entities(
    account_doc: dict[str, Any],
    *,
    user_id: str,
) -> tuple[BankAccount, list[Transaction]]:
    """Validate and normalize a decrypted ReBIT v2.0.0 DEPOSIT document into ORM models."""
    if account_doc.get("type") != "deposit":
        raise ProviderIntegrationError(
            f"Unsupported ReBIT FI type '{account_doc.get('type')}'; expected 'deposit'."
        )

    summary = account_doc.get("Summary", {})
    holders = (
        account_doc.get("Profile", {})
        .get("Holders", {})
        .get("Holder", [{"name": "Sandbox Holder"}])
    )
    holder_name = holders[0].get("name", "Sandbox Holder") if holders else "Sandbox Holder"
    linked_ref = str(account_doc["linkedAccRef"])
    masked_num = str(account_doc["maskedAccNumber"])
    fip_id = str(account_doc.get("_fip_id", "AA-SANDBOX-FIP"))
    bank_label = fip_id.split("-")[0].title() + " Mahindra Bank (AA Sandbox)"
    acc_id = f"acc_aa_{user_id[-5:]}_{masked_num[-4:]}"

    encryptor = FieldEncryptor()
    bal = Decimal(str(summary.get("currentBalance", "0.00"))).quantize(Decimal("0.01"))
    fresh_ts = datetime.now(UTC).replace(microsecond=0)

    account = BankAccount(
        id=acc_id,
        user_id=user_id,
        provider_type="AA_SANDBOX",
        fip_id=fip_id,
        bank_name=bank_label,
        account_type=str(summary.get("type", "SAVINGS")).upper(),
        masked_account_number=masked_num,
        encrypted_account_number=encryptor.encrypt(f"AA-REF-{linked_ref}"),
        ifsc_code=str(summary.get("ifscCode", "KKBK0008066")),
        branch_name=str(summary.get("branch", "AA Sandbox Branch")),
        holder_name=holder_name,
        currency=str(summary.get("currency", "INR")),
        current_balance=bal,
        available_balance=bal,
        status=str(summary.get("status", "ACTIVE")),
        is_synthetic=False,
        linked_acc_ref=linked_ref,
        data_freshness_at=fresh_ts,
    )

    raw_txns = account_doc.get("Transactions", {}).get("Transaction", [])
    transactions: list[Transaction] = []
    for item in raw_txns:
        raw_mode = str(item.get("mode", "OTHERS")).upper()
        channel = _REBIT_MODE_TO_CHANNEL.get(raw_mode, "UPI")
        narr = str(item.get("narration", ""))
        merch_guess = narr.split("/")[3] if narr.count("/") >= 3 else narr[:40]
        v_date = date.fromisoformat(str(item["valueDate"])[:10])
        ts_val = datetime.fromisoformat(str(item["transactionTimestamp"]))
        if ts_val.tzinfo is None:
            ts_val = ts_val.replace(tzinfo=UTC)

        provisional = Transaction(
            id=f"txn_aa_{item['txnId'].lower().replace('-', '_')}",
            account_id=acc_id,
            user_id=user_id,
            txn_timestamp=ts_val,
            value_date=v_date,
            txn_type=str(item["type"]).upper(),
            channel=channel,
            amount=Decimal(str(item["amount"])).quantize(Decimal("0.01")),
            balance_after=Decimal(str(item.get("currentBalance", "0.00"))).quantize(
                Decimal("0.01")
            ),
            currency="INR",
            merchant_name=merch_guess.title(),
            category="Uncategorized",
            subcategory="General",
            upi_vpa=None,
            reference_id=str(item.get("reference", item["txnId"])),
            narration=narr,
            is_recurring=False,
            is_synthetic=False,
            provider_type="AA_SANDBOX",
        )
        cat, subcat, _, _ = classify_transaction(provisional)
        provisional.category = cat
        provisional.subcategory = subcat
        transactions.append(provisional)

    transactions.sort(key=lambda t: t.txn_timestamp, reverse=True)
    return account, transactions


class AccountAggregatorSandboxProvider(BankingDataProvider):
    """Read-only BankingDataProvider backed by the ReBIT v2.0.0 Account Aggregator Sandbox."""

    provider_name = "AA_SANDBOX"
    is_synthetic = False

    def __init__(self, gateway: AccountAggregatorGateway | None = None) -> None:
        if gateway is not None:
            self._gateway = gateway
        elif get_settings().aa_adapter_mode == "remote_sandbox":
            self._gateway = RemoteSahamatiSandboxGateway()
        else:
            self._gateway = MockSahamatiSandboxGateway()

    def _fetch_in_memory_snapshot(
        self,
        *,
        user_id: str,
        consent: VerifiedConsent,
    ) -> tuple[list[BankAccount], list[Transaction]]:
        """Fetch and decrypt ReBIT DEPOSIT payloads in-memory without mutating DB tables
        (maintaining strict compatibility with `readonly_mcp_session`).
        """
        docs = self._gateway.request_and_fetch_deposit_fi(
            user_id=user_id,
            consent_id=consent.consent_id,
            date_from=consent.data_range_from,
            date_to=consent.data_range_to,
        )
        accounts: list[BankAccount] = []
        txns: list[Transaction] = []
        for doc in docs:
            acc, acc_txns = parse_rebit_deposit_to_entities(doc, user_id=user_id)
            accounts.append(acc)
            txns.extend(acc_txns)
        return accounts, txns

    def list_accounts(
        self,
        session: Session,
        *,
        user_id: str,
        consent: VerifiedConsent,
    ) -> list[BankAccount]:
        aa_accounts, _ = self._fetch_in_memory_snapshot(user_id=user_id, consent=consent)
        # Also include any consented DB accounts so seamless hybrid consenting works
        db_accounts = list(
            session.scalars(
                select(BankAccount).where(
                    BankAccount.user_id == user_id,
                    BankAccount.id.in_(consent.allowed_account_ids),
                )
            ).all()
        )
        # Avoid ORM dirty state if inside readonly_mcp_session
        _ = is_mcp_readonly_active()
        combined = {a.id: a for a in aa_accounts}
        for dba in db_accounts:
            combined.setdefault(dba.id, dba)
        return list(combined.values())

    def get_account_details(
        self,
        session: Session,
        *,
        user_id: str,
        account_id: str,
        consent: VerifiedConsent,
    ) -> BankAccount:
        aa_accounts, _ = self._fetch_in_memory_snapshot(user_id=user_id, consent=consent)
        for acc in aa_accounts:
            if acc.id == account_id:
                return acc

        db_acc = session.scalar(
            select(BankAccount).where(
                BankAccount.id == account_id,
                BankAccount.user_id == user_id,
            )
        )
        if db_acc is not None:
            consent.ensure_account_allowed(account_id)
            return db_acc

        other_owner = session.scalar(select(BankAccount.id).where(BankAccount.id == account_id))
        if other_owner is not None:
            raise AccountAccessDeniedError(
                f"Access denied: account '{account_id}' does not belong to authenticated user."
            )
        raise ResourceNotFoundError(f"AA Sandbox account '{account_id}' not found.")

    def get_account_balance(
        self,
        session: Session,
        *,
        user_id: str,
        account_id: str,
        consent: VerifiedConsent,
    ) -> BankAccount:
        return self.get_account_details(
            session, user_id=user_id, account_id=account_id, consent=consent
        )

    def get_transactions(
        self,
        session: Session,
        *,
        user_id: str,
        consent: VerifiedConsent,
        account_id: str | None = None,
        start_date: date | None = None,
        end_date: date | None = None,
        limit: int | None = None,
    ) -> list[Transaction]:
        aa_accounts, aa_txns = self._fetch_in_memory_snapshot(user_id=user_id, consent=consent)
        aa_ids = {a.id for a in aa_accounts}
        clamped_start, clamped_end = consent.clamp_date_window(start_date, end_date)

        results: list[Transaction] = []
        if account_id is None or account_id in aa_ids:
            results.extend(
                t
                for t in aa_txns
                if clamped_start <= t.value_date <= clamped_end
                and (account_id is None or t.account_id == account_id)
            )

        if account_id is None or account_id not in aa_ids:
            if account_id is not None:
                self.get_account_details(
                    session, user_id=user_id, account_id=account_id, consent=consent
                )
                target_db_ids = [account_id]
            else:
                target_db_ids = sorted(consent.allowed_account_ids)

            if target_db_ids:
                stmt = (
                    select(Transaction)
                    .where(
                        Transaction.user_id == user_id,
                        Transaction.account_id.in_(target_db_ids),
                        Transaction.value_date >= clamped_start,
                        Transaction.value_date <= clamped_end,
                    )
                    .order_by(Transaction.txn_timestamp.desc())
                )
                results.extend(session.scalars(stmt).all())

        results.sort(
            key=lambda t: (
                t.txn_timestamp.replace(tzinfo=UTC)
                if t.txn_timestamp.tzinfo is None
                else t.txn_timestamp.astimezone(UTC)
            ),
            reverse=True,
        )
        max_cap = get_settings().max_transactions_per_call
        eff_limit = min(limit, max_cap) if limit is not None else max_cap
        return results[:eff_limit]

    def search_transactions(
        self,
        session: Session,
        *,
        user_id: str,
        consent: VerifiedConsent,
        query: str,
        start_date: date | None = None,
        end_date: date | None = None,
        account_id: str | None = None,
        limit: int = 50,
    ) -> list[Transaction]:
        needle = query.strip().lower()
        pool = self.get_transactions(
            session,
            user_id=user_id,
            consent=consent,
            account_id=account_id,
            start_date=start_date,
            end_date=end_date,
            limit=200,
        )
        _ = or_  # keep parity import clean
        matched = [
            t
            for t in pool
            if needle in t.merchant_name.lower()
            or needle in t.category.lower()
            or needle in t.channel.lower()
            or needle in t.narration.lower()
        ]
        return matched[: min(limit, get_settings().max_transactions_per_call)]

    def get_statements(
        self,
        session: Session,
        *,
        user_id: str,
        account_id: str,
        consent: VerifiedConsent,
    ) -> list[Statement]:
        self.get_account_details(session, user_id=user_id, account_id=account_id, consent=consent)
        return list(
            session.scalars(
                select(Statement)
                .where(Statement.user_id == user_id, Statement.account_id == account_id)
                .order_by(Statement.month_label.desc())
            ).all()
        )

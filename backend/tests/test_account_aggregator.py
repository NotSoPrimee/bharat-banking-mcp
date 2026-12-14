"""Phase 7 tests: ReBIT v2.0.0 Account Aggregator sandbox, ECDH+AES-GCM, detached JWS, and SSRF guard."""

from __future__ import annotations

import inspect

import pytest
from cryptography.exceptions import InvalidTag
from sqlalchemy.orm import Session

from app.consent.service import ConsentService
from app.core.config import Settings
from app.core.exceptions import ProviderIntegrationError
from app.mcp.server import (
    mcp_auth_context,
    tool_analyse_monthly_spending,
    tool_list_accounts,
    tool_search_transactions,
)
from app.providers.account_aggregator import (
    AccountAggregatorSandboxProvider,
    EphemeralKeyMaterial,
    MockSahamatiSandboxGateway,
    RemoteSahamatiSandboxGateway,
    decrypt_fi_payload,
    encrypt_fi_payload,
    sign_detached_jws,
    verify_detached_jws,
)
from app.providers.synthetic import DEMO_PRIMARY_USER_ID
from app.security.auth import ALL_READONLY_SCOPES


def test_ecdh_aes256_gcm_fi_encryption_roundtrip_and_tamper_detection() -> None:
    fiu_keys = EphemeralKeyMaterial.generate()
    fip_keys = EphemeralKeyMaterial.generate()
    sample_deposit = {
        "type": "deposit",
        "version": "2.0.0",
        "maskedAccNumber": "XXXX-XXXX-5520",
        "Summary": {"currentBalance": "215000.00", "currency": "INR"},
    }

    encrypted = encrypt_fi_payload(
        sample_deposit,
        fip_keys=fip_keys,
        fiu_public_key_b64=fiu_keys.public_key_b64,
    )
    assert "215000.00" not in encrypted

    decrypted = decrypt_fi_payload(
        encrypted,
        fiu_keys=fiu_keys,
        fip_public_key_b64=fip_keys.public_key_b64,
        fip_nonce_b64=fip_keys.nonce_b64,
    )
    assert decrypted == sample_deposit

    # Wrong recipient keypair cannot decrypt FIP payload
    attacker_keys = EphemeralKeyMaterial.generate()
    with pytest.raises(InvalidTag):
        decrypt_fi_payload(
            encrypted,
            fiu_keys=attacker_keys,
            fip_public_key_b64=fip_keys.public_key_b64,
            fip_nonce_b64=fip_keys.nonce_b64,
        )


def test_detached_jws_signature_verification() -> None:
    payload = {"ver": "2.0.0", "txnid": "1234", "Consent": {"id": "cons_abc"}}
    secret = "rebit-jws-shared-test-secret-32bytes-minimum"
    sig = sign_detached_jws(payload, secret)
    assert ".." in sig
    assert verify_detached_jws(payload, sig, secret) is True

    tampered = {**payload, "Consent": {"id": "cons_escalated"}}
    assert verify_detached_jws(tampered, sig, secret) is False


def test_aa_sandbox_provider_is_interchangeable_with_mcp_tools_and_readonly(
    db_session: Session,
    aarav_mcp_token: str,
) -> None:
    # Verify AccountAggregatorSandboxProvider has zero write methods
    forbidden = ("create", "update", "delete", "transfer", "pay", "send", "withdraw", "mutate")
    public_methods = [
        name
        for name, _ in inspect.getmembers(
            AccountAggregatorSandboxProvider, predicate=inspect.isfunction
        )
        if not name.startswith("_")
    ]
    for method_name in public_methods:
        assert not method_name.startswith(forbidden)

    # Switch user consent to AA_SANDBOX provider and invoke MCP tools seamlessly
    ConsentService.create_consent(
        db_session,
        user_id=DEMO_PRIMARY_USER_ID,
        allowed_account_ids=["acc_syn_hdfc_001"],
        scopes=sorted(ALL_READONLY_SCOPES),
        provider_type="AA_SANDBOX",
    )

    with mcp_auth_context(aarav_mcp_token):
        accounts_res = tool_list_accounts()
        accounts = accounts_res["data"]["accounts"]
        aa_banks = [a for a in accounts if a["provider_type"] == "AA_SANDBOX"]
        assert len(aa_banks) == 1
        assert aa_banks[0]["is_synthetic"] is False
        assert "Kotak" in aa_banks[0]["bank_name"]

        search_res = tool_search_transactions("Netflix", date_range="30d")
        assert search_res["data"]["matched_count"] >= 1

        monthly = tool_analyse_monthly_spending()
        assert monthly["data"]["total_income"] >= 165000.0


def test_remote_aa_gateway_blocks_ssrf_and_missing_fiu_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Arbitrary internal metadata / untrusted host blocked (SSRF protection)
    import app.providers.account_aggregator as aa_mod

    bad_host_settings = Settings(
        aa_adapter_mode="remote_sandbox",
        aa_sandbox_base_url="https://169.254.169.254/latest/meta-data",
    )
    monkeypatch.setattr(aa_mod, "get_settings", lambda: bad_host_settings)
    with pytest.raises(ProviderIntegrationError, match="Untrusted or non-HTTPS"):
        RemoteSahamatiSandboxGateway()

    # 2. Non-HTTPS plain HTTP rejected
    http_settings = Settings(
        aa_adapter_mode="remote_sandbox",
        aa_sandbox_base_url="http://api.sandbox.sahamati.org.in/fiu/v2",
    )
    monkeypatch.setattr(aa_mod, "get_settings", lambda: http_settings)
    with pytest.raises(ProviderIntegrationError, match="Untrusted or non-HTTPS"):
        RemoteSahamatiSandboxGateway()

    # 3. Allowlisted host with placeholder credentials fails closed cleanly
    unconfigured_settings = Settings(
        aa_adapter_mode="remote_sandbox",
        aa_sandbox_base_url="https://api.sandbox.sahamati.org.in/fiu/v2",
        aa_client_id="sandbox_client_id_placeholder",
        aa_client_secret="sandbox_client_secret_placeholder",
    )
    monkeypatch.setattr(aa_mod, "get_settings", lambda: unconfigured_settings)
    gw = RemoteSahamatiSandboxGateway()
    mock_gw = MockSahamatiSandboxGateway()
    assert mock_gw is not None
    with pytest.raises(ProviderIntegrationError, match="requires registered Sahamati"):
        gw.request_and_fetch_deposit_fi(
            user_id=DEMO_PRIMARY_USER_ID,
            consent_id="cons_123",
            date_from=aa_mod.date(2026, 11, 1),
            date_to=aa_mod.date(2026, 12, 1),
        )

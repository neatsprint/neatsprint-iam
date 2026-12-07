from __future__ import annotations

from types import SimpleNamespace
from uuid import uuid4

import pyotp
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from neatsprint_lib.errors import ApiError

from neatsprint_iam.security.mfa_crypto import seal_secret, unseal_secret
from neatsprint_iam.services.mfa import (
    create_challenge_token,
    generate_recovery_codes,
    match_recovery_code,
    qr_svg,
    required_for_roles,
    verify_challenge_token,
    verify_totp,
)
from neatsprint_iam.settings import Settings

KEY = "dev-iam-mfa-key-0000000000000000"


def _request() -> SimpleNamespace:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    public_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    state = SimpleNamespace(private_key=private_pem, public_key=public_pem, jwt_kid="test")
    return SimpleNamespace(app=SimpleNamespace(state=state))


def test_secret_sealing_roundtrip() -> None:
    secret = pyotp.random_base32()
    ciphertext, nonce = seal_secret(secret, KEY)

    assert secret.encode() not in ciphertext
    assert unseal_secret(ciphertext, nonce, KEY) == secret


def test_sealing_requires_a_configured_key() -> None:
    with pytest.raises(ApiError) as info:
        seal_secret("secret", None)

    assert info.value.status == 503
    assert info.value.code == "mfa_unavailable"


def test_totp_verification_and_replay_guard() -> None:
    secret = pyotp.random_base32()
    code = pyotp.TOTP(secret).now()

    step = verify_totp(secret, code, None)
    assert step is not None
    assert verify_totp(secret, code, step) is None  # the same step cannot be replayed


def test_invalid_totp_is_rejected() -> None:
    secret = pyotp.random_base32()
    assert verify_totp(secret, "000000", None) is None
    assert verify_totp(secret, "not-a-code", None) is None


def test_recovery_codes_are_single_use() -> None:
    codes, hashes = generate_recovery_codes(3)
    assert len(codes) == 3
    assert all("-" in code for code in codes)

    remaining = match_recovery_code(hashes, codes[1].replace("-", ""))
    assert remaining is not None
    assert len(remaining) == 2
    assert match_recovery_code(remaining, codes[1]) is None  # already consumed


def test_required_for_roles_uses_the_configured_set() -> None:
    settings = Settings(mfa_required_roles="OWNER,ADMIN")

    assert required_for_roles(["OWNER"], settings)
    assert required_for_roles(["ADMIN", "MEMBER"], settings)
    assert not required_for_roles(["MANAGER", "MEMBER"], settings)


def test_challenge_token_roundtrip_and_audience() -> None:
    settings = Settings(mfa_challenge_minutes=5)
    request = _request()
    user_id, tenant_id = uuid4(), uuid4()

    token, expires_in = create_challenge_token(request, user_id, tenant_id, settings)

    assert expires_in == 300
    assert verify_challenge_token(request, token, settings) == (user_id, tenant_id)

    settings.jwt_audience = "something-else"
    with pytest.raises(ApiError) as info:
        verify_challenge_token(request, token, settings)
    assert info.value.status == 401
    assert info.value.code == "mfa_token_expired"


def test_qr_svg_is_an_svg() -> None:
    svg = qr_svg("otpauth://totp/NeatSprint:test?secret=ABC")
    assert "<svg" in svg
    assert "</svg>" in svg

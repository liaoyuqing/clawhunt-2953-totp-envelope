"""Unit tests for the TOTP helpers and the envelope-encryption boundary."""

from __future__ import annotations

import base64
import uuid

import pyotp
import pytest
from pydantic import ValidationError

from app.config import Settings
from app.crypto.envelope import (
    EnvelopeError,
    SealedSecret,
    open_pending,
    open_secret,
    seal_pending,
    seal_secret,
)
from app.crypto.kms import KmsError, LocalKmsStub, build_kms, build_pending_kms
from app.services.totp import (
    SECRET_BASE32_LENGTH,
    TotpCodeInvalid,
    TotpCodeReused,
    generate_secret,
    provisioning_uri,
    verify_code,
)

AT_TIME = 1_700_000_000
TEST_KEK = bytes(range(32))


def test_generate_secret_is_160_bits_of_base32() -> None:
    secret = generate_secret()
    assert len(secret) == SECRET_BASE32_LENGTH == 32
    assert len(base64.b32decode(secret)) == 20
    assert generate_secret() != generate_secret()


def test_provisioning_uri_carries_issuer_and_label() -> None:
    secret = generate_secret()
    uri = provisioning_uri(secret, "acme", "member.one", "会员空间平台")
    assert uri.startswith("otpauth://totp/")
    assert "issuer=%E4%BC%9A%E5%91%98%E7%A9%BA%E9%97%B4%E5%B9%B3%E5%8F%B0" in uri
    assert f"secret={secret}" in uri


def test_verify_code_accepts_previous_current_and_next_step() -> None:
    secret = generate_secret()
    step = AT_TIME // 30
    totp = pyotp.TOTP(secret)
    assert verify_code(secret, totp.at(step * 30), at_time=AT_TIME) == step
    assert verify_code(secret, totp.at((step - 1) * 30), at_time=AT_TIME) == step - 1
    assert verify_code(secret, totp.at((step + 1) * 30), at_time=AT_TIME) == step + 1
    with pytest.raises(TotpCodeInvalid):
        verify_code(secret, totp.at((step + 2) * 30), at_time=AT_TIME)


def test_verify_code_rejects_older_step_and_malformed_input() -> None:
    secret = generate_secret()
    step = AT_TIME // 30
    code = pyotp.TOTP(secret).at(step * 30)
    with pytest.raises(TotpCodeReused):
        verify_code(secret, code, last_used_step=step + 1, at_time=AT_TIME)
    for bad in ("12345", "1234567", "abcdef", ""):
        with pytest.raises(TotpCodeInvalid):
            verify_code(secret, bad, at_time=AT_TIME)


def test_envelope_roundtrip_and_aad_binding() -> None:
    kms = LocalKmsStub(TEST_KEK, "local-kek-v1")
    user_id = uuid.uuid4()
    sealed = seal_secret("JBSWY3DPEHPK3PXP", user_id, kms)
    assert sealed.key_version == "local-kek-v1"
    assert "JBSWY3DPEHPK3PXP" not in sealed.secret_ciphertext
    assert "JBSWY3DPEHPK3PXP" not in sealed.data_key_ciphertext
    assert open_secret(sealed, user_id, kms) == "JBSWY3DPEHPK3PXP"

    with pytest.raises(EnvelopeError):
        open_secret(sealed, uuid.uuid4(), kms)


def test_envelope_rejects_tampering_and_unknown_key_version() -> None:
    kms = LocalKmsStub(TEST_KEK, "local-kek-v1")
    user_id = uuid.uuid4()
    sealed = seal_secret("JBSWY3DPEHPK3PXP", user_id, kms)
    raw = bytearray(base64.b64decode(sealed.secret_ciphertext))
    raw[-1] ^= 0x01
    tampered = SealedSecret(
        secret_ciphertext=base64.b64encode(bytes(raw)).decode("ascii"),
        data_key_ciphertext=sealed.data_key_ciphertext,
        key_version=sealed.key_version,
    )
    with pytest.raises(EnvelopeError):
        open_secret(tampered, user_id, kms)
    rotated = SealedSecret(
        secret_ciphertext=sealed.secret_ciphertext,
        data_key_ciphertext=sealed.data_key_ciphertext,
        key_version="local-kek-v2",
    )
    with pytest.raises(EnvelopeError):
        open_secret(rotated, user_id, kms)


def test_pending_domain_is_separate_from_stored_rows() -> None:
    settings = Settings(
        database_url="postgresql+psycopg://user:pass@localhost/db",
        redis_url="redis://localhost:6379/0",
        jwt_secret="x" * 32,
        kms_master_key_b64=base64.b64encode(TEST_KEK).decode("ascii"),
    )
    production = build_kms(settings)
    pending = build_pending_kms(settings)
    user_id = uuid.uuid4()
    value = "JBSWY3DPEHPK3PXP"

    sealed = seal_pending(value, user_id, pending)
    assert sealed.key_version == "local-kek-v1-pending"
    assert sealed.key_version != production.key_version
    assert open_pending(sealed, user_id, pending) == value
    with pytest.raises(EnvelopeError):
        open_pending(sealed, user_id, production)

    stored = seal_secret(value, user_id, production)
    assert stored.key_version == "local-kek-v1"
    with pytest.raises(EnvelopeError):
        open_secret(stored, user_id, pending)


def test_each_seal_uses_a_fresh_data_key() -> None:
    kms = LocalKmsStub(TEST_KEK, "local-kek-v1")
    user_id = uuid.uuid4()
    first = seal_secret("JBSWY3DPEHPK3PXP", user_id, kms)
    second = seal_secret("JBSWY3DPEHPK3PXP", user_id, kms)
    assert first.data_key_ciphertext != second.data_key_ciphertext
    assert first.secret_ciphertext != second.secret_ciphertext


def test_local_kms_rejects_unknown_version_and_bad_payload() -> None:
    kms = LocalKmsStub(TEST_KEK, "local-kek-v1")
    with pytest.raises(KmsError):
        kms.unwrap_data_key(kms.generate_data_key().wrapped, "local-kek-v2")
    with pytest.raises(KmsError):
        kms.unwrap_data_key("not-base64!!", "local-kek-v1")


def test_build_kms_rejects_unknown_backend_and_short_key() -> None:
    base = dict(
        database_url="postgresql+psycopg://user:pass@localhost/db",
        redis_url="redis://localhost:6379/0",
        jwt_secret="x" * 32,
        kms_master_key_b64=base64.b64encode(TEST_KEK).decode("ascii"),
    )
    with pytest.raises(KmsError):
        build_kms(Settings(**base, kms_backend="cloud-kms"))
    with pytest.raises(ValidationError):
        Settings(
            **{**base, "kms_master_key_b64": base64.b64encode(b"short").decode("ascii")}
        )


def test_settings_policy_parsing() -> None:
    settings = Settings(
        database_url="postgresql+psycopg://user:pass@localhost/db",
        redis_url="redis://localhost:6379/0",
        jwt_secret="x" * 32,
        kms_master_key_b64=base64.b64encode(TEST_KEK).decode("ascii"),
        totp_required_roles="sys_admin, executive ,ops_supervisor",
        totp_pending_ttl_seconds=600,
    )
    assert settings.required_roles == frozenset(
        {"sys_admin", "executive", "ops_supervisor"}
    )
    assert settings.is_totp_required_for(["member", "executive"]) is True
    assert settings.is_totp_required_for(["member"]) is False
    assert settings.totp_pending_ttl_seconds == 600


def test_settings_rejects_invalid_master_key() -> None:
    with pytest.raises(ValidationError):
        Settings(
            database_url="postgresql+psycopg://user:pass@localhost/db",
            redis_url="redis://localhost:6379/0",
            jwt_secret="x" * 32,
            kms_master_key_b64="not-valid-base64",
        )


@pytest.mark.parametrize(
    "raw",
    [b"\x00" * 32, b"A" * 32, b"short"],
    ids=["all-zero", "repeated-byte", "wrong-length"],
)
def test_local_kms_rejects_low_entropy_or_short_kek(raw: bytes) -> None:
    with pytest.raises(KmsError) as excinfo:
        LocalKmsStub(raw, "local-kek-v1")
    assert "urandom(32)" in str(excinfo.value)


def test_local_kms_accepts_high_entropy_kek() -> None:
    kms = LocalKmsStub(TEST_KEK, "local-kek-v1")
    key = kms.generate_data_key()
    assert len(key.plaintext) == 32
    assert kms.unwrap_data_key(key.wrapped, key.key_version) == key.plaintext


@pytest.mark.parametrize(
    "raw",
    [b"\x00" * 32, b"A" * 32, b"short"],
    ids=["all-zero", "repeated-byte", "wrong-length"],
)
def test_settings_rejects_low_entropy_master_key(raw: bytes) -> None:
    with pytest.raises(ValidationError):
        Settings(
            database_url="postgresql+psycopg://user:pass@localhost/db",
            redis_url="redis://localhost:6379/0",
            jwt_secret="x" * 32,
            kms_master_key_b64=base64.b64encode(raw).decode("ascii"),
        )

"""Envelope seal/open behaviour with a fixed in-memory KEK."""

from __future__ import annotations

import pytest

from app.crypto.envelope import (
    EnvelopeError,
    open_secret,
    seal_secret,
)

pytestmark = pytest.mark.unit


def test_seal_open_roundtrip_returns_the_secret(kms, user_id) -> None:
    sealed = seal_secret("JBSWY3DPEHPK3PXP", user_id, kms)
    assert "JBSWY3DPEHPK3PXP" not in sealed.secret_ciphertext
    assert open_secret(sealed, user_id, kms) == "JBSWY3DPEHPK3PXP"


def test_aad_binds_the_owning_user(kms, user_id, other_user_id) -> None:
    sealed = seal_secret("JBSWY3DPEHPK3PXP", user_id, kms)
    with pytest.raises(EnvelopeError):
        open_secret(sealed, other_user_id, kms)


def test_each_seal_uses_a_fresh_data_key(kms, user_id) -> None:
    first = seal_secret("JBSWY3DPEHPK3PXP", user_id, kms)
    second = seal_secret("JBSWY3DPEHPK3PXP", user_id, kms)
    assert first.secret_ciphertext != second.secret_ciphertext
    assert first.data_key_ciphertext != second.data_key_ciphertext


def test_empty_ciphertext_is_rejected_before_aes(kms, user_id) -> None:
    from app.crypto.envelope import SealedSecret

    sealed = SealedSecret("", "not-a-key", "unit-kek-v1")
    with pytest.raises(EnvelopeError) as excinfo:
        open_secret(sealed, user_id, kms)
    assert "inactive seal" in str(excinfo.value)


def test_tampered_ciphertext_is_rejected(kms, user_id) -> None:
    sealed = seal_secret("JBSWY3DPEHPK3PXP", user_id, kms)
    tampered = sealed.secret_ciphertext[:-1] + (
        "A" if sealed.secret_ciphertext[-1] != "A" else "B"
    )
    from app.crypto.envelope import SealedSecret

    with pytest.raises(EnvelopeError):
        open_secret(
            SealedSecret(tampered, sealed.data_key_ciphertext, sealed.key_version),
            user_id,
            kms,
        )
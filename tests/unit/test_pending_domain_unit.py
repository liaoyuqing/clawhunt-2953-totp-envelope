"""Pending setup and stored rows use separate derived KEK domains."""

from __future__ import annotations

import pytest

from app.crypto.envelope import (
    EnvelopeError,
    open_pending,
    open_secret,
    seal_pending,
    seal_secret,
)
from app.crypto.kms import build_kms, build_pending_kms

pytestmark = pytest.mark.unit


def test_pending_key_version_is_distinct(settings) -> None:
    production = build_kms(settings)
    pending = build_pending_kms(settings)
    assert pending.key_version.endswith("-pending")
    assert pending.key_version != production.key_version


def test_production_domain_cannot_open_pending_ciphertext(settings, user_id) -> None:
    pending = build_pending_kms(settings)
    production = build_kms(settings)
    sealed = seal_pending("JBSWY3DPEHPK3PXP", user_id, pending)
    with pytest.raises(EnvelopeError):
        open_secret(sealed, user_id, production)


def test_pending_domain_cannot_open_stored_ciphertext(settings, user_id) -> None:
    pending = build_pending_kms(settings)
    production = build_kms(settings)
    sealed = seal_secret("JBSWY3DPEHPK3PXP", user_id, production)
    with pytest.raises(EnvelopeError):
        open_pending(sealed, user_id, pending)


def test_each_domain_can_open_its_own_ciphertext(settings, user_id) -> None:
    pending = build_pending_kms(settings)
    production = build_kms(settings)
    pending_sealed = seal_pending("PENDING-SECRET", user_id, pending)
    stored_sealed = seal_secret("STORED-SECRET", user_id, production)
    assert open_pending(pending_sealed, user_id, pending) == "PENDING-SECRET"
    assert open_secret(stored_sealed, user_id, production) == "STORED-SECRET"

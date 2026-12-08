"""Password hashing uses salted scrypt and never stores the plaintext."""

from __future__ import annotations

import pytest

from app.models import User
from app.security import hash_password, verify_password

pytestmark = pytest.mark.unit


def test_hash_password_uses_salted_scrypt() -> None:
    password = "s3cret"
    first = hash_password(password)
    second = hash_password(password)
    assert not first.startswith(password)
    assert first.startswith("scrypt$16384$8$1$")
    assert first != second
    assert verify_password(password, first)
    assert verify_password(password, second)


def test_verify_password_rejects_wrong_and_malformed_values() -> None:
    encoded = hash_password("s3cret")
    assert verify_password("s3cret", encoded) is True
    assert verify_password("wrong-password", encoded) is False
    assert verify_password("s3cret", "not-a-scrypt-hash") is False


def test_password_hash_stored_on_user_is_not_plaintext() -> None:
    password = "s3cret"
    user = User(password_hash=hash_password(password))
    assert user.password_hash != password
    assert password not in user.password_hash
    assert verify_password(password, user.password_hash) is True

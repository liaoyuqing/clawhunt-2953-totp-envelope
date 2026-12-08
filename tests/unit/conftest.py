"""Fixtures for the offline unit subset.

These tests never open a PostgreSQL connection or a Redis connection. They
only exercise the cryptographic, TOTP, error and configuration boundaries.
"""

from __future__ import annotations

import base64
import uuid

import pytest

from app.config import Settings
from app.crypto.kms import LocalKmsStub

UNIT_KEK = bytes(range(32))
UNIT_KEK_B64 = base64.b64encode(UNIT_KEK).decode("ascii")
UNIT_KEY_VERSION = "unit-kek-v1"


@pytest.fixture()
def user_id() -> uuid.UUID:
    return uuid.UUID("11111111-2222-4333-8444-555555555555")


@pytest.fixture()
def other_user_id() -> uuid.UUID:
    return uuid.UUID("99999999-8888-4777-8666-555555555555")


@pytest.fixture()
def kms() -> LocalKmsStub:
    return LocalKmsStub(UNIT_KEK, UNIT_KEY_VERSION)


@pytest.fixture()
def settings() -> Settings:
    return Settings(
        app_env="test",
        database_url=("postgresql+psycopg" "://unit:unit@127.0.0.1:1/unit"),
        redis_url="redis://127.0.0.1:1/0",
        jwt_secret="unit-test-secret-value-with-enough-length",
        kms_master_key_b64=UNIT_KEK_B64,
    )
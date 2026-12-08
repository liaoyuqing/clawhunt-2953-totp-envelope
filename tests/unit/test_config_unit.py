"""Configuration parsing without a database or Redis connection."""

from __future__ import annotations

import base64

import pytest
from pydantic import ValidationError

from app.config import Settings

UNIT_KEK_B64 = base64.b64encode(bytes(range(32))).decode("ascii")

pytestmark = pytest.mark.unit


def _settings(**overrides) -> Settings:
    values = {
        "app_env": "test",
        "database_url": ("postgresql+psycopg" "://unit:unit@127.0.0.1:1/unit"),
        "redis_url": "redis://127.0.0.1:1/0",
        "jwt_secret": "unit-test-secret-value-with-enough-length",
        "kms_master_key_b64": UNIT_KEK_B64,
    }
    values.update(overrides)
    return Settings(**values)


def test_required_roles_are_trimmed_and_empty_entries_ignored() -> None:
    settings = _settings(totp_required_roles=" sys_admin, ,ops_supervisor ")
    assert settings.required_roles == frozenset({"sys_admin", "ops_supervisor"})


def test_required_role_match_is_case_sensitive_and_exact() -> None:
    settings = _settings(totp_required_roles="sys_admin,executive")
    assert settings.is_totp_required_for(["member", "executive"]) is True
    assert settings.is_totp_required_for(["SYS_ADMIN"]) is False


def test_defaults_keep_header_channel_off() -> None:
    settings = _settings()
    assert settings.allow_header_credentials is False
    assert settings.totp_pending_ttl_seconds == 600
    assert settings.totp_verify_window == 1


def test_low_entropy_master_key_is_rejected_at_settings_load() -> None:
    with pytest.raises(ValidationError):
        _settings(kms_master_key_b64=base64.b64encode(b"A" * 32).decode("ascii"))
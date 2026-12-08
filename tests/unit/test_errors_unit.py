"""Stable HTTP error mapping for the TOTP domain."""

from __future__ import annotations

import pytest

from app.errors import (
    invalid_totp_code,
    totp_code_reused,
    totp_required_role,
    totp_setup_expired,
)

pytestmark = pytest.mark.unit


def test_setup_expired_maps_to_400() -> None:
    error = totp_setup_expired()
    assert (error.status_code, error.code) == (400, "totp_setup_expired")


def test_invalid_code_maps_to_400() -> None:
    error = invalid_totp_code()
    assert (error.status_code, error.code) == (400, "invalid_totp_code")


def test_older_step_maps_to_400() -> None:
    error = totp_code_reused()
    assert (error.status_code, error.code) == (400, "totp_code_reused")


def test_required_role_maps_to_403() -> None:
    error = totp_required_role()
    assert (error.status_code, error.code) == (403, "totp_required_role")

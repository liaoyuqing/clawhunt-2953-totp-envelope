"""TOTP step matching and replay boundaries, without any I/O."""

from __future__ import annotations

import pyotp
import pytest

from app.services.totp import (
    TOTP_INTERVAL_SECONDS,
    TotpCodeInvalid,
    TotpCodeReused,
    generate_secret,
    verify_code,
)

pytestmark = pytest.mark.unit

AT_TIME = 1_700_000_000
BASE_STEP = AT_TIME // TOTP_INTERVAL_SECONDS


def _code(secret: str, step: int) -> str:
    return pyotp.TOTP(secret).at(step * TOTP_INTERVAL_SECONDS)


def test_current_step_code_is_accepted() -> None:
    secret = generate_secret()
    step = verify_code(secret, _code(secret, BASE_STEP), at_time=AT_TIME)
    assert step == BASE_STEP


def test_previous_and_next_step_are_accepted_in_window() -> None:
    secret = generate_secret()
    assert verify_code(
        secret, _code(secret, BASE_STEP - 1), at_time=AT_TIME, window=1
    ) == BASE_STEP - 1
    assert verify_code(
        secret, _code(secret, BASE_STEP + 1), at_time=AT_TIME, window=1
    ) == BASE_STEP + 1


def test_window_zero_rejects_neighbouring_step() -> None:
    secret = generate_secret()
    with pytest.raises(TotpCodeInvalid):
        verify_code(
            secret, _code(secret, BASE_STEP - 1), at_time=AT_TIME, window=0
        )


def test_older_step_is_rejected_after_a_newer_step_was_used() -> None:
    secret = generate_secret()
    with pytest.raises(TotpCodeReused):
        verify_code(
            secret,
            _code(secret, BASE_STEP),
            at_time=AT_TIME,
            last_used_step=BASE_STEP + 1,
        )


def test_same_step_is_still_accepted() -> None:
    secret = generate_secret()
    assert verify_code(
        secret,
        _code(secret, BASE_STEP),
        at_time=AT_TIME,
        last_used_step=BASE_STEP,
    ) == BASE_STEP


@pytest.mark.parametrize("code", ["", "12345", "1234567", "abcdef", None])
def test_malformed_code_is_rejected(code) -> None:
    secret = generate_secret()
    with pytest.raises(TotpCodeInvalid):
        verify_code(secret, code, at_time=AT_TIME)

"""KEK validation has no I/O and must fail closed."""

from __future__ import annotations

import pytest

from app.crypto.kek import KEK_BYTES, KekError, validate_kek_bytes

pytestmark = pytest.mark.unit


def test_valid_high_entropy_kek_is_returned_unchanged() -> None:
    raw = bytes(range(KEK_BYTES))
    assert validate_kek_bytes(raw) == raw


def test_kek_of_wrong_length_is_rejected() -> None:
    with pytest.raises(KekError) as excinfo:
        validate_kek_bytes(b"x" * (KEK_BYTES - 1))
    assert "exactly 32 bytes" in str(excinfo.value)


def test_all_zero_kek_is_rejected() -> None:
    with pytest.raises(KekError) as excinfo:
        validate_kek_bytes(b"\x00" * KEK_BYTES)
    assert "all-zero" in str(excinfo.value)


def test_repeated_single_byte_kek_is_rejected() -> None:
    with pytest.raises(KekError) as excinfo:
        validate_kek_bytes(b"A" * KEK_BYTES)
    assert "single repeated" in str(excinfo.value)


def test_low_distinct_byte_kek_is_rejected() -> None:
    raw = bytes(range(10)) * 3 + b"\x00\x00"
    with pytest.raises(KekError) as excinfo:
        validate_kek_bytes(raw)
    assert "insufficient entropy" in str(excinfo.value)
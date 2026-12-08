"""Validation for the key-encryption key used by the local KMS stub.

The local stub is deliberately strict: a KEK must be exactly 32 bytes and
must contain at least 16 distinct byte values.  This rejects all-zero,
repeated-byte and other obvious low-entropy values before any ciphertext is
produced.  A production deployment replaces the local stub with a cloud KMS
or HSM and no longer supplies this variable.
"""

from __future__ import annotations

KEK_BYTES = 32
KEK_MIN_DISTINCT_BYTES = 16
KEK_GENERATION_COMMAND = (
    'python -c "import os,base64;print(base64.b64encode(os.urandom(32)).decode())"'
)


class KekError(ValueError):
    """Raised when a candidate local KEK is unusable."""


def validate_kek_bytes(raw: bytes) -> bytes:
    """Return raw when it is a 32-byte, high-entropy local KEK."""
    if len(raw) != KEK_BYTES:
        raise KekError(
            f"APP_KMS_MASTER_KEY_B64 must decode to exactly {KEK_BYTES} bytes; "
            f"generate a replacement with {KEK_GENERATION_COMMAND}"
        )
    distinct = len(set(raw))
    if distinct == 1:
        raise KekError(
            "APP_KMS_MASTER_KEY_B64 must not be all-zero or a single repeated "
            "byte; generate a replacement with " + KEK_GENERATION_COMMAND
        )
    if distinct < KEK_MIN_DISTINCT_BYTES:
        raise KekError(
            "APP_KMS_MASTER_KEY_B64 has insufficient entropy: "
            f"{distinct} distinct byte values, at least "
            f"{KEK_MIN_DISTINCT_BYTES} required; generate a replacement with "
            + KEK_GENERATION_COMMAND
        )
    return raw

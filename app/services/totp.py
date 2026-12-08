"""RFC 6238 TOTP helpers.

Parameters are fixed by the order: SHA-1, six digits, a thirty second step.
The verification window accepts the previous, current and next step so a
client clock within thirty seconds still works; every accepted step is
reported so the caller can persist it in ``last_used_step`` and reject replay.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import re
import time
from urllib.parse import quote, urlencode

import pyotp
import qrcode
from qrcode.constants import ERROR_CORRECT_M

TOTP_DIGITS = 6
TOTP_INTERVAL_SECONDS = 30
TOTP_DIGEST = hashlib.sha1
SECRET_BYTES = 160
SECRET_BASE32_LENGTH = 32  # 32 Base32 characters carry 160 bits
CODE_PATTERN = re.compile(r"^\d{6}$")


class TotpCodeInvalid(Exception):
    """The submitted code does not match any accepted time step."""


class TotpCodeReused(Exception):
    """The matched time step is older than the newest consumed step."""


def generate_secret() -> str:
    """Return a fresh 160-bit Base32 secret (32 characters)."""
    return pyotp.random_base32(length=SECRET_BASE32_LENGTH)


def _totp(secret: str) -> pyotp.TOTP:
    return pyotp.TOTP(
        secret,
        digits=TOTP_DIGITS,
        interval=TOTP_INTERVAL_SECONDS,
        digest=TOTP_DIGEST,
    )


def provisioning_uri(
    secret: str, org_code: str, login_name: str, issuer: str
) -> str:
    """Build the otpauth URI shown once by the setup endpoint.

    The label is exactly the organization code and login name joined by a
    colon, and the issuer travels in its own query parameter. Building the
    URI here keeps that label identical to the order contract instead of
    letting the library prefix it with the issuer.
    """
    label = quote(f"{org_code}:{login_name}", safe="")
    query = urlencode({"secret": secret, "issuer": issuer})
    return f"otpauth://totp/{label}?{query}"


def render_qr_png_base64(uri: str) -> str:
    """Render the provisioning URI as a PNG and return standard base64."""
    qr = qrcode.QRCode(
        version=None,
        error_correction=ERROR_CORRECT_M,
        box_size=6,
        border=2,
    )
    qr.add_data(uri)
    qr.make(fit=True)
    image = qr.make_image(fill_color="black", back_color="white")
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return base64.b64encode(buffer.getvalue()).decode("ascii")


def current_step(at_time: int | float | None = None) -> int:
    moment = time.time() if at_time is None else at_time
    return int(moment) // TOTP_INTERVAL_SECONDS


def verify_code(
    secret: str,
    code: str,
    *,
    last_used_step: int | None = None,
    at_time: int | float | None = None,
    window: int = 1,
) -> int:
    """Return the matched time step or raise a domain exception.

    Comparison uses ``hmac.compare_digest`` so a six digit guess cannot be
    distinguished by timing.  A step below ``last_used_step`` raises
    ``TotpCodeReused``; the same step is accepted so a code can be reused
    inside its thirty second window when the client clock is off by one step.
    """
    if not isinstance(code, str) or not CODE_PATTERN.match(code):
        raise TotpCodeInvalid
    base_step = current_step(at_time)
    totp = _totp(secret)
    offsets = [0]
    offsets.extend(-value for value in range(1, window + 1))
    offsets.extend(value for value in range(1, window + 1))
    for offset in offsets:
        step = base_step + offset
        expected = totp.at(step * TOTP_INTERVAL_SECONDS)
        if hmac.compare_digest(expected, code):
            if last_used_step is not None and step < last_used_step:
                raise TotpCodeReused
            return step
    raise TotpCodeInvalid

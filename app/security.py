"""Password hashing and stateless access tokens.

Passwords use ``hashlib.scrypt`` (stdlib, no third-party password SDK).  TOTP
codes are compared in constant time.  Access tokens are short-lived HS256
JWTs signed with ``JWT_SECRET``.

"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt

from app.config import Settings
from app.errors import invalid_token

SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
SCRYPT_MAXMEM = 64 * 1024 * 1024
TOKEN_ISSUER = "member-space-iam"


def hash_password(password: str) -> str:
    """Hash a password with a per-user salt; format is self-describing."""
    salt = os.urandom(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
        maxmem=SCRYPT_MAXMEM,
    )
    return "$".join(
        [
            "scrypt",
            str(SCRYPT_N),
            str(SCRYPT_R),
            str(SCRYPT_P),
            base64.b64encode(salt).decode("ascii"),
            base64.b64encode(digest).decode("ascii"),
        ]
    )


def verify_password(password: str, encoded: str) -> bool:
    """Constant-time password check that never raises on malformed input."""
    try:
        scheme, n_raw, r_raw, p_raw, salt_raw, digest_raw = encoded.split("$")
        if scheme != "scrypt":
            return False
        n, r, p = int(n_raw), int(r_raw), int(p_raw)
        if not (1024 <= n <= 262144 and 1 <= r <= 16 and 1 <= p <= 4):
            return False
        salt = base64.b64decode(salt_raw, validate=True)
        expected = base64.b64decode(digest_raw, validate=True)
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            dklen=len(expected),
            maxmem=SCRYPT_MAXMEM,
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)


def create_access_token(
    *,
    user_id: uuid.UUID,
    org_id: uuid.UUID,
    scope: str,
    settings: Settings,
) -> tuple[str, int]:
    """Return ``(token, ttl_seconds)`` for the given authorization scope."""
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(seconds=settings.jwt_ttl_seconds)
    payload = {
        "sub": str(user_id),
        "org": str(org_id),
        "scope": scope,
        "iss": TOKEN_ISSUER,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
        "jti": uuid.uuid4().hex,
    }
    token = jwt.encode(payload, settings.jwt_secret, algorithm="HS256")
    return token, settings.jwt_ttl_seconds


def decode_access_token(token: str, settings: Settings) -> dict[str, Any]:
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=["HS256"],
            issuer=TOKEN_ISSUER,
            options={"require": ["exp", "sub", "scope"]},
        )
    except jwt.PyJWTError as exc:
        raise invalid_token() from exc
    if not isinstance(payload, dict):
        raise invalid_token()
    return payload
"""Envelope encryption for the TOTP shared secret.

Two layers are stored side by side:

1. ``secret_ciphertext`` - AES-256-GCM ciphertext of the Base32 secret,
   encrypted with a per-row data key;
2. ``data_key_ciphertext`` - the data key wrapped by the KMS key identified
   by ``key_version``.

The AAD of the inner layer binds the owning ``user_id`` and the key version,
so a ciphertext copied to another user or another key version fails to open.
"""

from __future__ import annotations

import base64
import os
import uuid
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.crypto.kms import KmsClient, KmsError


class EnvelopeError(Exception):
    """The stored envelope cannot be opened."""


@dataclass(frozen=True)
class SealedSecret:
    """The three values persisted in ``user_totp``."""

    secret_ciphertext: str
    data_key_ciphertext: str
    key_version: str


def _aad(user_id: uuid.UUID, key_version: str) -> bytes:
    return f"user_totp:{user_id}:{key_version}".encode("utf-8")


def _pending_aad(user_id: uuid.UUID, key_version: str) -> bytes:
    return f"totp-pending:{user_id}:{key_version}".encode("utf-8")


def seal_secret(
    secret: str, user_id: uuid.UUID, kms: KmsClient
) -> SealedSecret:
    """Encrypt ``secret`` with a fresh data key and wrap that data key."""
    if not secret:
        raise ValueError("secret must not be empty")
    data_key = kms.generate_data_key()
    nonce = os.urandom(12)
    ciphertext = AESGCM(data_key.plaintext).encrypt(
        nonce,
        secret.encode("utf-8"),
        _aad(user_id, data_key.key_version),
    )
    return SealedSecret(
        secret_ciphertext=base64.b64encode(nonce + ciphertext).decode("ascii"),
        data_key_ciphertext=data_key.wrapped,
        key_version=data_key.key_version,
    )


def open_secret(
    sealed: SealedSecret, user_id: uuid.UUID, kms: KmsClient
) -> str:
    """Unwrap the data key and decrypt the secret.

    The plaintext exists only in this call frame; callers must not log it or
    put it in a response.

    """
    if (
        not sealed.secret_ciphertext.strip()
        or not sealed.data_key_ciphertext.strip()
    ):
        raise EnvelopeError("inactive seal")
    try:
        data_key = kms.unwrap_data_key(
            sealed.data_key_ciphertext, sealed.key_version
        )
        raw = base64.b64decode(sealed.secret_ciphertext, validate=True)
        if len(raw) <= 12:
            raise EnvelopeError("secret ciphertext is truncated")
        plaintext = AESGCM(data_key).decrypt(
            raw[:12],
            raw[12:],
            _aad(user_id, sealed.key_version),
        )
    except (InvalidTag, ValueError, KmsError) as exc:
        raise EnvelopeError("stored TOTP secret cannot be decrypted") from exc
    return plaintext.decode("utf-8")


def seal_pending(secret: str, user_id: uuid.UUID, kms: KmsClient) -> SealedSecret:
    """Encrypt the short-lived setup secret before it enters Redis."""
    if not secret:
        raise ValueError("secret must not be empty")
    data_key = kms.generate_data_key()
    nonce = os.urandom(12)
    ciphertext = AESGCM(data_key.plaintext).encrypt(
        nonce,
        secret.encode("utf-8"),
        _pending_aad(user_id, data_key.key_version),
    )
    return SealedSecret(
        secret_ciphertext=base64.b64encode(nonce + ciphertext).decode("ascii"),
        data_key_ciphertext=data_key.wrapped,
        key_version=data_key.key_version,
    )


def open_pending(
    sealed: SealedSecret, user_id: uuid.UUID, kms: KmsClient
) -> str:
    """Decrypt a pending setup secret; failures mean the state is unusable."""
    try:
        data_key = kms.unwrap_data_key(
            sealed.data_key_ciphertext, sealed.key_version
        )
        raw = base64.b64decode(sealed.secret_ciphertext, validate=True)
        if len(raw) <= 12:
            raise EnvelopeError("pending ciphertext is truncated")
        plaintext = AESGCM(data_key).decrypt(
            raw[:12],
            raw[12:],
            _pending_aad(user_id, sealed.key_version),
        )
    except (InvalidTag, ValueError, KmsError) as exc:
        raise EnvelopeError("pending TOTP secret cannot be decrypted") from exc
    return plaintext.decode("utf-8")

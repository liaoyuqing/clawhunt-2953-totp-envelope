"""Key-management boundary for envelope encryption.

The service only needs two operations from a KMS:

* ``generate_data_key`` - a fresh 256-bit data key plus its wrapped form;
* ``unwrap_data_key`` - recover the data key for an existing ``key_version``.

``LocalKmsStub`` implements both locally with AES-256-GCM and a key-encryption
key supplied through ``APP_KMS_MASTER_KEY_B64``.  A production deployment
replaces this class with a cloud KMS adapter (see README, "KMS integration").
"""

from __future__ import annotations

import base64
import os
from dataclasses import dataclass
from typing import Protocol

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.config import Settings
from app.crypto.kek import KEK_GENERATION_COMMAND, KekError, validate_kek_bytes


class KmsError(Exception):
    """Raised when a data key cannot be generated or unwrapped."""


@dataclass(frozen=True)
class DataKey:
    """A plaintext data key and its wrapped representation."""

    plaintext: bytes
    wrapped: str
    key_version: str



class KmsClient(Protocol):
    backend: str
    key_version: str

    def generate_data_key(self) -> DataKey:
        ...

    def unwrap_data_key(self, wrapped: str, key_version: str) -> bytes:
        ...


class LocalKmsStub:
    """Local AES-256-GCM key wrapping used for development and this delivery.

    The KEK comes from the environment and is never persisted.  It must be
    exactly 32 bytes with at least 16 distinct byte values; all-zero,
    repeated-byte and other obvious low-entropy values are rejected before
    any ciphertext is produced.  Each call to ``generate_data_key`` creates a
    new random 256-bit data key so that every secret has its own envelope.

    """

    backend = "local-stub"

    def __init__(self, master_key: bytes, key_version: str) -> None:
        try:
            validate_kek_bytes(master_key)
        except KekError as exc:
            raise KmsError(str(exc)) from exc
        self._kek = AESGCM(master_key)
        self.key_version = key_version

    def _aad(self, key_version: str) -> bytes:
        return f"member-space-kms:dek:{key_version}".encode("utf-8")

    def generate_data_key(self) -> DataKey:
        plaintext = os.urandom(32)
        nonce = os.urandom(12)
        ciphertext = self._kek.encrypt(
            nonce, plaintext, self._aad(self.key_version)
        )
        wrapped = base64.b64encode(nonce + ciphertext).decode("ascii")
        return DataKey(
            plaintext=plaintext,
            wrapped=wrapped,
            key_version=self.key_version,
        )

    def unwrap_data_key(self, wrapped: str, key_version: str) -> bytes:
        if key_version != self.key_version:
            raise KmsError("unknown key version")
        try:
            raw = base64.b64decode(wrapped, validate=True)
        except ValueError as exc:
            raise KmsError("wrapped data key is not valid base64") from exc
        if len(raw) <= 12:
            raise KmsError("wrapped data key is truncated")
        try:
            return self._kek.decrypt(
                raw[:12], raw[12:], self._aad(key_version)
            )
        except InvalidTag as exc:
            raise KmsError("wrapped data key failed authentication") from exc


PENDING_KEK_INFO = b"member-space/totp-pending/v1"
PENDING_KEY_VERSION_SUFFIX = "-pending"


def derive_pending_kek(master_key: bytes) -> bytes:
    """Derive the pending-setup KEK in a domain separate from stored rows."""
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"",
        info=PENDING_KEK_INFO,
    ).derive(master_key)


def _decode_master_key(settings: Settings) -> bytes:
    if settings.kms_backend != "local-stub":
        raise KmsError(
            "unsupported APP_KMS_BACKEND; the delivered build provides local-stub"
        )
    try:
        master_key = base64.b64decode(settings.kms_master_key_b64, validate=True)
    except Exception as exc:  # noqa: BLE001
        raise KmsError(
            "APP_KMS_MASTER_KEY_B64 is not valid base64; generate a "
            f"replacement with {KEK_GENERATION_COMMAND}"
        ) from exc
    try:
        validate_kek_bytes(master_key)
    except KekError as exc:
        raise KmsError(str(exc)) from exc
    return master_key


def build_kms(settings: Settings) -> KmsClient:
    """Build the KMS adapter used for confirmed ``user_totp`` rows.

    Only the local stub ships in this repository.  A cloud adapter must keep
    the same ``KmsClient`` contract and honour ``key_version`` so old rows
    stay decryptable after a rotation.

    """
    return LocalKmsStub(_decode_master_key(settings), settings.kms_key_version)


def build_pending_kms(settings: Settings) -> KmsClient:
    """Build the pending-setup adapter with a distinct KEK and key version."""
    pending_kek = derive_pending_kek(_decode_master_key(settings))
    return LocalKmsStub(
        pending_kek,
        f"{settings.kms_key_version}{PENDING_KEY_VERSION_SUFFIX}",
    )

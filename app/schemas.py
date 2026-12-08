"""Request and response models.

No response model contains the TOTP secret.  The setup response is the single
place where the secret leaves the process, and it only leaves inside the
otpauth URI that the user scans.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    org_code: str = Field(min_length=1, max_length=64)
    login_name: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)
    totp_code: str | None = Field(default=None, pattern=r"^\d{6}$")


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    scope: str
    totp_setup_required: bool


class MeResponse(BaseModel):
    id: uuid.UUID
    org_code: str
    login_name: str
    display_name: str | None
    roles: list[str]
    totp_enabled: bool
    totp_setup_required: bool


class TotpSetupResponse(BaseModel):
    otpauth_uri: str
    qr_png_base64: str
    issuer: str
    expires_in: int


class TotpConfirmRequest(BaseModel):
    code: str = Field(pattern=r"^\d{6}$")


class RecoveryCodeInfo(BaseModel):
    issued: int
    backend: str
    persisted: bool


class TotpConfirmResponse(BaseModel):
    totp_enabled: bool
    confirmed_at: datetime
    key_version: str
    last_used_step: int
    recovery_codes: RecoveryCodeInfo


class TotpDisableRequest(BaseModel):
    code: str | None = Field(default=None, pattern=r"^\d{6}$")
    password: str | None = Field(default=None, min_length=1, max_length=256)


class TotpDisableResponse(BaseModel):
    totp_enabled: bool
    disabled_at: datetime
"""Runtime configuration.

Every credential and connection string is read from the process environment at
startup.  The application has no secret defaults and never writes a secret to
disk, logs, or an error payload.
"""

from __future__ import annotations

import base64
from functools import lru_cache

from pydantic import AliasChoices, Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.crypto.kek import KEK_GENERATION_COMMAND, validate_kek_bytes


class Settings(BaseSettings):
    """Environment-backed settings.

    ``APP_TOTP_REQUIRED_ROLES`` is the policy switch required by the order: a
    comma separated list of role codes that must have TOTP enabled.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    app_env: str = Field(default="production", validation_alias="APP_ENV")
    database_url: str = Field(validation_alias="DATABASE_URL")
    redis_url: str = Field(validation_alias="REDIS_URL")

    jwt_secret: str = Field(min_length=32, validation_alias="JWT_SECRET")
    jwt_ttl_seconds: int = Field(
        default=1800, ge=60, le=86400, validation_alias="JWT_TTL_SECONDS"
    )

    totp_issuer: str = Field(
        default="会员空间平台",
        validation_alias=AliasChoices("APP_TOTP_ISSUER", "TOTP_ISSUER"),
    )
    totp_pending_ttl_seconds: int = Field(
        default=600,
        ge=30,
        le=3600,
        validation_alias=AliasChoices(
            "APP_TOTP_PENDING_TTL_SECONDS", "TOTP_PENDING_TTL_SECONDS"
        ),
    )
    totp_required_roles: str = Field(
        default="sys_admin,executive,ops_supervisor",
        validation_alias=AliasChoices(
            "APP_TOTP_REQUIRED_ROLES", "TOTP_REQUIRED_ROLES"
        ),
    )
    totp_verify_window: int = Field(
        default=1,
        ge=0,
        le=1,
        validation_alias=AliasChoices("APP_TOTP_VERIFY_WINDOW", "TOTP_VERIFY_WINDOW"),
    )

    allow_header_credentials: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "APP_TOTP_ALLOW_HEADER_CREDENTIALS", "TOTP_ALLOW_HEADER_CREDENTIALS"
        ),
    )

    kms_backend: str = Field(
        default="local-stub",
        validation_alias=AliasChoices("APP_KMS_BACKEND", "KMS_BACKEND"),
    )
    kms_key_version: str = Field(
        default="local-kek-v1",
        validation_alias=AliasChoices("APP_KMS_KEY_VERSION", "KMS_KEY_VERSION"),
    )
    kms_master_key_b64: str = Field(
        validation_alias=AliasChoices(
            "APP_KMS_MASTER_KEY_B64", "KMS_MASTER_KEY_B64"
        ),
    )
    recovery_code_count: int = Field(
        default=10,
        ge=1,
        le=50,
        validation_alias=AliasChoices(
            "APP_RECOVERY_CODE_COUNT", "RECOVERY_CODE_COUNT"
        ),
    )

    @field_validator("kms_master_key_b64")
    @classmethod
    def _validate_master_key(cls, value: str) -> str:
        try:
            raw = base64.b64decode(value, validate=True)
        except Exception as exc:  # noqa: BLE001 - translated to a config error
            raise ValueError(
                "APP_KMS_MASTER_KEY_B64 must be valid base64; generate a "
                f"replacement with {KEK_GENERATION_COMMAND}"
            ) from exc
        validate_kek_bytes(raw)
        return value

    @property
    def required_roles(self) -> frozenset[str]:
        """Role codes that must keep TOTP enabled."""
        return frozenset(
            value.strip()
            for value in self.totp_required_roles.split(",")
            if value.strip()
        )

    def is_totp_required_for(self, roles: list[str] | tuple[str, ...]) -> bool:
        return bool(self.required_roles.intersection(roles))


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()

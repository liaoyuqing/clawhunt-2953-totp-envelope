"""Login and current-user endpoints."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.crypto.envelope import EnvelopeError, SealedSecret, open_secret
from app.crypto.kms import KmsClient
from app.db import get_db
from app.dependencies import AuthContext, get_kms, require_session
from app.errors import AppError, totp_state_inconsistent
from app.models import Organization, User, UserTotp
from app.schemas import LoginRequest, LoginResponse, MeResponse
from app.security import create_access_token, hash_password, verify_password
from app.services.totp import TotpCodeInvalid, TotpCodeReused, verify_code

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/iam", tags=["iam"])

# Used to keep the failure path of an unknown login name close in cost to a
# wrong password. It is a hash of a random throw-away value.
_DUMMY_PASSWORD_HASH = hash_password("timing-equalizer-value")


@router.post("/auth/login", response_model=LoginResponse)
def login(
    payload: LoginRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    kms: KmsClient = Depends(get_kms),
) -> LoginResponse:
    """Authenticate and decide whether the account may receive a full session.

    A role listed in ``APP_TOTP_REQUIRED_ROLES`` that has not bound TOTP gets
    a ``totp_setup`` token. Such a token can only reach setup and confirm;
    the UI must route the user into the binding flow.
    """
    org = db.scalar(
        select(Organization).where(
            Organization.org_code == payload.org_code,
            Organization.deleted_at.is_(None),
        )
    )
    user = None
    if org is not None:
        user = db.scalar(
            select(User).where(
                User.org_id == org.id,
                User.login_name == payload.login_name,
                User.deleted_at.is_(None),
            )
        )
    password_ok = verify_password(
        payload.password,
        user.password_hash if user is not None else _DUMMY_PASSWORD_HASH,
    )
    if org is None or user is None or not password_ok:
        raise AppError(
            401,
            "invalid_credentials",
            "Organization code, login name or password is incorrect.",
        )

    record: UserTotp | None = None
    if user.totp_enabled:
        record = db.scalar(
            select(UserTotp).where(
                UserTotp.user_id == user.id,
                UserTotp.deleted_at.is_(None),
            )
        )
    envelope_ready = (
        record is not None
        and bool(record.secret_ciphertext.strip())
        and bool(record.data_key_ciphertext.strip())
    )
    if envelope_ready:
        assert record is not None
        if not payload.totp_code:
            raise AppError(
                401,
                "totp_required",
                "A TOTP code is required for this account.",
            )
        try:
            secret = open_secret(
                SealedSecret(
                    secret_ciphertext=record.secret_ciphertext,
                    data_key_ciphertext=record.data_key_ciphertext,
                    key_version=record.key_version,
                ),
                user.id,
                kms,
            )
        except EnvelopeError:
            logger.error("auth.login.envelope_unreadable user_id=%s", user.id)
            raise totp_state_inconsistent()
        try:
            step = verify_code(
                secret,
                payload.totp_code,
                last_used_step=record.last_used_step,
                window=settings.totp_verify_window,
            )
        except TotpCodeInvalid:
            raise AppError(401, "invalid_totp_code", "The TOTP code is not valid.")
        except TotpCodeReused:
            raise AppError(
                401,
                "totp_code_reused",
                "This TOTP code was already used. Wait for the next code.",
            )
        record.last_used_step = step
        db.commit()
        scope = "session"
        setup_required = False
    else:
        if user.totp_enabled:
            logger.warning(
                "auth.login.inactive_envelope user_id=%s", user.id
            )
        if settings.is_totp_required_for(list(user.roles or [])):
            scope = "totp_setup"
            setup_required = True
        else:
            scope = "session"
            setup_required = False

    token, expires_in = create_access_token(
        user_id=user.id,
        org_id=user.org_id,
        scope=scope,
        settings=settings,
    )
    logger.info(
        "auth.login.succeeded user_id=%s scope=%s", user.id, scope
    )
    return LoginResponse(
        access_token=token,
        expires_in=expires_in,
        scope=scope,
        totp_setup_required=setup_required,
    )


@router.get("/me", response_model=MeResponse)
def me(
    context: AuthContext = Depends(require_session),
    settings: Settings = Depends(get_settings),
) -> MeResponse:
    user = context.user
    return MeResponse(
        id=user.id,
        org_code=context.org.org_code,
        login_name=user.login_name,
        display_name=user.display_name,
        roles=list(user.roles or []),
        totp_enabled=user.totp_enabled,
        totp_setup_required=(
            settings.is_totp_required_for(list(user.roles or []))
            and not user.totp_enabled
        ),
    )

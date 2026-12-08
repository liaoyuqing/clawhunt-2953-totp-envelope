"""TOTP binding endpoints: setup, confirm and disable."""

from __future__ import annotations

import hmac
import json
import logging
from datetime import datetime, timezone

import redis
from fastapi import APIRouter, Body, Depends, Header, Response
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.crypto.envelope import (
    EnvelopeError,
    SealedSecret,
    open_pending,
    open_secret,
    seal_pending,
    seal_secret,
)
from app.crypto.kms import KmsClient
from app.db import get_db
from app.dependencies import AuthContext, get_auth_context, get_kms, get_pending_kms, require_session
from app.errors import (
    conflicting_disable_credentials,
    disable_credentials_required,
    invalid_password,
    invalid_totp_code,
    totp_already_enabled,
    totp_code_reused,
    totp_not_enabled,
    totp_required_role,
    totp_setup_expired,
)
from app.models import UserTotp
from app.redis_store import get_redis, pending_key
from app.schemas import (
    RecoveryCodeInfo,
    TotpConfirmRequest,
    TotpConfirmResponse,
    TotpDisableRequest,
    TotpDisableResponse,
    TotpSetupResponse,
)
from app.security import verify_password
from app.services.recovery import issue_recovery_codes
from app.services.totp import (
    TotpCodeInvalid,
    TotpCodeReused,
    generate_secret,
    provisioning_uri,
    render_qr_png_base64,
    verify_code,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/iam", tags=["totp"])


def _same_value(left: str, right: str) -> bool:
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


def _resolve_disable_credentials(
    payload: TotpDisableRequest | None,
    header_code: str | None,
    header_password: str | None,
) -> tuple[str, str]:
    """Resolve a DELETE credential from JSON body and header channels.

    Each field falls back independently, so a client may put both values in
    the body, both in headers, or split them.  Supplying a field in both
    places with different values is rejected rather than silently picking
    one; body values win only when the two channels agree.
    """
    body_code = (payload.code if payload else None) or None
    body_password = (payload.password if payload else None) or None
    if body_code and header_code and not _same_value(body_code, header_code):
        raise conflicting_disable_credentials()
    if (
        body_password
        and header_password
        and not _same_value(body_password, header_password)
    ):
        raise conflicting_disable_credentials()
    otp_code = body_code or header_code
    login_secret = body_password or header_password
    if not otp_code or not login_secret:
        raise disable_credentials_required()
    return otp_code, login_secret


@router.post("/me/totp/setup", response_model=TotpSetupResponse)
def setup_totp(
    response: Response, context: AuthContext = Depends(get_auth_context),
    settings: Settings = Depends(get_settings),
    pending_kms: KmsClient = Depends(get_pending_kms),
    redis_client: redis.Redis = Depends(get_redis),
) -> TotpSetupResponse | JSONResponse:
    """Create a pending 160-bit secret and return the otpauth URI and QR PNG.

    An encrypted pending record is written to Redis under
    ``totp:pending:{user_id}`` with a ten minute TTL. It is not yet enabled
    and it is not stored in the database. The response is the only place the
    plaintext secret is ever returned.
    """
    user = context.user
    if user.totp_enabled:
        raise totp_already_enabled()
    secret = generate_secret()
    uri = provisioning_uri(
        secret,
        context.org.org_code,
        user.login_name,
        settings.totp_issuer,
    )
    ttl = settings.totp_pending_ttl_seconds
    pending = pending_key(user.id)
    try:
        qr_png_base64 = render_qr_png_base64(uri)
        sealed = seal_pending(secret, user.id, pending_kms)
        pending_payload = {
            "v": 1,
            "key_version": sealed.key_version,
            "ciphertext": sealed.secret_ciphertext,
            "data_key_ciphertext": sealed.data_key_ciphertext,
            "org_code": context.org.org_code,
            "login_name": user.login_name,
            "issued_at": datetime.now(timezone.utc).isoformat(),
        }
        redis_client.set(pending, json.dumps(pending_payload), ex=ttl)
        logger.info(
            "totp.setup.issued user_id=%s ttl_seconds=%s", user.id, ttl
        )
        response.headers.update(
            {"Cache-Control": "no-store", "Pragma": "no-cache"}
        )
        return TotpSetupResponse(
            otpauth_uri=uri,
            qr_png_base64=qr_png_base64,
            issuer=settings.totp_issuer,
            expires_in=ttl,
        )
    except Exception:
        try:
            redis_client.delete(pending)
        except Exception:
            logger.warning(
                "totp.setup.pending_cleanup_failed user_id=%s",
                user.id,
                exc_info=True,
            )
        logger.warning("totp.setup.failed user_id=%s", user.id, exc_info=True)
        return JSONResponse(
            status_code=500,
            content={
                "code": "internal_error",
                "message": "TOTP setup could not be completed.",
            },
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
        )

@router.post("/me/totp/confirm", response_model=TotpConfirmResponse)
def confirm_totp(
    payload: TotpConfirmRequest,
    context: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    kms: KmsClient = Depends(get_kms), pending_kms: KmsClient = Depends(get_pending_kms),
    redis_client: redis.Redis = Depends(get_redis),
) -> TotpConfirmResponse:
    """Verify the pending secret, envelope-encrypt it and enable TOTP.

    A missing pending key means the ten minute window elapsed (or the flow was
    never started); the stable error code is ``totp_setup_expired`` with HTTP
    400. On success the plaintext secret is sealed and the Redis key removed.
    """
    user = context.user
    if user.totp_enabled:
        raise totp_already_enabled()
    raw = redis_client.get(pending_key(user.id))
    if raw is None:
        raise totp_setup_expired()
    try:
        pending = json.loads(raw)
        if pending.get("v") != 1:
            raise ValueError("unsupported pending payload version")
        ciphertext_value = pending.get("ciphertext")
        wrapped_key = pending.get("data_key_ciphertext")
        key_version = pending.get("key_version")
        if not all(
            isinstance(value, str) and value
            for value in (ciphertext_value, wrapped_key, key_version)
        ):
            raise ValueError("incomplete pending payload")
        secret_value = open_pending(
            SealedSecret(
                secret_ciphertext=ciphertext_value,
                data_key_ciphertext=wrapped_key,
                key_version=key_version,
            ),
            user.id,
            pending_kms,
        )
    except (ValueError, TypeError, AttributeError, KeyError, EnvelopeError) as exc:
        redis_client.delete(pending_key(user.id))
        logger.warning("totp.confirm.pending_payload_invalid user_id=%s", user.id)
        raise totp_setup_expired() from exc
    existing = db.scalar(
        select(UserTotp).where(
            UserTotp.user_id == user.id,
            UserTotp.deleted_at.is_(None),
        )
    )
    try:
        step = verify_code(
            secret_value,
            payload.code,
            last_used_step=(
                existing.last_used_step if existing is not None else None
            ),
            window=settings.totp_verify_window,
        )
    except TotpCodeInvalid:
        raise invalid_totp_code()
    except TotpCodeReused:
        raise totp_code_reused()
    if existing is not None:
        raise totp_already_enabled()
    sealed = seal_secret(secret_value, user.id, kms)
    del secret_value
    now = datetime.now(timezone.utc)
    record = UserTotp(
        org_id=user.org_id,
        site_id=user.site_id,
        user_id=user.id,
        secret_ciphertext=sealed.secret_ciphertext,
        data_key_ciphertext=sealed.data_key_ciphertext,
        key_version=sealed.key_version,
        confirmed_at=now,
        last_used_step=step,
        created_by=user.id,
    )
    db.add(record)
    user.totp_enabled = True
    _commit_binding(db, redis_client, pending_key(user.id))
    redis_client.delete(pending_key(user.id))
    try:
        issue = issue_recovery_codes(user.id, settings.recovery_code_count)
        recovery_info = RecoveryCodeInfo(
            issued=issue.count,
            backend=issue.backend,
            persisted=issue.persisted,
        )
    except Exception:
        # The binding is already committed; recovery codes are best effort.
        logger.warning(
            "totp.confirm.recovery_codes_failed user_id=%s",
            user.id,
            exc_info=True,
        )
        recovery_info = RecoveryCodeInfo(
            issued=0, backend="stub", persisted=False
        )
    logger.info(
        "totp.confirm.succeeded user_id=%s key_version=%s step=%s",
        user.id,
        sealed.key_version,
        step,
    )
    return TotpConfirmResponse(
        totp_enabled=True,
        confirmed_at=now,
        key_version=sealed.key_version,
        last_used_step=step,
        recovery_codes=recovery_info,
    )


@router.delete("/me/totp", response_model=TotpDisableResponse)
def disable_totp(
    payload: TotpDisableRequest | None = Body(default=None),
    x_totp_code: str | None = Header(default=None, alias="X-TOTP-Code"),
    x_password: str | None = Header(default=None, alias="X-Password"),
    context: AuthContext = Depends(require_session),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    kms: KmsClient = Depends(get_kms),
    redis_client: redis.Redis = Depends(get_redis),
) -> TotpDisableResponse:
    """Disable TOTP only with both the current code and the login password.

    The requirement does not mandate where those two values travel.  The
    endpoint accepts a JSON body ``{"code", "password"}`` by default; the
    case-insensitive headers ``X-TOTP-Code`` and ``X-Password`` are only
    read when ``APP_TOTP_ALLOW_HEADER_CREDENTIALS`` is true, because some
    proxies drop DELETE bodies and headers can leak into access logs.  A
    missing body field falls back to its header when that switch is on.
    Supplying a field in both places with different values is rejected with
    HTTP 401 ``invalid_credentials`` when the switch is on.
    Policy roles are checked first: they always receive HTTP 403 regardless
    of the credentials they present. On success the row is soft deleted and
    ``users.totp_enabled`` is cleared; the ciphertext is retained for audit
    and the inactive row is excluded from every verification path.
    """
    user = context.user
    if settings.is_totp_required_for(list(user.roles or [])):
        raise totp_required_role()
    otp_code, login_secret = _resolve_disable_credentials(
        payload,
        x_totp_code if settings.allow_header_credentials else None,
        x_password if settings.allow_header_credentials else None,
    )
    record = db.scalar(
        select(UserTotp)
        .where(UserTotp.user_id == user.id)
        .order_by(UserTotp.created_at.desc())
        .limit(1)
    )
    if (
        record is None
        or not record.secret_ciphertext.strip()
        or not record.data_key_ciphertext.strip()
    ):
        raise totp_not_enabled()
    if not verify_password(login_secret, user.password_hash):
        raise invalid_password()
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
        logger.error("totp.disable.envelope_unreadable user_id=%s", user.id)
        raise totp_not_enabled()
    try:
        step = verify_code(
            secret,
            otp_code,
            last_used_step=record.last_used_step,
            window=settings.totp_verify_window,
        )
    except TotpCodeInvalid:
        raise invalid_totp_code()
    except TotpCodeReused:
        raise totp_code_reused()
    del secret
    if record.deleted_at is not None or not user.totp_enabled:
        raise totp_not_enabled()
    now = datetime.now(timezone.utc)
    record.last_used_step = max(record.last_used_step or 0, step)
    record.deleted_at = now
    user.totp_enabled = False
    db.commit()
    redis_client.delete(pending_key(user.id))
    logger.info("totp.disable.succeeded user_id=%s", user.id)
    return TotpDisableResponse(totp_enabled=False, disabled_at=now)


def _commit_binding(db: Session, redis_client: redis.Redis, pending: str) -> None:
    """Commit the binding and clear pending when the transaction fails."""
    try:
        db.commit()
    except Exception:
        try:
            redis_client.delete(pending)
        except Exception:
            logger.warning("totp.confirm.pending_cleanup_failed", exc_info=True)
        raise

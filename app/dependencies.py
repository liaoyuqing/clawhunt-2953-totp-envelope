"""Shared FastAPI dependencies: authentication context and authorization scope.

A user who must bind TOTP but has not done so receives a token with the
``totp_setup`` scope.  That token can call the setup and confirm endpoints and
nothing else, which is how "login forces the binding flow" is enforced on the
server rather than only in the UI.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from fastapi import Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.crypto.kms import KmsClient, build_kms, build_pending_kms
from app.db import get_db
from app.errors import invalid_token, not_authenticated, totp_setup_required
from app.models import Organization, User
from app.security import decode_access_token

bearer_scheme = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class AuthContext:
    user: User
    org: Organization
    scope: str


def get_auth_context(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuthContext:
    """Resolve the bearer token to a live user and organization."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise not_authenticated()
    payload = decode_access_token(credentials.credentials, settings)
    scope = payload.get("scope")
    if scope not in {"session", "totp_setup"}:
        raise invalid_token()
    try:
        user_id = uuid.UUID(str(payload["sub"]))
    except (ValueError, TypeError, KeyError) as exc:
        raise invalid_token() from exc
    user = db.get(User, user_id)
    if user is None or user.deleted_at is not None:
        raise invalid_token()
    org = db.get(Organization, user.org_id)
    if org is None or org.deleted_at is not None:
        raise invalid_token()
    return AuthContext(user=user, org=org, scope=str(scope))


def require_session(
    context: AuthContext = Depends(get_auth_context),
) -> AuthContext:
    """Reject a setup-scoped token outside the binding endpoints."""
    if context.scope != "session":
        raise totp_setup_required()
    return context


def get_kms(settings: Settings = Depends(get_settings)) -> KmsClient:
    return build_kms(settings)


def get_pending_kms(settings: Settings = Depends(get_settings)) -> KmsClient:
    return build_pending_kms(settings)

"""Shared helpers for the acceptance tests."""

from __future__ import annotations

import time
import urllib.parse
import uuid
from dataclasses import dataclass

import pyotp
from sqlalchemy import select

LOGIN_PASSPHRASE = "correct-horse-battery-2026"


@dataclass(frozen=True)
class Seed:
    org_id: uuid.UUID
    org_code: str
    member_id: uuid.UUID
    member_login: str
    admin_id: uuid.UUID
    admin_login: str


def seed_users() -> Seed:
    """Create one organization with a regular member and a sys_admin."""
    from app.db import get_session_factory
    from app.models import Organization, User
    from app.security import hash_password

    with get_session_factory()() as session:
        org = Organization(org_code="acme", name="Acme Member Space")
        session.add(org)
        session.flush()
        member = User(
            org_id=org.id,
            login_name="member.one",
            display_name="Member One",
            password_hash=hash_password(LOGIN_PASSPHRASE),
            roles=["member"],
        )
        admin = User(
            org_id=org.id,
            login_name="root.admin",
            display_name="Root Admin",
            password_hash=hash_password(LOGIN_PASSPHRASE),
            roles=["sys_admin"],
        )
        session.add_all([member, admin])
        session.commit()
        return Seed(
            org_id=org.id,
            org_code=org.org_code,
            member_id=member.id,
            member_login=member.login_name,
            admin_id=admin.id,
            admin_login=admin.login_name,
        )


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def login(
    client,
    seed: Seed,
    login_name: str,
    password: str = LOGIN_PASSPHRASE,
    code: str | None = None,
):
    body = {
        "org_code": seed.org_code,
        "login_name": login_name,
        "password": password,
    }
    if code is not None:
        body["totp_code"] = code
    return client.post("/api/iam/auth/login", json=body)


def access_token(client, seed: Seed, login_name: str) -> str:
    response = login(client, seed, login_name)
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def parse_secret(otpauth_uri: str) -> str:
    parsed = urllib.parse.urlparse(otpauth_uri)
    assert parsed.scheme == "otpauth"
    query = urllib.parse.parse_qs(parsed.query)
    return query["secret"][0]


def code_for(secret: str, offset: int = 0) -> str:
    """A valid code for the current step shifted by ``offset`` steps."""
    step = int(time.time()) // 30 + offset
    return pyotp.TOTP(secret).at(step * 30)


def enable_totp(client, token: str) -> str:
    setup = client.post("/api/iam/me/totp/setup", headers=bearer(token))
    assert setup.status_code == 200, setup.text
    secret = parse_secret(setup.json()["otpauth_uri"])
    confirm = client.post(
        "/api/iam/me/totp/confirm",
        headers=bearer(token),
        json={"code": code_for(secret, -1)},
    )
    assert confirm.status_code == 200, confirm.text
    return secret


def active_totp_row(user_id: uuid.UUID):
    from app.db import get_session_factory
    from app.models import UserTotp

    with get_session_factory()() as session:
        return session.scalar(
            select(UserTotp).where(UserTotp.user_id == user_id)
        )

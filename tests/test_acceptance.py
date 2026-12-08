"""The four acceptance criteria reproduced as automated tests."""

from __future__ import annotations

import base64
import json
import time

import pytest
from sqlalchemy import select, text

from tests.support import (
    LOGIN_PASSPHRASE,
    access_token,
    active_totp_row,
    bearer,
    code_for,
    enable_totp,
    login,
    parse_secret,
    seed_users,
)


def test_ac1_pyotp_code_from_returned_uri_confirms_binding(client) -> None:
    """AC1: a pyotp code generated from the setup URI completes confirm."""
    seed = seed_users()
    token = access_token(client, seed, seed.member_login)

    setup = client.post("/api/iam/me/totp/setup", headers=bearer(token))
    assert setup.status_code == 200, setup.text
    payload = setup.json()
    assert payload["issuer"] == "会员空间平台"
    assert payload["expires_in"] == 600
    secret = parse_secret(payload["otpauth_uri"])

    confirm = client.post(
        "/api/iam/me/totp/confirm",
        headers=bearer(token),
        json={"code": code_for(secret)},
    )
    assert confirm.status_code == 200, confirm.text
    body = confirm.json()
    assert body["totp_enabled"] is True
    assert body["key_version"] == "local-kek-v1"
    assert body["recovery_codes"]["issued"] == 10
    assert body["recovery_codes"]["persisted"] is False

    row = active_totp_row(seed.member_id)
    assert row is not None
    assert row.confirmed_at is not None

    from app.db import get_session_factory
    from app.models import User

    with get_session_factory()() as session:
        user = session.get(User, seed.member_id)
        assert user is not None and user.totp_enabled is True


def test_ac2_no_plaintext_secret_in_user_totp(client) -> None:
    """AC2: the database never contains the Base32 secret in plaintext."""
    seed = seed_users()
    token = access_token(client, seed, seed.member_login)
    setup = client.post("/api/iam/me/totp/setup", headers=bearer(token))
    secret = parse_secret(setup.json()["otpauth_uri"])
    code = code_for(secret)
    confirm = client.post(
        "/api/iam/me/totp/confirm",
        headers=bearer(token),
        json={"code": code},
    )
    assert confirm.status_code == 200, confirm.text

    from app.db import get_session_factory

    with get_session_factory()() as session:
        rows = session.execute(text("SELECT * FROM user_totp")).mappings().all()
        assert len(rows) == 1
        row = rows[0]
        assert secret not in row["secret_ciphertext"]
        assert secret not in row["data_key_ciphertext"]
        for column, value in row.items():
            if isinstance(value, str):
                assert secret not in value, column
        assert row["secret_ciphertext"] != row["data_key_ciphertext"]

    from app.crypto.envelope import SealedSecret, open_secret
    from app.crypto.kms import build_kms
    from app.config import get_settings

    with get_session_factory()() as session:
        stored = session.execute(
            text(
                "SELECT secret_ciphertext, data_key_ciphertext, key_version "
                "FROM user_totp"
            )
        ).mappings().one()
    opened = open_secret(
        SealedSecret(
            secret_ciphertext=stored["secret_ciphertext"],
            data_key_ciphertext=stored["data_key_ciphertext"],
            key_version=stored["key_version"],
        ),
        seed.member_id,
        build_kms(get_settings()),
    )
    assert opened == secret


@pytest.mark.parametrize("role", ["sys_admin", "executive", "ops_supervisor"])
def test_ac3_policy_role_disable_is_forbidden(client, role: str) -> None:
    """AC3: every policy role is refused even with valid code and password."""
    from app.db import get_session_factory
    from app.models import User

    seed = seed_users()
    with get_session_factory()() as session:
        user = session.get(User, seed.member_id)
        user.roles = [role]
        session.commit()

    first = login(client, seed, seed.member_login)
    assert first.status_code == 200, first.text
    assert first.json()["scope"] == "totp_setup"
    assert first.json()["totp_setup_required"] is True
    setup_token = first.json()["access_token"]

    secret = enable_totp(client, setup_token)
    second = login(client, seed, seed.member_login, code=code_for(secret, 1))
    assert second.status_code == 200, second.text
    assert second.json()["scope"] == "session"
    session_token = second.json()["access_token"]

    response = client.request(
        "DELETE",
        "/api/iam/me/totp",
        headers=bearer(session_token),
        json={"code": code_for(secret, 1), "password": LOGIN_PASSPHRASE},
    )
    assert response.status_code == 403, response.text
    assert response.json()["code"] == "totp_required_role"

    row = active_totp_row(seed.member_id)
    assert row is not None and row.deleted_at is None


def test_ac4_expired_pending_secret_returns_400(client) -> None:
    """AC4: once the Redis pending key expires, confirm fails with a stable code."""
    from app.redis_store import get_redis, pending_key

    seed = seed_users()
    token = access_token(client, seed, seed.member_login)
    setup = client.post("/api/iam/me/totp/setup", headers=bearer(token))
    assert setup.status_code == 200, setup.text
    secret = parse_secret(setup.json()["otpauth_uri"])

    redis_client = get_redis()
    key = pending_key(seed.member_id)
    assert redis_client.exists(key) == 1
    assert 0 < redis_client.ttl(key) <= 600
    redis_client.pexpire(key, 1)
    time.sleep(1.2)
    assert redis_client.exists(key) == 0

    response = client.post(
        "/api/iam/me/totp/confirm",
        headers=bearer(token),
        json={"code": code_for(secret)},
    )
    assert response.status_code == 400, response.text
    assert response.json()["code"] == "totp_setup_expired"
    assert active_totp_row(seed.member_id) is None


def test_ac4_confirm_without_setup_is_totp_setup_expired(client) -> None:
    """AC4: confirm without any pending state uses the same error contract."""
    seed = seed_users()
    token = access_token(client, seed, seed.member_login)
    response = client.post(
        "/api/iam/me/totp/confirm",
        headers=bearer(token),
        json={"code": "123456"},
    )
    assert response.status_code == 400, response.text
    assert response.json()["code"] == "totp_setup_expired"


def test_pending_secret_is_encrypted_in_redis(client) -> None:
    """The Redis value must not contain the Base32 secret in plaintext."""
    from app.redis_store import get_redis, pending_key

    seed = seed_users()
    token = access_token(client, seed, seed.member_login)
    setup = client.post("/api/iam/me/totp/setup", headers=bearer(token))
    assert setup.status_code == 200, setup.text
    secret = parse_secret(setup.json()["otpauth_uri"])

    raw = get_redis().get(pending_key(seed.member_id))
    assert raw is not None
    assert secret not in raw
    pending = json.loads(raw)
    assert pending["v"] == 1
    assert "secret" not in pending
    assert secret not in pending["ciphertext"]

    confirm = client.post(
        "/api/iam/me/totp/confirm",
        headers=bearer(token),
        json={"code": code_for(secret)},
    )
    assert confirm.status_code == 200, confirm.text
    assert confirm.json()["totp_enabled"] is True


def test_pending_key_uses_separate_domain(client) -> None:
    """The Redis pending record is encrypted under the pending key domain."""
    from app.config import get_settings
    from app.redis_store import get_redis, pending_key

    seed = seed_users()
    token = access_token(client, seed, seed.member_login)
    setup = client.post("/api/iam/me/totp/setup", headers=bearer(token))
    assert setup.status_code == 200, setup.text

    pending = json.loads(get_redis().get(pending_key(seed.member_id)))
    assert pending["key_version"] == "local-kek-v1-pending"
    assert pending["key_version"] != get_settings().kms_key_version


def test_setup_confirm_roundtrip_uses_production_domain(client) -> None:
    """A normal setup/confirm still stores the row under the production domain."""
    seed = seed_users()
    token = access_token(client, seed, seed.member_login)
    secret = enable_totp(client, token)
    assert secret
    row = active_totp_row(seed.member_id)
    assert row is not None
    assert row.key_version == "local-kek-v1"


def test_tampered_pending_ciphertext_is_rejected(client) -> None:
    """A modified pending ciphertext is treated as an expired setup."""
    from app.redis_store import get_redis, pending_key

    seed = seed_users()
    token = access_token(client, seed, seed.member_login)
    setup = client.post("/api/iam/me/totp/setup", headers=bearer(token))
    assert setup.status_code == 200, setup.text
    secret = parse_secret(setup.json()["otpauth_uri"])

    key = pending_key(seed.member_id)
    pending = json.loads(get_redis().get(key))
    blob = bytearray(base64.b64decode(pending["ciphertext"], validate=True))
    blob[-1] ^= 0xFF
    pending["ciphertext"] = base64.b64encode(bytes(blob)).decode("ascii")
    get_redis().set(key, json.dumps(pending), ex=600)

    confirm = client.post(
        "/api/iam/me/totp/confirm",
        headers=bearer(token),
        json={"code": code_for(secret)},
    )
    assert confirm.status_code == 400, confirm.text
    assert confirm.json()["code"] == "totp_setup_expired"
    assert active_totp_row(seed.member_id) is None

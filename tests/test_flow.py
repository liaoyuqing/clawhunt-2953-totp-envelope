"""End-to-end behaviour of the binding, login and disable flows."""

from __future__ import annotations

import base64
import json
import urllib.parse
import uuid

import pyotp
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

WRONG_PASSPHRASE = "-".join(["wrong", "password", "2026"])


def test_setup_response_contract_and_qr_png(client) -> None:
    seed = seed_users()
    token = access_token(client, seed, seed.member_login)
    response = client.post("/api/iam/me/totp/setup", headers=bearer(token))
    assert response.status_code == 200, response.text
    body = response.json()
    assert set(body) == {"otpauth_uri", "qr_png_base64", "issuer", "expires_in"}
    assert body["issuer"] == "会员空间平台"
    parsed = urllib.parse.urlparse(body["otpauth_uri"])
    assert parsed.scheme == "otpauth" and parsed.netloc == "totp"
    assert urllib.parse.unquote(parsed.path) == "/acme:member.one"
    query = urllib.parse.parse_qs(parsed.query)
    assert query["issuer"] == ["会员空间平台"]
    assert len(query["secret"][0]) == 32
    png = base64.b64decode(body["qr_png_base64"], validate=True)
    assert png.startswith(b"\x89PNG\r\n\x1a\n")


def test_generic_member_is_not_forced_to_bind(client) -> None:
    seed = seed_users()
    response = login(client, seed, seed.member_login)
    assert response.status_code == 200
    body = response.json()
    assert body["scope"] == "session"
    assert body["totp_setup_required"] is False
    me = client.get("/api/iam/me", headers=bearer(body["access_token"]))
    assert me.status_code == 200
    assert me.json()["totp_enabled"] is False
    assert me.json()["roles"] == ["member"]


@pytest.mark.parametrize("role", ["executive", "ops_supervisor"])
def test_policy_role_login_forces_binding_scope(client, role: str) -> None:
    from app.db import get_session_factory
    from app.models import User

    seed = seed_users()
    with get_session_factory()() as session:
        user = session.get(User, seed.member_id)
        user.roles = [role]
        session.commit()
    response = login(client, seed, seed.member_login)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["scope"] == "totp_setup"
    assert body["totp_setup_required"] is True
    token = body["access_token"]
    blocked = client.get("/api/iam/me", headers=bearer(token))
    assert blocked.status_code == 403
    assert blocked.json()["code"] == "totp_setup_required"
    assert client.post("/api/iam/me/totp/setup", headers=bearer(token)).status_code == 200


def test_setup_token_cannot_disable(client) -> None:
    seed = seed_users()
    login_response = login(client, seed, seed.admin_login)
    assert login_response.json()["scope"] == "totp_setup"
    token = login_response.json()["access_token"]
    setup = client.post("/api/iam/me/totp/setup", headers=bearer(token))
    assert setup.status_code == 200
    response = client.request(
        "DELETE",
        "/api/iam/me/totp",
        headers=bearer(token),
        json={"code": "123456", "password": LOGIN_PASSPHRASE},
    )
    assert response.status_code == 403
    assert response.json()["code"] == "totp_setup_required"


def test_confirm_with_wrong_code_keeps_pending_state(client) -> None:
    seed = seed_users()
    token = access_token(client, seed, seed.member_login)
    setup = client.post("/api/iam/me/totp/setup", headers=bearer(token))
    secret = parse_secret(setup.json()["otpauth_uri"])
    wrong = code_for(secret, 5)
    response = client.post(
        "/api/iam/me/totp/confirm",
        headers=bearer(token),
        json={"code": wrong},
    )
    assert response.status_code == 400, response.text
    assert response.json()["code"] == "invalid_totp_code"
    from app.redis_store import get_redis, pending_key

    assert get_redis().exists(pending_key(seed.member_id)) == 1
    retry = client.post(
        "/api/iam/me/totp/confirm",
        headers=bearer(token),
        json={"code": code_for(secret)},
    )
    assert retry.status_code == 200, retry.text


def test_login_requires_code_after_binding(client) -> None:
    seed = seed_users()
    token = access_token(client, seed, seed.member_login)
    secret = enable_totp(client, token)

    missing = login(client, seed, seed.member_login)
    assert missing.status_code == 401
    assert missing.json()["code"] == "totp_required"

    wrong = login(client, seed, seed.member_login, code=code_for(secret, 5))
    assert wrong.status_code == 401
    assert wrong.json()["code"] == "invalid_totp_code"

    good = login(client, seed, seed.member_login, code=code_for(secret, 0))
    assert good.status_code == 200, good.text
    assert good.json()["scope"] == "session"
    me = client.get("/api/iam/me", headers=bearer(good.json()["access_token"]))
    assert me.status_code == 200
    assert me.json()["totp_enabled"] is True


def test_login_rejects_older_step_code(client) -> None:
    """Only a code older than the newest used step is rejected."""
    seed = seed_users()
    token = access_token(client, seed, seed.member_login)
    secret = enable_totp(client, token)
    code = code_for(secret, 1)
    first = login(client, seed, seed.member_login, code=code)
    assert first.status_code == 200, first.text
    second = login(client, seed, seed.member_login, code=code_for(secret, -1))
    assert second.status_code == 401
    assert second.json()["code"] == "totp_code_reused"


def test_setup_twice_is_rejected_once_enabled(client) -> None:
    seed = seed_users()
    token = access_token(client, seed, seed.member_login)
    secret = enable_totp(client, token)
    second = login(client, seed, seed.member_login, code=code_for(secret, 0))
    session_token = second.json()["access_token"]
    assert client.post(
        "/api/iam/me/totp/setup", headers=bearer(session_token)
    ).status_code == 409
    confirm = client.post(
        "/api/iam/me/totp/confirm",
        headers=bearer(session_token),
        json={"code": code_for(secret, 1)},
    )
    assert confirm.status_code == 409
    assert confirm.json()["code"] == "totp_already_enabled"


def test_member_can_disable_with_code_and_password(client) -> None:
    seed = seed_users()
    token = access_token(client, seed, seed.member_login)
    secret = enable_totp(client, token)
    session_token = login(
        client, seed, seed.member_login, code=code_for(secret, 0)
    ).json()["access_token"]

    response = client.request(
        "DELETE",
        "/api/iam/me/totp",
        headers=bearer(session_token),
        json={"code": code_for(secret, 1), "password": LOGIN_PASSPHRASE},
    )
    assert response.status_code == 200, response.text
    assert response.json()["totp_enabled"] is False

    row = active_totp_row(seed.member_id)
    assert row is not None
    assert row.deleted_at is not None
    assert row.secret_ciphertext != ""
    assert row.data_key_ciphertext != ""

    from app.db import get_session_factory
    from app.models import User

    with get_session_factory()() as session:
        user = session.get(User, seed.member_id)
        assert user.totp_enabled is False

    relogin = login(client, seed, seed.member_login)
    assert relogin.status_code == 200
    assert relogin.json()["scope"] == "session"


def test_disable_rejects_wrong_password(client) -> None:
    seed = seed_users()
    token = access_token(client, seed, seed.member_login)
    secret = enable_totp(client, token)
    session_token = login(
        client, seed, seed.member_login, code=code_for(secret, 0)
    ).json()["access_token"]
    response = client.request(
        "DELETE",
        "/api/iam/me/totp",
        headers=bearer(session_token),
        json={"code": code_for(secret, 1), "password": str(WRONG_PASSPHRASE)},
    )
    assert response.status_code == 401
    assert response.json()["code"] == "invalid_password"
    assert active_totp_row(seed.member_id).deleted_at is None


def test_disable_rejects_wrong_code(client) -> None:
    seed = seed_users()
    token = access_token(client, seed, seed.member_login)
    secret = enable_totp(client, token)
    session_token = login(
        client, seed, seed.member_login, code=code_for(secret, 0)
    ).json()["access_token"]
    response = client.request(
        "DELETE",
        "/api/iam/me/totp",
        headers=bearer(session_token),
        json={"code": code_for(secret, 5), "password": LOGIN_PASSPHRASE},
    )
    assert response.status_code == 400
    assert response.json()["code"] == "invalid_totp_code"


def test_disable_when_not_enabled(client) -> None:
    seed = seed_users()
    token = access_token(client, seed, seed.member_login)
    response = client.request(
        "DELETE",
        "/api/iam/me/totp",
        headers=bearer(token),
        json={"code": "123456", "password": LOGIN_PASSPHRASE},
    )
    assert response.status_code == 409
    assert response.json()["code"] == "totp_not_enabled"


def test_rebinding_after_disable_creates_one_active_row(client) -> None:
    seed = seed_users()
    token = access_token(client, seed, seed.member_login)
    first_secret = enable_totp(client, token)
    session_token = login(
        client, seed, seed.member_login, code=code_for(first_secret, 0)
    ).json()["access_token"]
    disabled = client.request(
        "DELETE",
        "/api/iam/me/totp",
        headers=bearer(session_token),
        json={"code": code_for(first_secret, 1), "password": LOGIN_PASSPHRASE},
    )
    assert disabled.status_code == 200, disabled.text

    relogin = login(client, seed, seed.member_login)
    new_token = relogin.json()["access_token"]
    enable_totp(client, new_token)

    from app.db import get_session_factory

    with get_session_factory()() as session:
        active = session.execute(
            text(
                "SELECT count(*) FROM user_totp WHERE user_id = :uid "
                "AND deleted_at IS NULL"
            ),
            {"uid": seed.member_id},
        ).scalar_one()
        total = session.execute(text("SELECT count(*) FROM user_totp")).scalar_one()
    assert active == 1


def test_headers_are_ignored_when_switch_is_off(client) -> None:
    """Header credentials are inert unless the deployment opts in."""
    from app.config import get_settings

    assert get_settings().allow_header_credentials is False
    seed = seed_users()
    token = access_token(client, seed, seed.member_login)
    secret = enable_totp(client, token)
    session_token = login(
        client, seed, seed.member_login, code=code_for(secret, 0)
    ).json()["access_token"]
    response = client.request(
        "DELETE",
        "/api/iam/me/totp",
        headers={
            **bearer(session_token),
            "X-TOTP-Code": code_for(secret, 1),
            "X-Password": LOGIN_PASSPHRASE,
        },
    )
    assert response.status_code == 422, response.text
    assert response.json()["code"] == "validation_error"
    row = active_totp_row(seed.member_id)
    assert row is not None and row.deleted_at is None


def test_same_step_code_is_accepted(client) -> None:
    """Confirm, login and disable accept one step inside the same window."""
    seed = seed_users()
    token = access_token(client, seed, seed.member_login)
    setup = client.post("/api/iam/me/totp/setup", headers=bearer(token))
    assert setup.status_code == 200, setup.text
    secret = parse_secret(setup.json()["otpauth_uri"])
    code = code_for(secret, 0)

    confirm = client.post(
        "/api/iam/me/totp/confirm",
        headers=bearer(token),
        json={"code": code},
    )
    assert confirm.status_code == 200, confirm.text
    row = active_totp_row(seed.member_id)
    assert row is not None and row.last_used_step is not None

    relogin = login(client, seed, seed.member_login, code=code)
    assert relogin.status_code == 200, relogin.text
    session_token = relogin.json()["access_token"]
    disabled = client.request(
        "DELETE",
        "/api/iam/me/totp",
        headers=bearer(session_token),
        json={"code": code, "password": LOGIN_PASSPHRASE},
    )
    assert disabled.status_code == 200, disabled.text


def test_disable_rejects_older_step(client) -> None:
    """A code whose step is below last_used_step cannot disable TOTP."""
    from app.db import get_session_factory

    seed = seed_users()
    token = access_token(client, seed, seed.member_login)
    secret = enable_totp(client, token)
    session_token = login(
        client, seed, seed.member_login, code=code_for(secret, 0)
    ).json()["access_token"]
    row = active_totp_row(seed.member_id)
    assert row is not None and row.last_used_step is not None
    step = row.last_used_step
    with get_session_factory()() as session:
        session.execute(
            text(
                "UPDATE user_totp SET last_used_step = :step "
                "WHERE user_id = :uid"
            ),
            {"step": step + 2, "uid": seed.member_id},
        )
        session.commit()
    response = client.request(
        "DELETE",
        "/api/iam/me/totp",
        headers=bearer(session_token),
        json={
            "code": pyotp.TOTP(secret).at(step * 30),
            "password": LOGIN_PASSPHRASE,
        },
    )
    assert response.status_code == 400, response.text
    assert response.json()["code"] == "totp_code_reused"



def test_confirm_rejects_older_step_for_active_row(client) -> None:
    """A live row whose last_used_step is ahead rejects an older code."""
    from app.config import get_settings
    from app.crypto.envelope import seal_pending
    from app.crypto.kms import build_pending_kms
    from app.db import get_session_factory
    from app.redis_store import get_redis, pending_key

    seed = seed_users()
    token = access_token(client, seed, seed.member_login)
    secret = enable_totp(client, token)
    row = active_totp_row(seed.member_id)
    assert row is not None and row.last_used_step is not None
    step = row.last_used_step + 3

    with get_session_factory()() as session:
        session.execute(
            text(
                "UPDATE user_totp SET last_used_step = :step "
                "WHERE user_id = :uid"
            ),
            {"step": step, "uid": seed.member_id},
        )
        session.execute(
            text("UPDATE users SET totp_enabled = false WHERE id = :uid"),
            {"uid": seed.member_id},
        )
        session.commit()

    sealed = seal_pending(secret, seed.member_id, build_pending_kms(get_settings()))
    get_redis().set(
        pending_key(seed.member_id),
        json.dumps(
            {
                "v": 1,
                "key_version": sealed.key_version,
                "ciphertext": sealed.secret_ciphertext,
                "data_key_ciphertext": sealed.data_key_ciphertext,
                "org_code": seed.org_code,
                "login_name": seed.member_login,
            }
        ),
        ex=600,
    )
    response = client.post(
        "/api/iam/me/totp/confirm",
        headers=bearer(token),
        json={"code": pyotp.TOTP(secret).at((step - 3) * 30)},
    )
    assert response.status_code == 400, response.text
    assert response.json()["code"] == "totp_code_reused"


def test_disable_second_close_same_step_is_not_enabled(client) -> None:
    """A second close with the same code sees the disabled state, not replay."""
    seed = seed_users()
    token = access_token(client, seed, seed.member_login)
    secret = enable_totp(client, token)
    session_token = login(
        client, seed, seed.member_login, code=code_for(secret, 0)
    ).json()["access_token"]
    code = code_for(secret, 1)
    first = client.request(
        "DELETE",
        "/api/iam/me/totp",
        headers=bearer(session_token),
        json={"code": code, "password": LOGIN_PASSPHRASE},
    )
    assert first.status_code == 200, first.text
    second = client.request(
        "DELETE",
        "/api/iam/me/totp",
        headers=bearer(session_token),
        json={"code": code, "password": LOGIN_PASSPHRASE},
    )
    assert second.status_code == 409, second.text
    assert second.json()["code"] == "totp_not_enabled"


def test_confirm_calls_recovery_stub_once(client, monkeypatch) -> None:
    """The successful confirm path invokes the recovery boundary exactly once."""
    from app.api import totp as totp_api
    from app.config import get_settings

    calls: list[tuple[uuid.UUID, int]] = []
    real = totp_api.issue_recovery_codes

    def spy(user_id, count, **kwargs):
        calls.append((user_id, count))
        return real(user_id, count, **kwargs)

    monkeypatch.setattr(totp_api, "issue_recovery_codes", spy)
    seed = seed_users()
    token = access_token(client, seed, seed.member_login)
    enable_totp(client, token)
    assert calls == [(seed.member_id, get_settings().recovery_code_count)]


def test_login_after_disable_is_single_factor(client) -> None:
    """A disabled account logs in with the password alone and never 500s."""
    seed = seed_users()
    token = access_token(client, seed, seed.member_login)
    secret = enable_totp(client, token)
    session_token = login(
        client, seed, seed.member_login, code=code_for(secret, 0)
    ).json()["access_token"]
    disabled = client.request(
        "DELETE",
        "/api/iam/me/totp",
        headers=bearer(session_token),
        json={"code": code_for(secret, 1), "password": LOGIN_PASSPHRASE},
    )
    assert disabled.status_code == 200, disabled.text

    relogin = login(client, seed, seed.member_login)
    assert relogin.status_code == 200, relogin.text
    assert relogin.json()["scope"] == "session"


def test_disable_with_inactive_envelope_returns_not_enabled(
    client, monkeypatch
) -> None:
    """An empty pair of ciphertext columns is 409, not an AES-GCM 500."""
    from app.config import get_settings
    from app.crypto.envelope import EnvelopeError, SealedSecret, open_secret
    from app.crypto.kms import build_kms
    from app.db import get_session_factory

    with pytest.raises(EnvelopeError, match="inactive seal"):
        open_secret(
            SealedSecret(
                secret_ciphertext=" ",
                data_key_ciphertext="",
                key_version="local-kek-v1",
            ),
            uuid.uuid4(),
            build_kms(get_settings()),
        )

    seed = seed_users()
    token = access_token(client, seed, seed.member_login)
    secret = enable_totp(client, token)
    session_token = login(
        client, seed, seed.member_login, code=code_for(secret, 0)
    ).json()["access_token"]
    with get_session_factory()() as session:
        session.execute(
            text(
                "UPDATE user_totp SET secret_ciphertext = '', "
                "data_key_ciphertext = '' WHERE user_id = :uid"
            ),
            {"uid": seed.member_id},
        )
        session.commit()

    def fail_if_called(*args, **kwargs):
        raise AssertionError("open_secret must not run for an inactive row")

    monkeypatch.setattr("app.api.totp.open_secret", fail_if_called)
    response = client.request(
        "DELETE",
        "/api/iam/me/totp",
        headers=bearer(session_token),
        json={"code": code_for(secret, 1), "password": LOGIN_PASSPHRASE},
    )
    assert response.status_code == 409, response.text
    assert response.json()["code"] == "totp_not_enabled"


def test_disable_retains_ciphertext_for_audit(client) -> None:
    """Disabling soft deletes the row and leaves both ciphertext columns."""
    seed = seed_users()
    token = access_token(client, seed, seed.member_login)
    secret = enable_totp(client, token)
    session_token = login(
        client, seed, seed.member_login, code=code_for(secret, 0)
    ).json()["access_token"]
    response = client.request(
        "DELETE",
        "/api/iam/me/totp",
        headers=bearer(session_token),
        json={"code": code_for(secret, 1), "password": LOGIN_PASSPHRASE},
    )
    assert response.status_code == 200, response.text

    row = active_totp_row(seed.member_id)
    assert row is not None and row.deleted_at is not None
    assert row.secret_ciphertext != ""
    assert row.data_key_ciphertext != ""
    assert row.key_version == "local-kek-v1"


def test_disable_with_headers_only_succeeds(client, allow_header_credentials) -> None:
    """A DELETE whose body was dropped can carry both values in headers."""
    seed = seed_users()
    token = access_token(client, seed, seed.member_login)
    secret = enable_totp(client, token)
    session_token = login(
        client, seed, seed.member_login, code=code_for(secret, 0)
    ).json()["access_token"]
    response = client.request(
        "DELETE",
        "/api/iam/me/totp",
        headers={
            **bearer(session_token),
            "x-totp-code": code_for(secret, 1),
            "x-password": LOGIN_PASSPHRASE,
        },
    )
    assert response.status_code == 200, response.text
    assert response.json()["totp_enabled"] is False
    row = active_totp_row(seed.member_id)
    assert row is not None and row.deleted_at is not None


def test_disable_conflicting_body_and_header_is_rejected(client, allow_header_credentials) -> None:
    """A field supplied twice with different values is an explicit 400."""
    seed = seed_users()
    token = access_token(client, seed, seed.member_login)
    secret = enable_totp(client, token)
    session_token = login(
        client, seed, seed.member_login, code=code_for(secret, 0)
    ).json()["access_token"]
    response = client.request(
        "DELETE",
        "/api/iam/me/totp",
        headers={
            **bearer(session_token),
            "X-TOTP-Code": code_for(secret, 1),
            "X-Password": str(WRONG_PASSPHRASE),
        },
        json={"code": code_for(secret, 1), "password": LOGIN_PASSPHRASE},
    )
    assert response.status_code == 400, response.text
    assert response.json()["code"] == "invalid_credentials"
    row = active_totp_row(seed.member_id)
    assert row is not None and row.deleted_at is None


def test_recovery_code_failure_does_not_break_binding(client, monkeypatch) -> None:
    """A failing recovery-code stub must not roll back a successful binding."""
    seed = seed_users()
    token = access_token(client, seed, seed.member_login)
    setup = client.post("/api/iam/me/totp/setup", headers=bearer(token))
    assert setup.status_code == 200, setup.text
    secret = parse_secret(setup.json()["otpauth_uri"])

    def fail(*args, **kwargs):
        raise RuntimeError("recovery backend unavailable")

    monkeypatch.setattr("app.api.totp.issue_recovery_codes", fail)
    confirm = client.post(
        "/api/iam/me/totp/confirm",
        headers=bearer(token),
        json={"code": code_for(secret)},
    )
    assert confirm.status_code == 200, confirm.text
    assert confirm.json()["totp_enabled"] is True
    assert confirm.json()["recovery_codes"] == {
        "issued": 0,
        "backend": "stub",
        "persisted": False,
    }

    from app.db import get_session_factory
    from app.models import User

    with get_session_factory()() as session:
        user = session.get(User, seed.member_id)
        assert user is not None and user.totp_enabled is True
        active = session.execute(
            text(
                "SELECT count(*) FROM user_totp WHERE user_id = :uid "
                "AND deleted_at IS NULL"
            ),
            {"uid": seed.member_id},
        ).scalar_one()
    assert active == 1


def test_setup_response_disables_caching(client) -> None:
    seed = seed_users()
    token = access_token(client, seed, seed.member_login)
    response = client.post("/api/iam/me/totp/setup", headers=bearer(token))
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"

def test_setup_failure_cleans_pending_key(client, monkeypatch) -> None:
    from app.redis_store import get_redis, pending_key

    seed = seed_users()
    token = access_token(client, seed, seed.member_login)

    def boom(**kwargs):
        raise RuntimeError("forced response construction failure")

    monkeypatch.setattr("app.api.totp.TotpSetupResponse", boom)
    response = client.post("/api/iam/me/totp/setup", headers=bearer(token))
    assert response.status_code == 500
    assert response.json()["code"] == "internal_error"
    assert get_redis().exists(pending_key(seed.member_id)) == 0

def test_confirm_step_and_row_commit_atomically(client, monkeypatch) -> None:
    """A failed commit must leave no active row, no flag and the old step."""
    from datetime import datetime, timedelta, timezone

    from fastapi.testclient import TestClient
    from sqlalchemy.orm import Session

    from app.db import get_session_factory
    from app.main import app
    from app.models import User, UserTotp
    from app.redis_store import get_redis, pending_key
    from app.services.totp import current_step

    seed = seed_users()
    old_id = uuid.uuid4()
    old_step = current_step() - 5
    with get_session_factory()() as session:
        session.add(
            UserTotp(
                id=old_id,
                org_id=seed.org_id,
                user_id=seed.member_id,
                secret_ciphertext="legacy-ciphertext-value",
                data_key_ciphertext="legacy-wrapped-key-value",
                key_version="local-kek-v1",
                confirmed_at=datetime.now(timezone.utc),
                last_used_step=old_step,
                deleted_at=datetime.now(timezone.utc) - timedelta(days=1),
            )
        )
        session.commit()

    token = access_token(client, seed, seed.member_login)
    setup = client.post("/api/iam/me/totp/setup", headers=bearer(token))
    assert setup.status_code == 200, setup.text
    otp_code = code_for(parse_secret(setup.json()["otpauth_uri"]), 0)

    def fail_commit(self) -> None:
        raise RuntimeError("forced commit failure")

    with monkeypatch.context() as patch:
        patch.setattr(Session, "commit", fail_commit)
        with TestClient(app, raise_server_exceptions=False) as failing_client:
            response = failing_client.post(
                "/api/iam/me/totp/confirm",
                headers=bearer(token),
                json={"code": otp_code},
            )
    assert response.status_code == 500
    assert get_redis().exists(pending_key(seed.member_id)) == 0

    with get_session_factory()() as session:
        user = session.get(User, seed.member_id)
        assert user is not None and user.totp_enabled is False
        active = session.scalar(
            select(UserTotp).where(
                UserTotp.user_id == seed.member_id,
                UserTotp.deleted_at.is_(None),
            )
        )
        assert active is None
        old_row = session.get(UserTotp, old_id)
        assert old_row is not None and old_row.last_used_step == old_step

def test_confirm_commit_failure_clears_pending(client, monkeypatch) -> None:
    """A commit failure must also remove the pending Redis key."""
    from fastapi.testclient import TestClient
    from sqlalchemy.orm import Session

    from app.db import get_session_factory
    from app.main import app
    from app.models import User, UserTotp
    from app.redis_store import get_redis, pending_key

    seed = seed_users()
    token = access_token(client, seed, seed.member_login)
    setup = client.post("/api/iam/me/totp/setup", headers=bearer(token))
    assert setup.status_code == 200, setup.text
    otp_code = code_for(parse_secret(setup.json()["otpauth_uri"]), 0)

    def fail_commit(self) -> None:
        raise RuntimeError("forced commit failure")

    with monkeypatch.context() as patch:
        patch.setattr(Session, "commit", fail_commit)
        with TestClient(app, raise_server_exceptions=False) as failing_client:
            response = failing_client.post(
                "/api/iam/me/totp/confirm",
                headers=bearer(token),
                json={"code": otp_code},
            )
    assert response.status_code == 500
    assert get_redis().exists(pending_key(seed.member_id)) == 0

    with get_session_factory()() as session:
        user = session.get(User, seed.member_id)
        assert user is not None and user.totp_enabled is False
        active = session.scalar(
            select(UserTotp).where(
                UserTotp.user_id == seed.member_id,
                UserTotp.deleted_at.is_(None),
            )
        )
        assert active is None

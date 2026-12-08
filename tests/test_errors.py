"""Error contract and operational endpoint checks."""

from __future__ import annotations

from tests.support import LOGIN_PASSPHRASE, bearer, login, seed_users

WRONG_PASSPHRASE = "-".join(["wrong", "password", "2026"])


def test_missing_and_invalid_tokens(client) -> None:
    assert client.get("/api/iam/me").status_code == 401
    assert client.get("/api/iam/me").json()["code"] == "not_authenticated"
    response = client.get(
        "/api/iam/me", headers={"Authorization": "Bearer not-a-jwt"}
    )
    assert response.status_code == 401
    assert response.json()["code"] == "invalid_token"


def test_login_failure_does_not_leak_account_existence(client) -> None:
    seed = seed_users()
    wrong_password = login(client, seed, seed.member_login, password=str(WRONG_PASSPHRASE))
    unknown_user = login(client, seed, "nobody.here")
    unknown_org = client.post(
        "/api/iam/auth/login",
        json={
            "org_code": "no-such-org",
            "login_name": seed.member_login,
            "password": LOGIN_PASSPHRASE,
        },
    )
    for response in (wrong_password, unknown_user, unknown_org):
        assert response.status_code == 401
        assert response.json()["code"] == "invalid_credentials"
        assert response.json()["message"] == wrong_password.json()["message"]


def test_validation_errors_do_not_echo_the_submitted_value(client) -> None:
    seed = seed_users()
    token = login(client, seed, seed.member_login).json()["access_token"]
    response = client.post(
        "/api/iam/me/totp/confirm",
        headers=bearer(token),
        json={"code": "12345"},
    )
    assert response.status_code == 422
    assert response.json()["code"] == "validation_error"
    assert "12345" not in response.text


def test_disable_requires_both_fields(client) -> None:
    seed = seed_users()
    token = login(client, seed, seed.member_login).json()["access_token"]
    response = client.request(
        "DELETE",
        "/api/iam/me/totp",
        headers=bearer(token),
        json={"code": "123456"},
    )
    assert response.status_code == 422
    assert response.json()["code"] == "validation_error"


def test_health_endpoint_checks_database_and_redis(client) -> None:
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "database": "ok", "redis": "ok"}


def test_unknown_route_is_404(client) -> None:
    assert client.get("/api/iam/does-not-exist").status_code == 404
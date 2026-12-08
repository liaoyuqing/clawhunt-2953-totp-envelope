"""Migration-level checks: shared columns, UUID keys, partial uniqueness."""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from tests.support import seed_users

STANDARD_COLUMNS = {
    "id",
    "org_id",
    "site_id",
    "created_at",
    "created_by",
    "updated_at",
    "deleted_at",
}


def _columns(table: str) -> set[str]:
    from app.db import get_engine

    with get_engine().connect() as connection:
        rows = connection.execute(
            text(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_schema = 'public' AND table_name = :table"
            ),
            {"table": table},
        ).scalars().all()
    return set(rows)


@pytest.mark.parametrize("table", ["organizations", "users", "user_totp"])
def test_every_business_table_has_the_shared_columns(table: str) -> None:
    assert STANDARD_COLUMNS.issubset(_columns(table))


def test_user_totp_has_the_envelope_columns() -> None:
    columns = _columns("user_totp")
    assert {
        "user_id",
        "secret_ciphertext",
        "data_key_ciphertext",
        "key_version",
        "confirmed_at",
        "last_used_step",
    }.issubset(columns)
    assert "totp_enabled" in _columns("users")


@pytest.mark.parametrize(
    ("index_name", "table_name"),
    [
        ("uq_user_totp_user_active", "user_totp"),
        ("uq_users_org_login_active", "users"),
    ],
)
def test_partial_unique_indexes_exist(index_name: str, table_name: str) -> None:
    from app.db import get_engine

    with get_engine().connect() as connection:
        definition = connection.execute(
            text(
                "SELECT indexdef FROM pg_indexes "
                "WHERE schemaname = 'public' AND tablename = :table "
                "AND indexname = :name"
            ),
            {"table": table_name, "name": index_name},
        ).scalar_one()
    assert "UNIQUE" in definition.upper()
    assert "WHERE" in definition.upper()
    assert "deleted_at IS NULL" in definition


def test_uuid_primary_keys_have_a_server_default() -> None:
    from app.db import get_engine

    with get_engine().begin() as connection:
        value = connection.execute(
            text(
                "INSERT INTO organizations (org_code, name) "
                "VALUES ('uuid-check', 'UUID Check') RETURNING id"
            )
        ).scalar_one()
    assert isinstance(value, uuid.UUID)


def test_active_totp_rows_are_unique_per_user() -> None:
    from app.db import get_engine

    seed = seed_users()
    insert = text(
        "INSERT INTO user_totp "
        "(org_id, user_id, secret_ciphertext, data_key_ciphertext, "
        " key_version, confirmed_at) "
        "VALUES (:org, :user, 'cipher', 'wrapped', 'local-kek-v1', now())"
    )
    with get_engine().begin() as connection:
        connection.execute(insert, {"org": seed.org_id, "user": seed.member_id})
    with pytest.raises(IntegrityError):
        with get_engine().begin() as connection:
            connection.execute(insert, {"org": seed.org_id, "user": seed.member_id})
    with get_engine().begin() as connection:
        connection.execute(
            text(
                "UPDATE user_totp SET deleted_at = now() "
                "WHERE user_id = :user AND deleted_at IS NULL"
            ),
            {"user": seed.member_id},
        )
        connection.execute(insert, {"org": seed.org_id, "user": seed.member_id})
        active = connection.execute(
            text(
                "SELECT count(*) FROM user_totp "
                "WHERE user_id = :user AND deleted_at IS NULL"
            ),
            {"user": seed.member_id},
        ).scalar_one()
    assert active == 1


def test_active_login_names_are_unique_per_organization() -> None:
    from app.db import get_engine
    from app.security import hash_password

    seed = seed_users()
    with pytest.raises(IntegrityError):
        with get_engine().begin() as connection:
            connection.execute(
                text(
                    "INSERT INTO users (org_id, login_name, password_hash, roles) "
                    "VALUES (:org, :login, :hash, '[]'::jsonb)"
                ),
                {
                    "org": seed.org_id,
                    "login": seed.member_login,
                    "hash": hash_password("another-password-2026"),
                },
            )
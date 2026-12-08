"""Operator command that physically removes old disabled TOTP rows."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.cli import main
from app.db import get_session_factory
from app.models import UserTotp
from tests.support import seed_users


def test_purge_disabled_totp_only_removes_rows_older_than_cutoff() -> None:
    seed = seed_users()
    now = datetime.now(timezone.utc)
    old_deleted_at = now - timedelta(days=31)
    recent_deleted_at = now - timedelta(days=1)
    with get_session_factory()() as session:
        session.add_all(
            [
                UserTotp(
                    org_id=seed.org_id,
                    user_id=seed.member_id,
                    secret_ciphertext="old-ciphertext",
                    data_key_ciphertext="old-wrapped-key",
                    key_version="test-kek-v1",
                    confirmed_at=old_deleted_at,
                    last_used_step=0,
                    deleted_at=old_deleted_at,
                ),
                UserTotp(
                    org_id=seed.org_id,
                    user_id=seed.member_id,
                    secret_ciphertext="recent-ciphertext",
                    data_key_ciphertext="recent-wrapped-key",
                    key_version="test-kek-v1",
                    confirmed_at=recent_deleted_at,
                    last_used_step=0,
                    deleted_at=recent_deleted_at,
                ),
            ]
        )
        session.commit()

    assert main(["purge-disabled-totp", "--older-than-days", "30"]) == 0

    with get_session_factory()() as session:
        remaining = session.scalars(select(UserTotp)).all()
    assert [row.secret_ciphertext for row in remaining] == ["recent-ciphertext"]


def test_purge_rejects_non_positive_window() -> None:
    assert main(["purge-disabled-totp", "--older-than-days", "0"]) == 2
"""Test configuration.

Environment is prepared before the application modules are imported: the
suite never touches a production database or a production Redis database.
``TEST_DATABASE_URL`` and ``TEST_REDIS_URL`` are required so a run cannot
accidentally point at the wrong server.
"""

from __future__ import annotations

import base64
import os
import secrets
from collections.abc import Iterator
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, text

PROJECT_ROOT = Path(__file__).resolve().parents[1]

TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL", "")
TEST_REDIS_URL = os.environ.get("TEST_REDIS_URL", "")
HAS_EXTERNAL_SERVICES = bool(TEST_DATABASE_URL and TEST_REDIS_URL)

if HAS_EXTERNAL_SERVICES:
    os.environ["DATABASE_URL"] = TEST_DATABASE_URL
    os.environ["REDIS_URL"] = TEST_REDIS_URL
os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("JWT_SECRET", secrets.token_urlsafe(48))
os.environ.setdefault(
    "APP_KMS_MASTER_KEY_B64",
    base64.b64encode(secrets.token_bytes(32)).decode("ascii"),
)
os.environ.setdefault("APP_TOTP_ISSUER", "会员空间平台")
os.environ.setdefault("APP_TOTP_PENDING_TTL_SECONDS", "600")
os.environ.setdefault("APP_TOTP_REQUIRED_ROLES", "sys_admin,executive,ops_supervisor")
os.environ.setdefault("APP_TOTP_VERIFY_WINDOW", "1")


def pytest_collection_modifyitems(
    config: pytest.Config, items: list[pytest.Item]
) -> None:
    """Keep the offline unit subset runnable without PostgreSQL or Redis."""
    if HAS_EXTERNAL_SERVICES:
        return
    skip_integration = pytest.mark.skip(
        reason="TEST_DATABASE_URL and TEST_REDIS_URL are required for integration tests"
    )
    for item in items:
        if "unit" not in item.keywords:
            item.add_marker(skip_integration)


@pytest.fixture(scope="session", autouse=True)
def migrated_database() -> Iterator[None]:
    """Rebuild the test schema from the Alembic migration once per session."""
    if not HAS_EXTERNAL_SERVICES:
        yield
        return
    admin_engine = create_engine(TEST_DATABASE_URL, isolation_level="AUTOCOMMIT")
    with admin_engine.connect() as connection:
        connection.execute(text("DROP SCHEMA IF EXISTS public CASCADE"))
        connection.execute(text("CREATE SCHEMA public"))
    admin_engine.dispose()

    config = Config(str(PROJECT_ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(PROJECT_ROOT / "alembic"))
    command.upgrade(config, "head")
    yield


@pytest.fixture(autouse=True)
def clean_state(migrated_database: None) -> Iterator[None]:
    """Empty the business tables and pending Redis keys before every test."""
    if not HAS_EXTERNAL_SERVICES:
        yield
        return
    from app.db import get_engine
    from app.redis_store import get_redis

    with get_engine().begin() as connection:
        connection.execute(
            text(
                "TRUNCATE TABLE user_totp, users, organizations "
                "RESTART IDENTITY CASCADE"
            )
        )
    redis_client = get_redis()
    for key in redis_client.scan_iter(match="totp:pending:*"):
        redis_client.delete(key)
    yield


@pytest.fixture()
def client() -> Iterator["object"]:
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def allow_header_credentials():
    """Opt in to the header credential channel for one test only."""
    from app.config import get_settings
    from app.main import app

    settings = get_settings().model_copy(update={"allow_header_credentials": True})
    app.dependency_overrides[get_settings] = lambda: settings
    try:
        yield settings
    finally:
        app.dependency_overrides.pop(get_settings, None)

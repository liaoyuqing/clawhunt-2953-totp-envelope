"""Redis access for the short-lived pending TOTP secret."""

from __future__ import annotations

import uuid
from functools import lru_cache

import redis

from app.config import get_settings


@lru_cache(maxsize=1)
def get_redis() -> redis.Redis:
    """Connection pool shared by the process; URL and password come from env."""
    return redis.Redis.from_url(
        get_settings().redis_url,
        decode_responses=True,
        socket_connect_timeout=5,
        socket_timeout=5,
    )


def pending_key(user_id: uuid.UUID) -> str:
    """Redis key mandated by the order: ``totp:pending:{user_id}``."""
    return f"totp:pending:{user_id}"
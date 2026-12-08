"""One-command integration check: PG16 + Redis + pytest.

Works with the Docker Compose plugin or the standalone docker-compose
executable. Containers are removed together with their volumes afterwards.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMPOSE_FILES = ["-f", "compose.yaml", "-f", "compose.test.yaml"]
CONTAINERS = ("iam-totp-pg", "iam-totp-redis")


def _compose_base() -> list[str]:
    probe = subprocess.run(
        ["docker", "compose", "version"],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if probe.returncode == 0:
        return ["docker", "compose"]
    probe = subprocess.run(
        ["docker-compose", "--version"],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if probe.returncode == 0:
        return ["docker-compose"]
    raise SystemExit("Docker Compose plugin or docker-compose is required")


def _wait_healthy(env: dict[str, str]) -> None:
    deadline = time.monotonic() + 180
    for name in CONTAINERS:
        while time.monotonic() < deadline:
            probe = subprocess.run(
                ["docker", "inspect", "--format", "{{.State.Health.Status}}", name],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            if probe.returncode == 0 and probe.stdout.strip() == "healthy":
                break
            time.sleep(2)
        else:
            raise SystemExit(f"container {name} did not become healthy in 3 minutes")


def main() -> int:
    env = os.environ.copy()
    pg_port = env.setdefault("POSTGRES_PORT", "5433")
    redis_port = env.setdefault("REDIS_PORT", "6379")
    os.environ.setdefault("POSTGRES_USER", "iam")
    os.environ.setdefault("POSTGRES_DB", "iam_totp_test")
    os.environ.setdefault("POSTGRES_PASSWORD", "iam")
    env.update(os.environ)
    compose = _compose_base()
    try:
        subprocess.run(
            [*compose, *COMPOSE_FILES, "up", "-d", "postgres", "redis"],
            cwd=ROOT,
            env=env,
            check=True,
        )
        _wait_healthy(env)
        env["TEST_DATABASE_URL"] = (
            "postgresql+psycopg://"
            f"{env['POSTGRES_USER']}:{env['POSTGRES_PASSWORD']}"
            f"@127.0.0.1:{pg_port}/iam_totp_test"
        )
        env["TEST_REDIS_URL"] = f"redis://127.0.0.1:{redis_port}/5"
        return subprocess.run(
            [sys.executable, "-m", "pytest", "-q"],
            cwd=ROOT,
            env=env,
        ).returncode
    finally:
        subprocess.run(
            [*compose, *COMPOSE_FILES, "down", "-v"],
            cwd=ROOT,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


if __name__ == "__main__":
    raise SystemExit(main())

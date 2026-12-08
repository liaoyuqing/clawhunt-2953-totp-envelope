"""Small operator CLI for creating demo organizations and users.

Passwords are read from an environment variable named by ``--password-env``
so they never appear in shell history or the process list.
"""

from __future__ import annotations

import argparse
import os
import sys

from sqlalchemy import select

from app.db import get_session_factory
from app.models import Organization, User
from app.security import hash_password


def _create_org(args: argparse.Namespace) -> int:
    with get_session_factory()() as session:
        existing = session.scalar(
            select(Organization).where(Organization.org_code == args.code)
        )
        if existing is not None:
            print(f"organization already exists: {existing.org_code} id={existing.id}")
            return 0
        org = Organization(org_code=args.code, name=args.name)
        session.add(org)
        session.commit()
        print(f"organization created: {org.org_code} id={org.id}")
    return 0


def _create_user(args: argparse.Namespace) -> int:
    password = os.environ.get(args.password_env)
    if not password or len(password) < 12:
        print(
            f"error: set {args.password_env} to a password of at least 12 characters",
            file=sys.stderr,
        )
        return 2
    with get_session_factory()() as session:
        org = session.scalar(
            select(Organization).where(
                Organization.org_code == args.org_code,
                Organization.deleted_at.is_(None),
            )
        )
        if org is None:
            print(f"error: unknown organization code {args.org_code}", file=sys.stderr)
            return 2
        existing = session.scalar(
            select(User).where(
                User.org_id == org.id,
                User.login_name == args.login_name,
                User.deleted_at.is_(None),
            )
        )
        if existing is not None:
            print(f"user already exists: {existing.login_name} id={existing.id}")
            return 0
        user = User(
            org_id=org.id,
            login_name=args.login_name,
            display_name=args.display_name,
            password_hash=hash_password(password),
            roles=sorted(set(args.role)),
        )
        session.add(user)
        session.commit()
        print(f"user created: {user.login_name} id={user.id} roles={user.roles}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    subparsers = parser.add_subparsers(dest="command", required=True)

    org_parser = subparsers.add_parser("create-org")
    org_parser.add_argument("--code", required=True)
    org_parser.add_argument("--name", required=True)
    org_parser.set_defaults(handler=_create_org)

    user_parser = subparsers.add_parser("create-user")
    user_parser.add_argument("--org-code", required=True)
    user_parser.add_argument("--login-name", required=True)
    user_parser.add_argument("--display-name", default=None)
    user_parser.add_argument("--role", action="append", default=[])
    user_parser.add_argument("--password-env", default="SEED_PASSWORD")
    user_parser.set_defaults(handler=_create_user)

    args = parser.parse_args(argv)
    return int(args.handler(args))


if __name__ == "__main__":
    raise SystemExit(main())
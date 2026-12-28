"""Admin account bootstrap CLI (INFRA-04).

Usage:
  DATABASE_URL=... python -m app.cli_admin --email admin@example.com --password '...' [--enable-mfa]
"""

from __future__ import annotations

import argparse
import asyncio
import os
import uuid

from sqlalchemy import select

from app.auth.mfa import build_otpauth_uri, generate_totp_secret
from app.auth.passwords import hash_password
from app.db.models import AuditLog, User
from app.db.session import create_engine_and_sessionmaker, session_scope


async def bootstrap_admin(*, email: str, password: str, enable_mfa: bool) -> None:
    db_url = os.environ.get("DATABASE_URL")
    if not db_url:
        raise RuntimeError("DATABASE_URL environment variable is required")
    if len(password) < 12:
        raise ValueError("Admin password must be at least 12 characters")

    norm_email = email.strip().lower()
    engine, session_factory = create_engine_and_sessionmaker(db_url)
    try:
        async for session in session_scope(session_factory):
            res = await session.execute(select(User).where(User.email == norm_email))
            user = res.scalar_one_or_none()
            if user is None:
                user = User(
                    id=str(uuid.uuid4()),
                    email=norm_email,
                    pw_hash=hash_password(password),
                    role="admin",
                )
                session.add(user)
                action = "admin.bootstrap_create"
            else:
                user.role = "admin"
                user.pw_hash = hash_password(password)
                action = "admin.bootstrap_promote"

            mfa_uri: str | None = None
            if enable_mfa:
                secret = generate_totp_secret()
                user.mfa_secret = secret
                user.mfa_enabled = True
                mfa_uri = build_otpauth_uri(secret=secret, email=norm_email)

            session.add(AuditLog(actor="cli_admin", action=action, object=f"user:{user.id}"))
        print(f"Admin ready: {norm_email} (role=admin)")
        if mfa_uri is not None:
            print(f"MFA enabled. Enrollment URI: {mfa_uri}")
    finally:
        await engine.dispose()


def main() -> None:
    parser = argparse.ArgumentParser(description="Bootstrap or promote a Lattice admin user.")
    parser.add_argument("--email", required=True, help="Admin email address")
    parser.add_argument("--password", required=True, help="Admin password (>= 12 chars)")
    parser.add_argument("--enable-mfa", action="store_true", help="Provision and enable TOTP MFA")
    args = parser.parse_args()
    asyncio.run(bootstrap_admin(email=args.email, password=args.password, enable_mfa=args.enable_mfa))


if __name__ == "__main__":
    main()

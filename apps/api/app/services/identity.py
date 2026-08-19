"""
AURA API — Identity Resolution Service.

Implements the authoritative (issuer, subject) → AURA UUID mapping.

Security properties:
  - Email is never used for identity lookup or account linking.
  - Concurrency-safe: uses INSERT ... ON CONFLICT DO NOTHING + re-select pattern.
  - If two concurrent first-logins race on the same (issuer, subject),
    one will insert and the other will re-select — both converge on one identity.
  - Changing email does not change the AURA identity.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.logging import get_logger
from app.models.user import ExternalIdentity, User

logger = get_logger("aura.services.identity")


async def get_or_create_user(
    db: AsyncSession,
    *,
    issuer: str,
    subject: str,
    email_at_login: str | None = None,
    display_name: str | None = None,
) -> User:
    """
    Resolve or create the AURA user for the given (issuer, subject) pair.

    This is the ONLY place where external OIDC identity maps to AURA UUID.
    Email is recorded for audit but NEVER used for lookup or auto-linking.

    Args:
        db: Database session.
        issuer: Validated OIDC issuer URL from trusted auth library output.
        subject: Validated OIDC subject claim from trusted auth library output.
        email_at_login: Email reported by provider (audit only, not identity).
        display_name: Display name hint from provider (profile data only).

    Returns:
        The AURA User object with stable internal UUID.
    """
    if not issuer or not subject:
        raise ValueError("issuer and subject are required for identity resolution")

    # ── Step 1: Look up existing ExternalIdentity by (issuer, subject) ────────
    result = await db.execute(
        select(ExternalIdentity).where(
            ExternalIdentity.issuer == issuer,
            ExternalIdentity.subject == subject,
        )
    )
    existing_identity = result.scalar_one_or_none()

    if existing_identity is not None:
        # Identity already exists — return the mapped user.
        # Do NOT update email here — email changes must not re-link identities.
        user_result = await db.execute(
            select(User).where(User.id == existing_identity.user_id)
        )
        user = user_result.scalar_one()
        logger.info(
            "identity_resolved_existing",
            aura_user_id=str(user.id),
            issuer=issuer,
        )
        return user

    # ── Step 2: New identity — create user + external_identity atomically ─────
    # Create the AURA user record first.
    now = datetime.now(timezone.utc)
    new_user = User(
        id=uuid.uuid4(),
        email=email_at_login,      # Profile data only — not identity
        display_name=display_name,
        created_at=now,
        updated_at=now,
    )
    db.add(new_user)

    # Use INSERT ... ON CONFLICT DO NOTHING to handle concurrent first-logins.
    # If two requests race on the same (issuer, subject):
    #   - One succeeds with the insert.
    #   - The other's insert is silently ignored by ON CONFLICT DO NOTHING.
    #   - We then re-select to find the winner's identity.
    stmt = (
        pg_insert(ExternalIdentity)
        .values(
            id=uuid.uuid4(),
            user_id=new_user.id,
            issuer=issuer,
            subject=subject,
            email_at_login=email_at_login,
            created_at=now,
            updated_at=now,
        )
        .on_conflict_do_nothing(
            index_elements=["issuer", "subject"]
        )
    )

    try:
        await db.flush()  # Flush user first to satisfy FK constraint
        result = await db.execute(stmt)
        await db.commit()

        if result.rowcount == 0:
            # Race condition: another request created the identity first.
            # Rollback the user we just added and re-select the winner.
            await db.rollback()

            conflict_result = await db.execute(
                select(ExternalIdentity).where(
                    ExternalIdentity.issuer == issuer,
                    ExternalIdentity.subject == subject,
                )
            )
            conflict_identity = conflict_result.scalar_one()
            user_result = await db.execute(
                select(User).where(User.id == conflict_identity.user_id)
            )
            user = user_result.scalar_one()
            logger.info(
                "identity_resolved_race_condition",
                aura_user_id=str(user.id),
                issuer=issuer,
            )
            return user

    except Exception:
        await db.rollback()
        raise

    logger.info(
        "identity_created",
        aura_user_id=str(new_user.id),
        issuer=issuer,
    )
    return new_user

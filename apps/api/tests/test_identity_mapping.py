"""
AURA Security Tests — Identity Mapping (SG01-02)

Proves the (issuer, subject) → AURA UUID mapping is:
  - Stable: same issuer + same subject always returns the same UUID
  - Provider-isolated: different issuer + same subject → different identity
  - Email-independent: same email + different provider → no auto-linking
  - Email-change-stable: changing email does not change AURA identity
"""
from __future__ import annotations

import uuid

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.user import ExternalIdentity, User
from app.services.identity import get_or_create_user


@pytest.mark.asyncio
async def test_same_issuer_same_subject_returns_same_user(db_session: AsyncSession) -> None:
    """
    SG01-02: Same (issuer, subject) must always resolve to the same AURA UUID.
    """
    issuer = "https://accounts.google.com"
    subject = "google-user-12345"

    user_first = await get_or_create_user(
        db_session, issuer=issuer, subject=subject, email_at_login="alice@example.com"
    )
    user_second = await get_or_create_user(
        db_session, issuer=issuer, subject=subject, email_at_login="alice@example.com"
    )

    assert user_first.id == user_second.id, (
        f"Same (issuer, subject) returned different UUIDs: "
        f"{user_first.id} vs {user_second.id}"
    )


@pytest.mark.asyncio
async def test_different_issuer_same_subject_returns_different_user(db_session: AsyncSession) -> None:
    """
    SG01-02: Different issuer + same subject must produce different AURA identities.
    Two OIDC providers can both have a user with subject "12345" — they are different people.
    """
    subject = "shared-subject-12345"
    issuer_google = "https://accounts.google.com"
    issuer_github = "https://github.com"

    user_google = await get_or_create_user(
        db_session, issuer=issuer_google, subject=subject, email_at_login="user@gmail.com"
    )
    user_github = await get_or_create_user(
        db_session, issuer=issuer_github, subject=subject, email_at_login="user@github.com"
    )

    assert user_google.id != user_github.id, (
        "IDENTITY VIOLATION: Different providers with same subject produced same AURA UUID. "
        "UNIQUE(issuer, subject) constraint is not functioning correctly."
    )

    # Verify two separate external_identities exist
    result = await db_session.execute(
        select(ExternalIdentity).where(ExternalIdentity.subject == subject)
    )
    identities = result.scalars().all()
    assert len(identities) == 2, f"Expected 2 external identities, found {len(identities)}"
    issuers_found = {i.issuer for i in identities}
    assert issuer_google in issuers_found
    assert issuer_github in issuers_found


@pytest.mark.asyncio
async def test_same_email_different_provider_no_auto_linking(db_session: AsyncSession) -> None:
    """
    SG01-02: Same email address from different providers must NOT cause account auto-linking.
    Email is profile data, not identity. Two different (issuer, subject) pairs with
    the same email must create two separate AURA identities.
    """
    shared_email = "same@example.com"

    user_a = await get_or_create_user(
        db_session,
        issuer="https://accounts.google.com",
        subject="google-abc",
        email_at_login=shared_email,
    )
    user_b = await get_or_create_user(
        db_session,
        issuer="https://login.microsoftonline.com",
        subject="microsoft-xyz",
        email_at_login=shared_email,
    )

    assert user_a.id != user_b.id, (
        "AUTO-LINK VIOLATION: Same email from different providers produced same AURA UUID. "
        "Email must never be used as identity boundary."
    )


@pytest.mark.asyncio
async def test_email_change_does_not_change_aura_identity(db_session: AsyncSession) -> None:
    """
    SG01-02: A user's email changing must not affect their AURA identity.
    The AURA UUID is stable regardless of email updates.
    """
    issuer = "https://accounts.google.com"
    subject = "stable-user-999"

    # First login with original email
    user_original = await get_or_create_user(
        db_session,
        issuer=issuer,
        subject=subject,
        email_at_login="original@example.com",
    )
    original_uuid = user_original.id

    # Second login with changed email (same OIDC identity)
    user_after_email_change = await get_or_create_user(
        db_session,
        issuer=issuer,
        subject=subject,
        email_at_login="changed@example.com",  # Email changed at provider
    )

    assert user_after_email_change.id == original_uuid, (
        "IDENTITY VIOLATION: Email change produced a new AURA UUID. "
        f"Original: {original_uuid}, After change: {user_after_email_change.id}"
    )


@pytest.mark.asyncio
async def test_identity_constraint_is_on_issuer_and_subject_not_subject_alone(
    db_session: AsyncSession,
) -> None:
    """
    SG01-02: The uniqueness constraint must be on (issuer, subject) composite,
    not on subject alone. This directly tests the DB-level constraint is correct.
    """
    subject = "same-subject-for-constraint-test"

    # Insert identity for provider A
    user_a = await get_or_create_user(
        db_session,
        issuer="https://provider-a.example.com",
        subject=subject,
        email_at_login="a@example.com",
    )

    # Insert identity for provider B with same subject — must succeed (not conflict)
    user_b = await get_or_create_user(
        db_session,
        issuer="https://provider-b.example.com",
        subject=subject,
        email_at_login="b@example.com",
    )

    assert user_a.id != user_b.id, (
        "The unique constraint appears to be on 'subject' alone, not '(issuer, subject)'. "
        "This is a critical identity boundary violation."
    )

    # Verify the external_identity records exist correctly
    result = await db_session.execute(
        select(ExternalIdentity).where(ExternalIdentity.subject == subject)
    )
    identities = result.scalars().all()
    assert len(identities) == 2
    assert {i.issuer for i in identities} == {
        "https://provider-a.example.com",
        "https://provider-b.example.com",
    }

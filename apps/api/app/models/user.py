"""
AURA API — SQLAlchemy models for users and external identities.

Identity model:
  (issuer, subject) → AURA internal user UUID

Security properties:
  - Email is never the identity boundary. It is stored as optional profile data only.
  - UNIQUE(issuer, subject) is enforced at the database level.
  - Changing email does not change AURA identity.
  - Different OIDC providers with the same subject string → separate identities.
  - Accounts are never auto-linked by email.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import DateTime, ForeignKey, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    """
    AURA internal user. Identified by UUID, not by external provider identity.

    The internal UUID is the authoritative AURA identity. It is stable
    across email changes, provider changes, and account updates.
    """
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True,
        default=uuid.uuid4,
        comment="AURA internal user UUID — authoritative identity",
    )
    # Email is optional profile data, NOT an identity key.
    # Changing email does not change AURA identity.
    email: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        comment="Display email — not used for identity resolution",
    )
    display_name: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=_utcnow,
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=_utcnow,
        onupdate=_utcnow,
        nullable=False,
    )

    # Relationships
    external_identities: Mapped[list["ExternalIdentity"]] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
        lazy="select",
    )
    preferences: Mapped[list["ProfilePreference"]] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
        lazy="select",
    )

    def __repr__(self) -> str:
        return f"<User id={self.id}>"


class ExternalIdentity(Base):
    """
    Maps an external OIDC identity (issuer, subject) → AURA user UUID.

    The UNIQUE(issuer, subject) constraint is the authoritative identity boundary.
    It is enforced at the database level to be concurrency-safe.

    Do NOT use UNIQUE(subject) — the same subject string can appear for
    different issuers (different OIDC providers) and must map to different identities.
    """
    __tablename__ = "external_identities"
    __table_args__ = (
        # Authoritative identity constraint — enforced in the DB
        UniqueConstraint("issuer", "subject", name="uq_external_identities_issuer_subject"),
        {
            "comment": (
                "Maps (issuer, subject) → AURA user UUID. "
                "UNIQUE(issuer, subject) is the identity boundary. "
                "Email is never used for auto-linking."
            )
        },
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    # The validated OIDC issuer URL (e.g. "https://accounts.google.com")
    issuer: Mapped[str] = mapped_column(Text, nullable=False)
    # The validated OIDC subject (provider's stable user identifier)
    subject: Mapped[str] = mapped_column(Text, nullable=False)
    # Optional: the email reported by the provider at login time.
    # Stored for audit purposes only — never used for identity resolution.
    email_at_login: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=_utcnow,
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=_utcnow,
        onupdate=_utcnow,
        nullable=False,
    )

    user: Mapped["User"] = relationship(back_populates="external_identities")

    def __repr__(self) -> str:
        return f"<ExternalIdentity issuer={self.issuer!r} subject={self.subject!r} user_id={self.user_id}>"


class ProfilePreference(Base):
    """
    Sprint-0 representative user-owned resource for BOLA/authorization testing.

    Every preference is owned by exactly one AURA user (user_id = AURA UUID).
    Authorization is enforced exclusively from the authenticated JWT sub claim.
    The API never trusts user_id supplied by the browser.
    """
    __tablename__ = "profile_preferences"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
        comment="Owner AURA UUID — determined from authenticated JWT, never from request body",
    )
    key: Mapped[str] = mapped_column(Text, nullable=False)
    value: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=_utcnow,
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=_utcnow,
        onupdate=_utcnow,
        nullable=False,
    )

    user: Mapped["User"] = relationship(back_populates="preferences")

    def __repr__(self) -> str:
        return f"<ProfilePreference id={self.id} user_id={self.user_id} key={self.key!r}>"

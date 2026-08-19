"""
AURA API — ProfilePreferences router.

BOLA/IDOR protection:
  - Resource ownership is determined exclusively from the authenticated JWT sub claim.
  - The API NEVER trusts user_id, owner_id, or any identity value from request bodies
    or query parameters for authorization purposes.
  - Resources not owned by the authenticated user return 404 (non-enumerating)
    to avoid information leakage about resource existence.
"""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.jwt_validator import get_authenticated_user_id
from app.core.database import get_db
from app.core.logging import get_logger
from app.models.user import ProfilePreference
from app.schemas.schemas import (
    ProfilePreferenceCreate,
    ProfilePreferenceResponse,
    ProfilePreferenceUpdate,
)

router = APIRouter(prefix="/api/v1/me/preferences", tags=["preferences"])
logger = get_logger("aura.routers.preferences")


async def _get_owned_preference(
    preference_id: uuid.UUID,
    db: AsyncSession,
    authenticated_user_id: str,
) -> ProfilePreference:
    """
    Fetch a preference and verify ownership.

    Returns 404 for both "not found" and "owned by another user" to avoid
    leaking information about whether a resource exists for a given ID.
    """
    result = await db.execute(
        select(ProfilePreference).where(
            ProfilePreference.id == preference_id,
            # Ownership check: must match authenticated user's UUID
            ProfilePreference.user_id == uuid.UUID(authenticated_user_id),
        )
    )
    preference = result.scalar_one_or_none()

    if preference is None:
        # Return 404, not 403, to avoid enumerating resources
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Preference not found",
        )

    return preference


@router.post(
    "",
    response_model=ProfilePreferenceResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_preference(
    body: ProfilePreferenceCreate,
    db: AsyncSession = Depends(get_db),
    authenticated_user_id: str = Depends(get_authenticated_user_id),
) -> ProfilePreference:
    """Create a new profile preference for the authenticated user."""
    # user_id comes ONLY from the validated JWT sub — never from the request body
    preference = ProfilePreference(
        user_id=uuid.UUID(authenticated_user_id),
        key=body.key,
        value=body.value,
    )
    db.add(preference)
    await db.commit()
    await db.refresh(preference)

    logger.info(
        "preference_created",
        preference_id=str(preference.id),
        user_id=authenticated_user_id,
    )
    return preference


@router.get("", response_model=list[ProfilePreferenceResponse])
async def list_preferences(
    db: AsyncSession = Depends(get_db),
    authenticated_user_id: str = Depends(get_authenticated_user_id),
) -> list[ProfilePreference]:
    """List all preferences for the authenticated user."""
    result = await db.execute(
        select(ProfilePreference).where(
            ProfilePreference.user_id == uuid.UUID(authenticated_user_id)
        )
    )
    return list(result.scalars().all())


@router.get("/{preference_id}", response_model=ProfilePreferenceResponse)
async def get_preference(
    preference_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    authenticated_user_id: str = Depends(get_authenticated_user_id),
) -> ProfilePreference:
    """Get a specific preference. Returns 404 if not found or not owned."""
    return await _get_owned_preference(preference_id, db, authenticated_user_id)


@router.patch("/{preference_id}", response_model=ProfilePreferenceResponse)
async def update_preference(
    preference_id: uuid.UUID,
    body: ProfilePreferenceUpdate,
    db: AsyncSession = Depends(get_db),
    authenticated_user_id: str = Depends(get_authenticated_user_id),
) -> ProfilePreference:
    """Update a preference value. Returns 404 if not found or not owned."""
    preference = await _get_owned_preference(preference_id, db, authenticated_user_id)
    preference.value = body.value
    await db.commit()
    await db.refresh(preference)

    logger.info(
        "preference_updated",
        preference_id=str(preference_id),
        user_id=authenticated_user_id,
    )
    return preference


@router.delete("/{preference_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_preference(
    preference_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    authenticated_user_id: str = Depends(get_authenticated_user_id),
) -> None:
    """Delete a preference. Returns 404 if not found or not owned."""
    preference = await _get_owned_preference(preference_id, db, authenticated_user_id)
    await db.delete(preference)
    await db.commit()

    logger.info(
        "preference_deleted",
        preference_id=str(preference_id),
        user_id=authenticated_user_id,
    )

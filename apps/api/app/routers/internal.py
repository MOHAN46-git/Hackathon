"""
AURA API — Internal identity resolution endpoint.

This endpoint is called by the BFF (Next.js/Auth.js) during sign-in
to resolve or create the AURA internal UUID for a given (issuer, subject) pair.

Security:
  - Requires a valid AURA backend JWT (same auth as other protected endpoints)
  - Input: validated OIDC issuer and subject from trusted Auth.js output
  - Does NOT accept user_id or email as identity authority
  - The BFF uses a system-level JWT for this internal call
"""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.jwt_validator import get_authenticated_user_id
from app.core.database import get_db
from app.core.logging import get_logger
from app.models.user import User
from app.services.identity import get_or_create_user

router = APIRouter(prefix="/internal", tags=["internal"])
logger = get_logger("aura.routers.internal")


class IdentityResolveRequest(BaseModel):
    """Request from BFF to resolve OIDC identity → AURA UUID."""
    issuer: str = Field(..., min_length=1, max_length=2048)
    subject: str = Field(..., min_length=1, max_length=1024)
    email_at_login: str | None = Field(None, max_length=1024)
    display_name: str | None = Field(None, max_length=512)


class IdentityResolveResponse(BaseModel):
    """Response containing AURA internal UUID."""
    aura_user_id: str


@router.post("/identity/resolve", response_model=IdentityResolveResponse)
async def resolve_identity(
    body: IdentityResolveRequest,
    db: AsyncSession = Depends(get_db),
    # Require valid backend JWT for this internal endpoint too
    _authenticated: str = Depends(get_authenticated_user_id),
) -> IdentityResolveResponse:
    """
    Resolve or create AURA user identity for an OIDC (issuer, subject) pair.

    Called by the BFF during Auth.js sign-in.
    Email is recorded for audit only — never used for identity resolution.
    """
    user: User = await get_or_create_user(
        db,
        issuer=body.issuer,
        subject=body.subject,
        email_at_login=body.email_at_login,
        display_name=body.display_name,
    )

    return IdentityResolveResponse(aura_user_id=str(user.id))

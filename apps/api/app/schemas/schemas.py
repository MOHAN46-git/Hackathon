"""
AURA API — Pydantic schemas for API request/response validation.
"""
from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class ProfilePreferenceCreate(BaseModel):
    """Request body for creating a ProfilePreference."""
    key: str = Field(..., min_length=1, max_length=255)
    value: str = Field(..., min_length=1, max_length=4096)


class ProfilePreferenceUpdate(BaseModel):
    """Request body for updating a ProfilePreference."""
    value: str = Field(..., min_length=1, max_length=4096)


class ProfilePreferenceResponse(BaseModel):
    """API response for a ProfilePreference resource."""
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    # Note: user_id is intentionally included for debugging/audit but
    # the API never uses it for authorization — only the JWT sub is used.
    user_id: uuid.UUID
    key: str
    value: str
    created_at: datetime
    updated_at: datetime


class UserResponse(BaseModel):
    """Browser-visible AURA user profile. Contains NO provider credentials."""
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    display_name: str | None = None
    email: str | None = None
    created_at: datetime


class ErrorResponse(BaseModel):
    """Generic API error response. Never exposes internal details."""
    error: str
    request_id: str | None = None

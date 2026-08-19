"""
AURA Security Tests — CORS Configuration

Tests that:
  ✓ Allowed origins receive CORS headers
  ✓ Non-allowlisted origins are rejected (no CORS headers)
  ✓ Wildcard + credentials is never configured
  ✓ Settings validation rejects wildcard in production
"""
from __future__ import annotations

import os

import pytest
from httpx import AsyncClient

from app.core.config import Settings


@pytest.mark.asyncio
async def test_allowed_origin_receives_cors_headers(client: AsyncClient) -> None:
    """A request from the configured allowed origin must receive CORS headers."""
    response = await client.options(
        "/health",
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "GET",
        },
    )
    # Origin must be reflected in Access-Control-Allow-Origin
    assert response.headers.get("access-control-allow-origin") == "http://localhost:3000", (
        f"Expected CORS header for allowed origin, got: "
        f"{response.headers.get('access-control-allow-origin')}"
    )


@pytest.mark.asyncio
async def test_disallowed_origin_gets_no_cors_headers(client: AsyncClient) -> None:
    """A request from an unknown origin must NOT receive CORS Allow headers."""
    response = await client.options(
        "/health",
        headers={
            "Origin": "https://evil.attacker.example.com",
            "Access-Control-Request-Method": "GET",
        },
    )
    allow_origin = response.headers.get("access-control-allow-origin", "")
    assert "evil.attacker.example.com" not in allow_origin, (
        f"CORS VIOLATION: Attacker origin was allowed: {allow_origin!r}"
    )
    assert allow_origin != "*", "Wildcard CORS should never be returned"


def test_production_wildcard_cors_raises_at_startup() -> None:
    """Settings must reject wildcard ALLOWED_ORIGINS in production."""
    with pytest.raises(Exception) as exc_info:
        Settings(
            app_env="production",
            database_url="postgresql+asyncpg://aura_app:pass@localhost/aura_prod",
            aura_jwt_secret="a" * 50,  # Strong enough
            allowed_origins="*",
        )
    error_msg = str(exc_info.value)
    assert "*" in error_msg or "wildcard" in error_msg.lower() or "ALLOWED_ORIGINS" in error_msg, (
        f"Expected error about wildcard CORS, got: {error_msg}"
    )


def test_production_sqlite_raises_at_startup() -> None:
    """Settings must reject SQLite DATABASE_URL in production."""
    with pytest.raises(Exception) as exc_info:
        Settings(
            app_env="production",
            database_url="sqlite:///./aura.db",
            aura_jwt_secret="a" * 50,
            allowed_origins="https://app.example.com",
        )
    assert "sqlite" in str(exc_info.value).lower() or "SQLite" in str(exc_info.value)


def test_weak_jwt_secret_raises_at_startup() -> None:
    """Settings must reject JWT secrets shorter than 32 characters."""
    with pytest.raises(Exception) as exc_info:
        Settings(
            app_env="development",
            database_url="sqlite+aiosqlite:///:memory:",
            aura_jwt_secret="tooshort",
            allowed_origins="http://localhost:3000",
        )
    assert "AURA_JWT_SECRET" in str(exc_info.value) or "32" in str(exc_info.value)

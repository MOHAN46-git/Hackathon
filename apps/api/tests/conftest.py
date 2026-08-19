"""
AURA API — Test configuration and fixtures.

Uses SQLite for in-memory testing (no PostgreSQL required for unit/security tests).
The identity_service tests use the real async engine against an in-memory DB.
"""
from __future__ import annotations

import os
import uuid
from datetime import datetime, timedelta, timezone
from typing import AsyncGenerator

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

# Set test environment BEFORE importing app modules
os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("DATABASE_URL", "sqlite+aiosqlite:///:memory:")
os.environ.setdefault("AURA_JWT_SECRET", "test-secret-for-unit-tests-minimum-32-chars-ok")
os.environ.setdefault("AURA_JWT_ISSUER", "aura-bff")
os.environ.setdefault("AURA_JWT_AUDIENCE", "aura-api")
os.environ.setdefault("ALLOWED_ORIGINS", "http://localhost:3000")

from jose import jwt

from app.core.config import get_settings
from app.core.database import Base, get_db
from app.main import app

TEST_JWT_SECRET = "test-secret-for-unit-tests-minimum-32-chars-ok"
TEST_JWT_ISSUER = "aura-bff"
TEST_JWT_AUDIENCE = "aura-api"
TEST_JWT_ALGORITHM = "HS256"


def make_aura_jwt(
    user_id: str | None = None,
    issuer: str = TEST_JWT_ISSUER,
    audience: str = TEST_JWT_AUDIENCE,
    secret: str = TEST_JWT_SECRET,
    algorithm: str = TEST_JWT_ALGORITHM,
    exp_delta_seconds: int = 300,
    extra_claims: dict | None = None,
    omit_claims: list[str] | None = None,
) -> str:
    """Mint a test JWT with configurable properties for positive and negative tests."""
    if user_id is None:
        user_id = str(uuid.uuid4())

    now = datetime.now(timezone.utc)
    payload: dict = {
        "sub": user_id,
        "iss": issuer,
        "aud": audience,
        "iat": now,
        "exp": now + timedelta(seconds=exp_delta_seconds),
    }

    if extra_claims:
        payload.update(extra_claims)

    if omit_claims:
        for claim in omit_claims:
            payload.pop(claim, None)

    return jwt.encode(payload, secret, algorithm=algorithm)


@pytest_asyncio.fixture(scope="function")
async def db_session() -> AsyncGenerator[AsyncSession, None]:
    """In-memory SQLite session for tests."""
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:",
        echo=False,
    )
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_factory = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
    )

    async with session_factory() as session:
        yield session

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await engine.dispose()


@pytest_asyncio.fixture(scope="function")
async def client(db_session: AsyncSession) -> AsyncGenerator[AsyncClient, None]:
    """Test HTTP client with DB override."""

    async def override_get_db() -> AsyncGenerator[AsyncSession, None]:
        yield db_session

    app.dependency_overrides[get_db] = override_get_db

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as ac:
        yield ac

    app.dependency_overrides.clear()

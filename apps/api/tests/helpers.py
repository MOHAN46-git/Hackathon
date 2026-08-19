"""
AURA API test helpers — shared functions for security tests.

make_aura_jwt: mint test JWTs with configurable properties.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from jose import jwt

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

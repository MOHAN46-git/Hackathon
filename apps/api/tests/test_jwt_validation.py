"""
AURA Security Tests — JWT Validation (SG01-03)

Tests every required JWT security case against a real FastAPI endpoint
(GET /api/v1/me/preferences) to prove the complete authentication boundary
rejects invalid credentials — not just the utility function.

Required test matrix:
  ✓ valid JWT → 200
  ✓ expired JWT → 401
  ✓ wrong issuer → 401
  ✓ wrong audience → 401
  ✓ invalid signature → 401
  ✓ unsupported algorithm (RS256 attempt) → 401
  ✓ malformed token (not a JWT) → 401
  ✓ missing required claims → 401
  ✓ unauthenticated request (no header) → 401
"""
from __future__ import annotations

import pytest
import pytest_asyncio
from httpx import AsyncClient

from tests.helpers import make_aura_jwt

# The protected endpoint used for all JWT boundary tests
PROTECTED_ENDPOINT = "/api/v1/me/preferences"


@pytest.mark.asyncio
async def test_valid_jwt_returns_200(client: AsyncClient) -> None:
    """Positive test: a valid AURA JWT must grant access."""
    token = make_aura_jwt()
    response = await client.get(
        PROTECTED_ENDPOINT,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 200, (
        f"Expected 200 for valid JWT, got {response.status_code}: {response.text}"
    )


@pytest.mark.asyncio
async def test_expired_jwt_returns_401(client: AsyncClient) -> None:
    """Expired JWT must be rejected with 401."""
    token = make_aura_jwt(exp_delta_seconds=-1)  # Already expired
    response = await client.get(
        PROTECTED_ENDPOINT,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 401, (
        f"Expected 401 for expired JWT, got {response.status_code}"
    )


@pytest.mark.asyncio
async def test_wrong_issuer_returns_401(client: AsyncClient) -> None:
    """JWT with wrong issuer must be rejected with 401."""
    token = make_aura_jwt(issuer="https://attacker.example.com")
    response = await client.get(
        PROTECTED_ENDPOINT,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 401, (
        f"Expected 401 for wrong issuer, got {response.status_code}"
    )


@pytest.mark.asyncio
async def test_wrong_audience_returns_401(client: AsyncClient) -> None:
    """JWT with wrong audience must be rejected with 401."""
    token = make_aura_jwt(audience="some-other-service")
    response = await client.get(
        PROTECTED_ENDPOINT,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 401, (
        f"Expected 401 for wrong audience, got {response.status_code}"
    )


@pytest.mark.asyncio
async def test_invalid_signature_returns_401(client: AsyncClient) -> None:
    """JWT signed with a different secret must be rejected with 401."""
    token = make_aura_jwt(secret="completely-different-secret-that-is-at-least-32-chars")
    response = await client.get(
        PROTECTED_ENDPOINT,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 401, (
        f"Expected 401 for invalid signature, got {response.status_code}"
    )


@pytest.mark.asyncio
async def test_unsupported_algorithm_rs256_returns_401(client: AsyncClient) -> None:
    """
    Algorithm confusion attack: attempt RS256 with HS256 secret.
    The validator must reject RS256 from the explicit allowlist check
    BEFORE attempting any decode.
    """
    # Use HS256 algorithm but claim RS256 in header — this is a common attack vector.
    # We construct a token that claims to be RS256 but is actually HMAC-signed.
    token = make_aura_jwt(algorithm="HS256")
    # Tamper with the header to claim RS256
    import base64
    import json
    parts = token.split(".")
    header = json.loads(base64.urlsafe_b64decode(parts[0] + "=="))
    header["alg"] = "RS256"
    tampered_header = base64.urlsafe_b64encode(
        json.dumps(header).encode()
    ).rstrip(b"=").decode()
    tampered_token = f"{tampered_header}.{parts[1]}.{parts[2]}"

    response = await client.get(
        PROTECTED_ENDPOINT,
        headers={"Authorization": f"Bearer {tampered_token}"},
    )
    assert response.status_code == 401, (
        f"Expected 401 for RS256 algorithm claim, got {response.status_code}"
    )


@pytest.mark.asyncio
async def test_none_algorithm_returns_401(client: AsyncClient) -> None:
    """
    'none' algorithm attack: unsigned JWT must be rejected.
    The algorithm allowlist must reject 'none'.
    """
    import base64
    import json
    # Construct a JWT with alg=none (no signature)
    header = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).rstrip(b"=").decode()
    payload_data = {
        "sub": "attacker-uuid",
        "iss": "aura-bff",
        "aud": "aura-api",
        "iat": 1700000000,
        "exp": 9999999999,
    }
    payload = base64.urlsafe_b64encode(json.dumps(payload_data).encode()).rstrip(b"=").decode()
    token = f"{header}.{payload}."

    response = await client.get(
        PROTECTED_ENDPOINT,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 401, (
        f"Expected 401 for 'none' algorithm, got {response.status_code}"
    )


@pytest.mark.asyncio
async def test_malformed_token_returns_401(client: AsyncClient) -> None:
    """Completely malformed token (not a JWT structure) must be rejected."""
    response = await client.get(
        PROTECTED_ENDPOINT,
        headers={"Authorization": "Bearer this-is-not-a-jwt-at-all"},
    )
    assert response.status_code == 401, (
        f"Expected 401 for malformed token, got {response.status_code}"
    )


@pytest.mark.asyncio
async def test_missing_required_claims_returns_401(client: AsyncClient) -> None:
    """JWT missing the 'sub' claim must be rejected."""
    token = make_aura_jwt(omit_claims=["sub"])
    response = await client.get(
        PROTECTED_ENDPOINT,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 401, (
        f"Expected 401 for missing sub claim, got {response.status_code}"
    )


@pytest.mark.asyncio
async def test_missing_exp_claim_returns_401(client: AsyncClient) -> None:
    """JWT missing the 'exp' claim must be rejected."""
    token = make_aura_jwt(omit_claims=["exp"])
    response = await client.get(
        PROTECTED_ENDPOINT,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 401, (
        f"Expected 401 for missing exp claim, got {response.status_code}"
    )


@pytest.mark.asyncio
async def test_unauthenticated_request_returns_401(client: AsyncClient) -> None:
    """Request with no Authorization header must be rejected with 401."""
    response = await client.get(PROTECTED_ENDPOINT)
    assert response.status_code == 401, (
        f"Expected 401 for unauthenticated request, got {response.status_code}"
    )


@pytest.mark.asyncio
async def test_bearer_prefix_required(client: AsyncClient) -> None:
    """Token without 'Bearer' scheme must be rejected."""
    token = make_aura_jwt()
    response = await client.get(
        PROTECTED_ENDPOINT,
        headers={"Authorization": token},  # Missing "Bearer " prefix
    )
    assert response.status_code == 401, (
        f"Expected 401 for non-Bearer auth scheme, got {response.status_code}"
    )

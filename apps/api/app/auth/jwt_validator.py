"""
AURA API — JWT Validator.

Validates AURA-issued backend JWTs (minted by the BFF for server-to-server auth).

Security properties:
  - Explicit algorithm allowlist: only HS256. Never trusts alg from token header.
  - Verifies: signature, issuer, audience, expiration, required claims.
  - All failures raise HTTP 401 — fails closed.
  - Algorithm confusion (RS256/none/etc.) is rejected before decoding.
"""
from __future__ import annotations

from typing import Any

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import ExpiredSignatureError, JWTError, jwt
from jose.exceptions import JWTClaimsError

from app.core.config import Settings, get_settings
from app.core.logging import get_logger

logger = get_logger("aura.auth.jwt")

# Explicit allowlist — attacker-controlled "alg" headers can never override this
_ALLOWED_ALGORITHMS: list[str] = ["HS256"]

# HTTP 401 — returned for ALL authentication failures (fail closed)
_AUTH_ERROR = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Authentication required",
    headers={"WWW-Authenticate": "Bearer"},
)

_bearer_scheme = HTTPBearer(auto_error=False)


def decode_and_validate_aura_jwt(
    token: str,
    settings: Settings,
) -> dict[str, Any]:
    """
    Decode and validate an AURA backend JWT.

    Args:
        token: Raw JWT string from the Authorization header.
        settings: Application settings containing signing secret and claims config.

    Returns:
        Validated claims dict on success.

    Raises:
        HTTPException(401): On any validation failure (fail closed).
    """
    # 1. Reject unsupported algorithms before any decode attempt.
    #    We inspect the unverified header WITHOUT trusting any signature.
    try:
        unverified_header = jwt.get_unverified_header(token)
    except JWTError:
        logger.warning("jwt_validation_failed", reason="malformed_token_header")
        raise _AUTH_ERROR

    alg = unverified_header.get("alg", "")
    if alg not in _ALLOWED_ALGORITHMS:
        logger.warning(
            "jwt_validation_failed",
            reason="unsupported_algorithm",
            # Log the rejected alg name for diagnostics (not a secret value)
            rejected_alg=alg,
        )
        raise _AUTH_ERROR

    # 2. Validate signature, issuer, audience, expiration, and claims.
    #    jose raises specific exceptions we convert to generic 401.
    try:
        payload: dict[str, Any] = jwt.decode(
            token,
            settings.aura_jwt_secret,
            algorithms=_ALLOWED_ALGORITHMS,  # Allowlist enforced at decode level too
            issuer=settings.aura_jwt_issuer,
            audience=settings.aura_jwt_audience,
            options={
                "require": ["sub", "iss", "aud", "iat", "exp"],
                "verify_signature": True,
                "verify_exp": True,
                "verify_iss": True,
                "verify_aud": True,
                "verify_iat": True,
            },
        )
    except ExpiredSignatureError:
        logger.warning("jwt_validation_failed", reason="expired")
        raise _AUTH_ERROR
    except JWTClaimsError as exc:
        logger.warning("jwt_validation_failed", reason="invalid_claims", detail=str(exc))
        raise _AUTH_ERROR
    except JWTError:
        logger.warning("jwt_validation_failed", reason="invalid_token")
        raise _AUTH_ERROR

    # 3. Verify required AURA claims are present and non-empty.
    sub = payload.get("sub")
    if not sub or not isinstance(sub, str):
        logger.warning("jwt_validation_failed", reason="missing_or_empty_sub")
        raise _AUTH_ERROR

    # 4. Explicitly verify exp is present (python-jose may not enforce require list for exp).
    exp = payload.get("exp")
    if exp is None:
        logger.warning("jwt_validation_failed", reason="missing_exp_claim")
        raise _AUTH_ERROR

    return payload


async def get_authenticated_user_id(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    settings: Settings = Depends(get_settings),
) -> str:
    """
    FastAPI dependency: authenticate the request and return AURA user UUID.

    Inject into protected routes with:
        user_id: str = Depends(get_authenticated_user_id)

    Raises HTTP 401 if credentials are missing or invalid.
    """
    # No credentials supplied → fail closed
    if credentials is None:
        logger.warning("jwt_validation_failed", reason="no_credentials")
        raise _AUTH_ERROR

    payload = decode_and_validate_aura_jwt(credentials.credentials, settings)
    return payload["sub"]

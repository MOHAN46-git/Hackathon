"""
AURA API — Request ID middleware.

Validates incoming X-Request-ID headers against a strict allowlist format.
Invalid, oversized, newline-containing, or control-character request IDs
are regenerated as fresh UUIDs before they reach logs or response headers.

This prevents log injection via header manipulation.

Valid format: UUID v4 OR alphanumeric+hyphen strings up to 64 characters.
"""
from __future__ import annotations

import re
import uuid

import structlog
from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.types import ASGIApp

from app.core.logging import get_logger

logger = get_logger("aura.middleware.request_id")

HEADER_NAME = "X-Request-ID"
RESPONSE_HEADER_NAME = "X-Request-ID"

# Strict allowlist: only alphanumeric characters and hyphens, max 64 chars.
# Rejects: newlines, control characters, slashes, spaces, and other injection vectors.
_VALID_REQUEST_ID_RE = re.compile(r"^[a-zA-Z0-9\-]{1,64}$")


def _is_valid_request_id(value: str) -> bool:
    """Return True only if the request ID matches the strict allowlist pattern."""
    return bool(_VALID_REQUEST_ID_RE.match(value))


def _generate_request_id() -> str:
    """Generate a fresh server-side UUID request ID."""
    return str(uuid.uuid4())


class RequestIDMiddleware(BaseHTTPMiddleware):
    """
    Middleware that assigns a correlation ID to every request.

    If the client supplies a valid X-Request-ID, it is accepted.
    If the client supplies an invalid value (injection attempt, too long,
    control characters, newlines), a fresh UUID is generated instead.
    The chosen request ID is bound to structlog context and returned
    in the X-Request-ID response header.
    """

    def __init__(self, app: ASGIApp) -> None:
        super().__init__(app)

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        incoming = request.headers.get(HEADER_NAME)

        if incoming is not None and _is_valid_request_id(incoming):
            request_id = incoming
        else:
            if incoming is not None:
                # Log at warning level that we rejected/regenerated a request ID.
                # Do NOT log the raw incoming value to avoid log injection.
                logger.warning(
                    "request_id_rejected_and_regenerated",
                    reason="invalid_format_or_injection_attempt",
                    length=len(incoming),
                )
            request_id = _generate_request_id()

        # Bind the request ID to structlog context for this request's log lines
        structlog.contextvars.clear_contextvars()
        structlog.contextvars.bind_contextvars(request_id=request_id)

        response = await call_next(request)

        # Return the validated/generated request ID in response headers
        response.headers[RESPONSE_HEADER_NAME] = request_id

        return response

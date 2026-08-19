"""
AURA API — FastAPI application entry point.

Security configuration:
  - CORS: explicit origin allowlist derived from ALLOWED_ORIGINS env var.
    Wildcard + credentials is rejected at startup in production.
  - Error handlers: generic JSON responses — no stack traces exposed to clients.
  - Request ID middleware: validates/regenerates X-Request-ID.
  - Structured logging with redaction enabled.
"""
from __future__ import annotations

import uuid

import structlog
from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.core.config import get_settings
from app.core.logging import configure_logging, get_logger
from app.middleware.request_id import RequestIDMiddleware
from app.routers import internal, preferences

settings = get_settings()

# Configure structured logging as early as possible
configure_logging(debug=settings.debug)
logger = get_logger("aura.main")

# ── CORS: validate configuration at startup ───────────────────────────────────
allowed_origins = settings.allowed_origins_list

if settings.is_production:
    if "*" in allowed_origins:
        raise RuntimeError(
            "SECURITY: ALLOWED_ORIGINS must not contain '*' in production. "
            "Application startup aborted."
        )

# ── FastAPI application ───────────────────────────────────────────────────────
app = FastAPI(
    title="AURA API",
    version=settings.app_version,
    # Disable automatic docs in production to reduce attack surface
    docs_url=None if settings.is_production else "/docs",
    redoc_url=None if settings.is_production else "/redoc",
    openapi_url=None if settings.is_production else "/openapi.json",
)

# ── Middleware (order matters — outermost wraps innermost) ────────────────────

# 1. Request ID (must be first so all downstream logs include the request_id)
app.add_middleware(RequestIDMiddleware)

# 2. CORS — explicit allowlist, no wildcard with credentials
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
    expose_headers=["X-Request-ID"],
)

# ── Routers ───────────────────────────────────────────────────────────────────
app.include_router(preferences.router)
app.include_router(internal.router)


# ── Health check ──────────────────────────────────────────────────────────────
@app.get("/health", include_in_schema=False)
async def health() -> dict[str, str]:
    """Liveness probe — unauthenticated. Returns app name and version."""
    return {"status": "ok", "app": settings.app_name, "version": settings.app_version}


# ── Error handlers ────────────────────────────────────────────────────────────

@app.exception_handler(RequestValidationError)
async def validation_exception_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    """Return generic validation error — do not expose internal field details in production."""
    request_id = request.headers.get("X-Request-ID", str(uuid.uuid4()))
    if settings.debug:
        # Richer diagnostics in development only
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"error": "Validation error", "details": exc.errors(), "request_id": request_id},
        )
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={"error": "Invalid request", "request_id": request_id},
    )


@app.exception_handler(Exception)
async def generic_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """
    Catch-all exception handler.
    Never expose stack traces, SQL details, or infrastructure information to clients.
    Logs the error server-side with a correlation ID for debugging.
    """
    request_id = request.headers.get("X-Request-ID", str(uuid.uuid4()))
    logger.error(
        "unhandled_exception",
        exc_type=type(exc).__name__,
        request_id=request_id,
        # Deliberately not logging exc details to avoid credential/SQL leakage in logs
    )
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"error": "An unexpected error occurred", "request_id": request_id},
    )


logger.info(
    "application_started",
    env=settings.app_env,
    allowed_origins=allowed_origins,
)

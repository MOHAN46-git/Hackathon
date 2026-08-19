"""
AURA API — Structured Logging with Narrowly-Scoped Redaction.

Redaction uses explicit field name matching and specific token patterns.
It is deliberately NOT overbroad — it does not redact fields merely
because they contain common English words like 'key' or 'code'.

Redacted fields:
  HTTP headers: Authorization, Cookie, Set-Cookie, X-Api-Key
  JWT/Token fields: access_token, refresh_token, id_token, bearer
  Credential fields: password, client_secret, aura_jwt_secret,
                     database_url (may embed credentials)
  AURA signing: aura_jwt_secret, auth_secret

Sentinel replacement: <REDACTED>
"""
from __future__ import annotations

import logging
import re
from typing import Any

import structlog

# ── Explicit sensitive HTTP header names (lowercase for comparison) ───────────
_SENSITIVE_HEADERS: frozenset[str] = frozenset({
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "proxy-authorization",
})

# ── Explicit sensitive structured field names (exact match, case-insensitive) ─
_SENSITIVE_FIELDS: frozenset[str] = frozenset({
    "password",
    "access_token",
    "refresh_token",
    "id_token",
    "client_secret",
    "aura_jwt_secret",
    "auth_secret",
    "database_url",          # may embed credentials in connection string
    "postgres_password",
    "secret_key",
    "api_key",
})

# ── Regex patterns for values that look like bearer/JWT tokens ────────────────
# Matches "Bearer <token>" pattern anywhere in a string value
_BEARER_PATTERN = re.compile(r"Bearer\s+[A-Za-z0-9\-_=+/]+", re.IGNORECASE)
# Matches JWT structure (three base64url segments joined by dots)
_JWT_PATTERN = re.compile(r"[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+")

_REDACTED = "<REDACTED>"


def _sanitize_string_patterns(s: str) -> str:
    s = _BEARER_PATTERN.sub(_REDACTED, s)
    s = _JWT_PATTERN.sub(_REDACTED, s)
    return s


def _redact_dict(data: dict[str, Any]) -> dict[str, Any]:
    """Recursively redact sensitive keys and string token patterns from a dictionary."""
    redacted: dict[str, Any] = {}
    for k, v in data.items():
        key_lower = k.lower()
        if key_lower in _SENSITIVE_FIELDS:
            redacted[k] = _REDACTED
        elif key_lower == "headers" and isinstance(v, dict):
            redacted[k] = _redact_headers(v)
        elif isinstance(v, str):
            redacted[k] = _sanitize_string_patterns(v)
        elif isinstance(v, dict):
            redacted[k] = _redact_dict(v)
        elif isinstance(v, list):
            redacted[k] = [
                _redact_dict(i) if isinstance(i, dict) else (_sanitize_string_patterns(i) if isinstance(i, str) else i)
                for i in v
            ]
        else:
            redacted[k] = v
    return redacted


def _redact_headers(headers: dict[str, Any]) -> dict[str, Any]:
    """Redact sensitive HTTP headers. Only named sensitive headers are redacted."""
    return {
        k: _REDACTED if k.lower() in _SENSITIVE_HEADERS else (_sanitize_string_patterns(v) if isinstance(v, str) else v)
        for k, v in headers.items()
    }


def redact_processor(
    logger: Any, method: str, event_dict: dict[str, Any]
) -> dict[str, Any]:
    """
    structlog processor: redact sensitive data before serialisation.
    Applied as the final processor before JSON rendering.
    """
    return _redact_dict(event_dict)


def configure_logging(debug: bool = False) -> None:
    """Configure structlog for structured JSON output with redaction."""
    log_level = logging.DEBUG if debug else logging.INFO

    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.stdlib.filter_by_level,
            structlog.stdlib.add_logger_name,
            structlog.stdlib.add_log_level,
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.StackInfoRenderer(),
            redact_processor,
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.stdlib.BoundLogger,
        context_class=dict,
        logger_factory=structlog.stdlib.LoggerFactory(),
        cache_logger_on_first_use=True,
    )

    logging.basicConfig(
        format="%(message)s",
        level=log_level,
    )


def get_logger(name: str = "aura") -> Any:
    """Return a bound structlog logger."""
    return structlog.get_logger(name)

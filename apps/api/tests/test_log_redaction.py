"""
AURA Security Tests — Log Redaction

Proves that representative secret sentinel values are NEVER present
in serialized log output after passing through the redact_processor.

Uses recognizable sentinel values to make violations unmistakable.
Tests the narrow redaction implementation — only explicit sensitive fields
and patterns are redacted; harmless fields with similar names are preserved.
"""
from __future__ import annotations

import json
from io import StringIO
from typing import Any

import pytest
import structlog

from app.core.logging import (
    _REDACTED,
    _SENSITIVE_FIELDS,
    _SENSITIVE_HEADERS,
    redact_processor,
)

# ── Sentinel values — recognizable secrets that must NEVER appear in logs ─────
SENTINEL_BEARER = "sentinel-bearer-token-abc123-must-not-appear-in-logs"
SENTINEL_PASSWORD = "sentinel-password-xyz789-must-not-appear-in-logs"
SENTINEL_ACCESS_TOKEN = "sentinel-access-token-abc456-must-not-appear-in-logs"
SENTINEL_REFRESH_TOKEN = "sentinel-refresh-token-def789-must-not-appear-in-logs"
SENTINEL_CLIENT_SECRET = "sentinel-client-secret-ghi012-must-not-appear-in-logs"
SENTINEL_ID_TOKEN = "sentinel-id-token-jkl345-must-not-appear-in-logs"
SENTINEL_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzZW50aW5lbC11c2VyIn0.sentinel-sig"


def _process(event_dict: dict[str, Any]) -> dict[str, Any]:
    """Run the redact_processor on an event dict and return the result."""
    return redact_processor(None, "info", event_dict)


def test_authorization_header_is_redacted() -> None:
    """Authorization header value must be replaced with <REDACTED>."""
    event = {
        "event": "request",
        "headers": {
            "authorization": f"Bearer {SENTINEL_BEARER}",
            "content-type": "application/json",  # Harmless header — must be preserved
        },
    }
    result = _process(event)
    headers = result["headers"]

    assert SENTINEL_BEARER not in json.dumps(headers), (
        "Bearer token appeared in log output — redaction failed"
    )
    assert headers["authorization"] == _REDACTED
    # Non-sensitive headers must not be redacted
    assert headers["content-type"] == "application/json", (
        "Non-sensitive header was incorrectly redacted"
    )


def test_password_field_is_redacted() -> None:
    """'password' field must be redacted."""
    event = {
        "event": "auth_attempt",
        "password": SENTINEL_PASSWORD,
        "username": "alice",  # Non-sensitive — must be preserved
    }
    result = _process(event)
    assert SENTINEL_PASSWORD not in json.dumps(result)
    assert result["password"] == _REDACTED
    assert result["username"] == "alice", "Non-sensitive field was incorrectly redacted"


def test_access_token_field_is_redacted() -> None:
    """'access_token' field must be redacted."""
    event = {
        "event": "token_exchange",
        "access_token": SENTINEL_ACCESS_TOKEN,
    }
    result = _process(event)
    assert SENTINEL_ACCESS_TOKEN not in json.dumps(result)
    assert result["access_token"] == _REDACTED


def test_refresh_token_field_is_redacted() -> None:
    """'refresh_token' field must be redacted."""
    event = {
        "event": "token_refresh",
        "refresh_token": SENTINEL_REFRESH_TOKEN,
    }
    result = _process(event)
    assert SENTINEL_REFRESH_TOKEN not in json.dumps(result)
    assert result["refresh_token"] == _REDACTED


def test_client_secret_field_is_redacted() -> None:
    """'client_secret' field must be redacted."""
    event = {
        "event": "oauth",
        "client_secret": SENTINEL_CLIENT_SECRET,
    }
    result = _process(event)
    assert SENTINEL_CLIENT_SECRET not in json.dumps(result)
    assert result["client_secret"] == _REDACTED


def test_id_token_field_is_redacted() -> None:
    """'id_token' field must be redacted."""
    event = {
        "event": "oidc_callback",
        "id_token": SENTINEL_ID_TOKEN,
    }
    result = _process(event)
    assert SENTINEL_ID_TOKEN not in json.dumps(result)
    assert result["id_token"] == _REDACTED


def test_cookie_header_is_redacted() -> None:
    """Cookie header must be redacted."""
    event = {
        "event": "request",
        "headers": {
            "cookie": f"session={SENTINEL_BEARER}",
            "accept": "application/json",
        },
    }
    result = _process(event)
    assert SENTINEL_BEARER not in json.dumps(result)
    assert result["headers"]["cookie"] == _REDACTED
    assert result["headers"]["accept"] == "application/json"  # Preserved


def test_bearer_pattern_in_string_value_is_redacted() -> None:
    """'Bearer <token>' patterns inside string values must be redacted."""
    event = {
        "event": "debug",
        "raw_header": f"Bearer {SENTINEL_BEARER}",
    }
    result = _process(event)
    assert SENTINEL_BEARER not in json.dumps(result)


def test_jwt_pattern_in_string_value_is_redacted() -> None:
    """JWT-shaped values (three base64url segments) must be redacted."""
    event = {
        "event": "debug",
        "token_value": SENTINEL_JWT,
    }
    result = _process(event)
    assert SENTINEL_JWT not in json.dumps(result)


def test_harmless_fields_are_not_redacted() -> None:
    """
    Non-sensitive fields must NOT be redacted.
    The redaction must be narrow — not overbroad.
    Fields with similar names but not in the explicit sensitive list are preserved.
    """
    event = {
        "event": "user_action",
        "user_id": "aura-uuid-abc",      # Not sensitive — must be preserved
        "request_id": "req-123",          # Not sensitive — must be preserved
        "status": "ok",                   # Not sensitive
        "keyboard_shortcut": "ctrl+s",    # Contains 'key' substring — must NOT be redacted
        "barcode": "123456789",           # Contains 'code' substring — must NOT be redacted
        "access_level": "read",           # Contains 'access' — must NOT be redacted
        "issuer": "https://accounts.google.com",  # Not in sensitive list
        "latency_ms": 42,
    }
    result = _process(event)
    serialized = json.dumps(result)

    # These must be preserved (not overbroad redaction)
    assert result["user_id"] == "aura-uuid-abc"
    assert result["request_id"] == "req-123"
    assert result["keyboard_shortcut"] == "ctrl+s", (
        "OVERBROAD REDACTION: 'keyboard_shortcut' was redacted despite not being sensitive. "
        "Redaction must use explicit field names, not substring matching."
    )
    assert result["barcode"] == "123456789", (
        "OVERBROAD REDACTION: 'barcode' was redacted. "
        "Redaction must not match on 'code' substring."
    )
    assert result["access_level"] == "read", (
        "OVERBROAD REDACTION: 'access_level' was redacted. "
        "Redaction must use explicit field names only."
    )


def test_nested_request_dict_is_redacted() -> None:
    """Sensitive fields in nested 'request' dicts must be redacted."""
    event = {
        "event": "incoming_request",
        "request": {
            "password": SENTINEL_PASSWORD,
            "username": "bob",
            "access_token": SENTINEL_ACCESS_TOKEN,
        },
    }
    result = _process(event)
    request = result["request"]
    assert SENTINEL_PASSWORD not in json.dumps(result)
    assert SENTINEL_ACCESS_TOKEN not in json.dumps(result)
    assert request["password"] == _REDACTED
    assert request["access_token"] == _REDACTED
    assert request["username"] == "bob"  # Preserved


def test_database_url_is_redacted() -> None:
    """DATABASE_URL (may embed credentials) must be redacted."""
    event = {
        "event": "startup",
        "database_url": "postgresql+asyncpg://aura_app:SUPER_SECRET_PASSWORD@localhost/aura_dev",
    }
    result = _process(event)
    assert "SUPER_SECRET_PASSWORD" not in json.dumps(result)
    assert result["database_url"] == _REDACTED

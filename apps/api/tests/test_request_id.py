"""
AURA Security Tests — Request ID Validation

Tests the X-Request-ID middleware:
  ✓ Valid UUID request IDs are accepted and echoed
  ✓ Control characters are rejected and regenerated
  ✓ Newline characters (log injection) are rejected and regenerated
  ✓ Excessive length is rejected and regenerated
  ✓ Slash/injection characters are rejected and regenerated
  ✓ Missing request ID gets a generated UUID
  ✓ Generated IDs are always valid UUID format
"""
from __future__ import annotations

import re
import uuid

import pytest
from httpx import AsyncClient

HEALTH_ENDPOINT = "/health"
UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)


@pytest.mark.asyncio
async def test_valid_uuid_request_id_is_accepted(client: AsyncClient) -> None:
    """Valid UUID format X-Request-ID must be accepted and echoed in response."""
    valid_id = str(uuid.uuid4())
    response = await client.get(
        HEALTH_ENDPOINT,
        headers={"X-Request-ID": valid_id},
    )
    assert response.status_code == 200
    assert response.headers.get("x-request-id") == valid_id, (
        f"Expected echoed request ID {valid_id!r}, "
        f"got {response.headers.get('x-request-id')!r}"
    )


@pytest.mark.asyncio
async def test_valid_alphanumeric_request_id_is_accepted(client: AsyncClient) -> None:
    """Alphanumeric + hyphen request IDs within 64 chars are valid."""
    valid_id = "req-abc123-XYZ"
    response = await client.get(
        HEALTH_ENDPOINT,
        headers={"X-Request-ID": valid_id},
    )
    assert response.status_code == 200
    assert response.headers.get("x-request-id") == valid_id


@pytest.mark.asyncio
async def test_newline_in_request_id_is_regenerated(client: AsyncClient) -> None:
    """
    Log injection: newline in X-Request-ID must be rejected.
    A fresh UUID must be generated and used instead.
    """
    injection_attempt = "valid-id\nX-Injected-Header: injected"
    response = await client.get(
        HEALTH_ENDPOINT,
        headers={"X-Request-ID": injection_attempt},
    )
    assert response.status_code == 200
    returned_id = response.headers.get("x-request-id", "")
    # Must NOT contain the injection payload
    assert "\n" not in returned_id, "Log injection characters present in response header"
    assert "X-Injected-Header" not in returned_id
    # Must be a valid UUID (regenerated)
    assert UUID_RE.match(returned_id), (
        f"Regenerated request ID {returned_id!r} is not a valid UUID"
    )


@pytest.mark.asyncio
async def test_control_characters_in_request_id_are_regenerated(client: AsyncClient) -> None:
    """Control characters in X-Request-ID must be rejected and regenerated."""
    # \r\n and null bytes are classic log injection vectors
    injection_attempt = "req-id\r\n\x00poisoned"
    response = await client.get(
        HEALTH_ENDPOINT,
        headers={"X-Request-ID": injection_attempt},
    )
    assert response.status_code == 200
    returned_id = response.headers.get("x-request-id", "")
    # The returned ID must be clean
    assert "\r" not in returned_id
    assert "\n" not in returned_id
    assert "\x00" not in returned_id
    assert UUID_RE.match(returned_id), "Regenerated ID is not a valid UUID"


@pytest.mark.asyncio
async def test_excessive_length_request_id_is_regenerated(client: AsyncClient) -> None:
    """Request IDs longer than 64 characters must be rejected and regenerated."""
    long_id = "a" * 200  # 200 chars — well beyond 64 char limit
    response = await client.get(
        HEALTH_ENDPOINT,
        headers={"X-Request-ID": long_id},
    )
    assert response.status_code == 200
    returned_id = response.headers.get("x-request-id", "")
    assert len(returned_id) <= 64, f"Returned ID too long: {len(returned_id)} chars"
    assert UUID_RE.match(returned_id), "Regenerated ID is not a valid UUID"


@pytest.mark.asyncio
async def test_slash_in_request_id_is_regenerated(client: AsyncClient) -> None:
    """Slash/path traversal attempts in request IDs must be regenerated."""
    injection_attempt = "../../etc/passwd"
    response = await client.get(
        HEALTH_ENDPOINT,
        headers={"X-Request-ID": injection_attempt},
    )
    assert response.status_code == 200
    returned_id = response.headers.get("x-request-id", "")
    assert "/" not in returned_id
    assert UUID_RE.match(returned_id), "Regenerated ID is not a valid UUID"


@pytest.mark.asyncio
async def test_missing_request_id_gets_generated_uuid(client: AsyncClient) -> None:
    """Request with no X-Request-ID must receive a server-generated UUID."""
    response = await client.get(HEALTH_ENDPOINT)
    assert response.status_code == 200
    returned_id = response.headers.get("x-request-id", "")
    assert returned_id, "No X-Request-ID in response for request without ID"
    assert UUID_RE.match(returned_id), (
        f"Server-generated request ID {returned_id!r} is not a valid UUID"
    )


@pytest.mark.asyncio
async def test_space_in_request_id_is_regenerated(client: AsyncClient) -> None:
    """Spaces in request IDs (not in allowlist) must be regenerated."""
    injection_attempt = "valid id with spaces"
    response = await client.get(
        HEALTH_ENDPOINT,
        headers={"X-Request-ID": injection_attempt},
    )
    assert response.status_code == 200
    returned_id = response.headers.get("x-request-id", "")
    assert " " not in returned_id
    assert UUID_RE.match(returned_id), "Regenerated ID is not a valid UUID"

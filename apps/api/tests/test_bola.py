"""
AURA Security Tests — BOLA/IDOR Protection (SG01-04)

Proves that User B cannot access, modify, or delete User A's resources
even when User B is authenticated with a valid AURA JWT.

Authorization comes exclusively from the JWT sub claim.
The API uses non-enumerating 404 responses to avoid resource existence leakage.

Test matrix:
  ✓ User A can CRUD their own resources
  ✓ User B GET User A's resource → 404 (non-enumerating)
  ✓ User B PATCH User A's resource → 404
  ✓ User B DELETE User A's resource → 404
  ✓ User B list endpoint → only sees own resources
  ✓ user_id in body cannot override JWT ownership
"""
from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient

from tests.helpers import make_aura_jwt

PREFERENCES_ENDPOINT = "/api/v1/me/preferences"


@pytest.mark.asyncio
async def test_user_a_can_create_and_read_own_preference(client: AsyncClient) -> None:
    """Baseline: User A can create and read their own resource."""
    user_a_id = str(uuid.uuid4())
    token_a = make_aura_jwt(user_id=user_a_id)

    # Create
    create_resp = await client.post(
        PREFERENCES_ENDPOINT,
        json={"key": "theme", "value": "dark"},
        headers={"Authorization": f"Bearer {token_a}"},
    )
    assert create_resp.status_code == 201, create_resp.text
    pref_id = create_resp.json()["id"]
    assert create_resp.json()["user_id"] == user_a_id

    # Read
    read_resp = await client.get(
        f"{PREFERENCES_ENDPOINT}/{pref_id}",
        headers={"Authorization": f"Bearer {token_a}"},
    )
    assert read_resp.status_code == 200
    assert read_resp.json()["id"] == pref_id


@pytest.mark.asyncio
async def test_user_b_cannot_get_user_a_resource(client: AsyncClient) -> None:
    """BOLA: User B must not be able to GET User A's resource."""
    user_a_id = str(uuid.uuid4())
    user_b_id = str(uuid.uuid4())
    token_a = make_aura_jwt(user_id=user_a_id)
    token_b = make_aura_jwt(user_id=user_b_id)

    # User A creates a resource
    create_resp = await client.post(
        PREFERENCES_ENDPOINT,
        json={"key": "secret_key", "value": "user_a_private_value"},
        headers={"Authorization": f"Bearer {token_a}"},
    )
    assert create_resp.status_code == 201
    pref_id = create_resp.json()["id"]

    # User B attempts to GET User A's resource
    response = await client.get(
        f"{PREFERENCES_ENDPOINT}/{pref_id}",
        headers={"Authorization": f"Bearer {token_b}"},
    )
    # Must be 404 (non-enumerating), not 403 or 200
    assert response.status_code == 404, (
        f"BOLA VIOLATION: User B got {response.status_code} accessing User A's resource. "
        f"Expected 404."
    )
    # Must not contain User A's data
    assert "user_a_private_value" not in response.text


@pytest.mark.asyncio
async def test_user_b_cannot_patch_user_a_resource(client: AsyncClient) -> None:
    """BOLA: User B must not be able to PATCH User A's resource."""
    user_a_id = str(uuid.uuid4())
    user_b_id = str(uuid.uuid4())
    token_a = make_aura_jwt(user_id=user_a_id)
    token_b = make_aura_jwt(user_id=user_b_id)

    create_resp = await client.post(
        PREFERENCES_ENDPOINT,
        json={"key": "language", "value": "en"},
        headers={"Authorization": f"Bearer {token_a}"},
    )
    assert create_resp.status_code == 201
    pref_id = create_resp.json()["id"]

    # User B attempts to PATCH User A's resource
    response = await client.patch(
        f"{PREFERENCES_ENDPOINT}/{pref_id}",
        json={"value": "TAMPERED_BY_USER_B"},
        headers={"Authorization": f"Bearer {token_b}"},
    )
    assert response.status_code == 404, (
        f"BOLA VIOLATION: User B PATCH returned {response.status_code}. Expected 404."
    )

    # Verify User A's data was not modified
    verify_resp = await client.get(
        f"{PREFERENCES_ENDPOINT}/{pref_id}",
        headers={"Authorization": f"Bearer {token_a}"},
    )
    assert verify_resp.status_code == 200
    assert verify_resp.json()["value"] == "en"  # Unchanged


@pytest.mark.asyncio
async def test_user_b_cannot_delete_user_a_resource(client: AsyncClient) -> None:
    """BOLA: User B must not be able to DELETE User A's resource."""
    user_a_id = str(uuid.uuid4())
    user_b_id = str(uuid.uuid4())
    token_a = make_aura_jwt(user_id=user_a_id)
    token_b = make_aura_jwt(user_id=user_b_id)

    create_resp = await client.post(
        PREFERENCES_ENDPOINT,
        json={"key": "notifications", "value": "enabled"},
        headers={"Authorization": f"Bearer {token_a}"},
    )
    assert create_resp.status_code == 201
    pref_id = create_resp.json()["id"]

    # User B attempts to DELETE User A's resource
    response = await client.delete(
        f"{PREFERENCES_ENDPOINT}/{pref_id}",
        headers={"Authorization": f"Bearer {token_b}"},
    )
    assert response.status_code == 404, (
        f"BOLA VIOLATION: User B DELETE returned {response.status_code}. Expected 404."
    )

    # Verify User A's resource still exists
    verify_resp = await client.get(
        f"{PREFERENCES_ENDPOINT}/{pref_id}",
        headers={"Authorization": f"Bearer {token_a}"},
    )
    assert verify_resp.status_code == 200, "Resource was deleted by User B — BOLA violation"


@pytest.mark.asyncio
async def test_list_endpoint_only_returns_own_resources(client: AsyncClient) -> None:
    """User B's list endpoint must only return User B's own resources."""
    user_a_id = str(uuid.uuid4())
    user_b_id = str(uuid.uuid4())
    token_a = make_aura_jwt(user_id=user_a_id)
    token_b = make_aura_jwt(user_id=user_b_id)

    # User A creates resources
    await client.post(
        PREFERENCES_ENDPOINT,
        json={"key": "a_private", "value": "a_value"},
        headers={"Authorization": f"Bearer {token_a}"},
    )
    # User B creates their own resources
    await client.post(
        PREFERENCES_ENDPOINT,
        json={"key": "b_setting", "value": "b_value"},
        headers={"Authorization": f"Bearer {token_b}"},
    )

    # User B lists — must only see their own
    list_resp = await client.get(
        PREFERENCES_ENDPOINT,
        headers={"Authorization": f"Bearer {token_b}"},
    )
    assert list_resp.status_code == 200
    preferences = list_resp.json()

    for pref in preferences:
        assert pref["user_id"] == user_b_id, (
            f"BOLA VIOLATION: User B list contains resource owned by {pref['user_id']}"
        )
    # Verify User A's resource is not in User B's list
    assert not any("a_value" in str(p) for p in preferences), (
        "BOLA VIOLATION: User A's data appeared in User B's list"
    )


@pytest.mark.asyncio
async def test_body_user_id_cannot_override_jwt_ownership(client: AsyncClient) -> None:
    """
    Supplying a different user_id in the request body must not affect ownership.
    The API must use only the JWT sub claim for ownership.

    This test creates a resource for User A, and verifies that if User B
    tries to create a resource claiming it belongs to User A (via the body),
    the actual owner is always User B (from the JWT).
    """
    user_a_id = str(uuid.uuid4())
    user_b_id = str(uuid.uuid4())
    token_b = make_aura_jwt(user_id=user_b_id)

    # User B sends a creation request but cannot inject user_id
    # (ProfilePreferenceCreate schema does not accept user_id in body,
    # but we verify the response ownership matches JWT sub)
    resp = await client.post(
        PREFERENCES_ENDPOINT,
        # Attempting to smuggle user_a's ID — schema doesn't accept it
        json={"key": "smuggled", "value": "value", "user_id": user_a_id},
        headers={"Authorization": f"Bearer {token_b}"},
    )
    assert resp.status_code == 201
    # Must be owned by User B (from JWT), not User A
    assert resp.json()["user_id"] == user_b_id, (
        f"IDOR VIOLATION: Resource owned by {resp.json()['user_id']} instead of JWT user {user_b_id}"
    )

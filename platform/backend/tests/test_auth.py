"""
backend/auth.py tests - task B0.5 (dashboard auth; SDD S9.2's RBAC
requirement). No Flask app/HTTP here - that's test_app.py's job (the
login/@require_auth HTTP-level round trip); this file covers auth.py's
own pure logic in isolation (hashing, YAML loading, JWT issue/decode).
"""

import time

import jwt
import pytest

from backend.auth import (
    DEFAULT_TOKEN_EXPIRY_HOURS,
    InMemoryUserStore,
    User,
    YamlUserStore,
    decode_token,
    hash_password,
    issue_token,
    verify_password,
)

SECRET = "test-secret-key-at-least-32-bytes-long-to-avoid-pyjwt-warnings"


# ---------------------------------------------------------------------------
# Password hashing
# ---------------------------------------------------------------------------


def test_hash_password_round_trips_with_verify_password():
    h = hash_password("correct-password")
    assert verify_password("correct-password", h) is True


def test_verify_password_rejects_wrong_password():
    h = hash_password("correct-password")
    assert verify_password("wrong-password", h) is False


def test_hash_password_never_stores_the_plaintext():
    h = hash_password("a-secret")
    assert "a-secret" not in h


# ---------------------------------------------------------------------------
# InMemoryUserStore
# ---------------------------------------------------------------------------


def test_in_memory_user_store_starts_empty():
    assert InMemoryUserStore().get("anyone") is None


def test_in_memory_user_store_returns_added_user():
    store = InMemoryUserStore()
    user = User(username="alice", password_hash=hash_password("pw"), role="analyst")
    store.add(user)
    assert store.get("alice") == user
    assert store.get("bob") is None


def test_in_memory_user_store_list_all_starts_empty():
    assert InMemoryUserStore().list_all() == []


def test_in_memory_user_store_list_all_returns_every_added_user():
    store = InMemoryUserStore()
    alice = User(username="alice", password_hash=hash_password("pw1"), role="analyst")
    bob = User(username="bob", password_hash=hash_password("pw2"), role="administrator")
    store.add(alice)
    store.add(bob)
    assert sorted(store.list_all(), key=lambda u: u.username) == [alice, bob]


# ---------------------------------------------------------------------------
# YamlUserStore
# ---------------------------------------------------------------------------


def test_yaml_user_store_missing_file_returns_empty(tmp_path):
    store = YamlUserStore(tmp_path / "does_not_exist.yml")
    assert store.get("anyone") is None
    assert store.list_all() == []


def test_yaml_user_store_loads_real_users(tmp_path):
    path = tmp_path / "users.yml"
    path.write_text(
        """
users:
  - username: alice
    password_hash: "hash-a"
    role: analyst
  - username: bob
    password_hash: "hash-b"
    role: administrator
"""
    )
    store = YamlUserStore(path)

    alice = store.get("alice")
    assert alice.role == "analyst"
    assert alice.password_hash == "hash-a"

    bob = store.get("bob")
    assert bob.role == "administrator"

    assert store.get("carol") is None
    assert {u.username for u in store.list_all()} == {"alice", "bob"}


def test_yaml_user_store_skips_entries_with_an_invalid_role(tmp_path):
    """A malformed role must never silently become a trusted role - the
    entry is dropped (that user simply can't log in), not coerced into
    "analyst" or anything else."""
    path = tmp_path / "users.yml"
    path.write_text(
        """
users:
  - username: alice
    password_hash: "hash-a"
    role: superuser
  - username: bob
    password_hash: "hash-b"
    role: analyst
"""
    )
    store = YamlUserStore(path)

    assert store.get("alice") is None
    assert store.get("bob") is not None


def test_yaml_user_store_skips_entries_missing_required_fields(tmp_path):
    path = tmp_path / "users.yml"
    path.write_text(
        """
users:
  - username: alice
    role: analyst
  - username: bob
    password_hash: "hash-b"
    role: analyst
"""
    )
    store = YamlUserStore(path)

    assert store.get("alice") is None  # missing password_hash
    assert store.get("bob") is not None


def test_yaml_user_store_empty_file_returns_empty(tmp_path):
    path = tmp_path / "users.yml"
    path.write_text("")
    assert YamlUserStore(path).get("anyone") is None


# ---------------------------------------------------------------------------
# JWT issue/decode
# ---------------------------------------------------------------------------


@pytest.fixture
def analyst_user() -> User:
    return User(username="alice", password_hash=hash_password("pw"), role="analyst")


def test_issue_token_then_decode_token_round_trips(analyst_user):
    token = issue_token(analyst_user, SECRET)
    claims = decode_token(token, SECRET)

    assert claims["sub"] == "alice"
    assert claims["role"] == "analyst"
    assert "iat" in claims
    assert "exp" in claims


def test_decode_token_rejects_wrong_secret(analyst_user):
    token = issue_token(analyst_user, SECRET)
    assert decode_token(token, "a-different-secret-also-32-bytes-long") is None


def test_decode_token_never_raises_on_garbage_input():
    assert decode_token("not-a-real-token", SECRET) is None
    assert decode_token("", SECRET) is None


def test_decode_token_rejects_an_expired_token(analyst_user):
    # Build an already-expired token directly (bypassing issue_token's own
    # expiry_hours, which only offers positive durations) to prove
    # decode_token's never-raise contract actually covers the expired
    # case, not just malformed input.
    now = int(time.time())
    payload = {"sub": analyst_user.username, "role": analyst_user.role, "iat": now - 10, "exp": now - 5}
    expired_token = jwt.encode(payload, SECRET, algorithm="HS256")

    assert decode_token(expired_token, SECRET) is None


def test_issue_token_default_expiry_matches_the_documented_constant(analyst_user):
    token = issue_token(analyst_user, SECRET)
    claims = decode_token(token, SECRET)
    assert claims["exp"] - claims["iat"] == DEFAULT_TOKEN_EXPIRY_HOURS * 3600


def test_issue_token_respects_an_explicit_expiry_hours(analyst_user):
    token = issue_token(analyst_user, SECRET, expiry_hours=1)
    claims = decode_token(token, SECRET)
    assert claims["exp"] - claims["iat"] == 3600

"""Tests for MeridianTokenEngine.

Covers token creation, validation, ObsidianRotation key rotation,
and CascadeAuthFailure detection scenarios.
"""

import time
from unittest.mock import patch

import pytest

from src.auth.token_engine import (
    AetherClaim,
    CascadeAuthFailure,
    MeridianTokenEngine,
    ObsidianRotationState,
)


@pytest.fixture
def engine() -> MeridianTokenEngine:
    """Create a MeridianTokenEngine with a test secret."""
    return MeridianTokenEngine(
        secret_key="test-secret-key-for-meridian-tokens",
        rotation_config={
            "interval": 86400,
            "overlap": 3600,
            "cascade_threshold": 3,
            "cascade_window": 60,
        },
    )


def test_create_and_validate_meridian_token(engine: MeridianTokenEngine) -> None:
    """Round-trip: create a MeridianToken and validate it immediately."""
    token = engine.create_token(subject="user:alice", claims={"role": "admin"})
    payload = engine.validate_token(token)

    assert payload["sub"] == "user:alice"
    assert payload["role"] == "admin"
    assert "phantom_salt" in payload
    assert "aether_issuer" in payload
    assert "aether_chain" in payload
    assert "aether_seq" in payload


def test_aether_claim_chain() -> None:
    """Verify AetherClaim hash chain links are deterministic and verifiable."""
    claim_a = AetherClaim(
        issuer_fingerprint="fp-001",
        chain_hash="genesis-hash",
        custody_sequence=1,
        audit_nonce="nonce-aaa",
    )
    link_a = claim_a.compute_chain_link("0" * 64)

    claim_b = AetherClaim(
        issuer_fingerprint="fp-001",
        chain_hash=link_a,
        custody_sequence=2,
        audit_nonce="nonce-bbb",
    )
    link_b = claim_b.compute_chain_link(link_a)

    # Chain links must differ
    assert link_a != link_b
    # Recomputing with the same inputs must yield the same result
    assert claim_a.compute_chain_link("0" * 64) == link_a
    # Altering the previous hash must change the link
    assert claim_a.compute_chain_link("1" * 64) != link_a


def test_obsidian_rotation_triggers(engine: MeridianTokenEngine) -> None:
    """ObsidianRotation must generate a new key when the interval elapses."""
    original_kid = engine._rotation_state.current_key_id

    # Force the rotation timestamp into the past beyond the interval
    engine._rotation_state.rotation_timestamp = time.time() - 90000

    token = engine.create_token(subject="user:rotate-test")
    new_kid = engine._rotation_state.current_key_id

    assert new_kid != original_kid
    # The old key should still be present for the overlap window
    assert original_kid in engine._signing_keys
    # Token created after rotation must validate
    payload = engine.validate_token(token)
    assert payload["sub"] == "user:rotate-test"


def test_phantom_salt_uniqueness(engine: MeridianTokenEngine) -> None:
    """Every call to _generate_phantom_salt must produce a distinct value."""
    salts = {engine._generate_phantom_salt() for _ in range(200)}
    assert len(salts) == 200


def test_cascade_auth_failure_detection(engine: MeridianTokenEngine) -> None:
    """CascadeAuthFailure must trigger after correlated failures exceed threshold."""
    valid_token = engine.create_token(subject="user:victim")

    # Tamper with the token to cause validation failures
    tampered = valid_token[:-4] + "XXXX"

    for _ in range(3):
        with pytest.raises(ValueError, match="Invalid MeridianToken signature|Malformed"):
            engine.validate_token(tampered)

    # Next token creation for the same subject should trigger cascade detection
    with pytest.raises(CascadeAuthFailure) as exc_info:
        engine.create_token(subject="user:victim")

    assert exc_info.value.failure_count >= 3
    assert "user:victim" in exc_info.value.affected_services


def test_expired_token_rejected(engine: MeridianTokenEngine) -> None:
    """Tokens past their TTL must be rejected during validation."""
    with patch("src.auth.token_engine.time") as mock_time:
        # Create token at t=1000
        mock_time.time.return_value = 1000.0
        mock_time.time_ns.return_value = 1000_000_000_000
        mock_time.monotonic.return_value = 1000.0
        token = engine.create_token(subject="user:ephemeral", ttl=60)

    with patch("src.auth.token_engine.time") as mock_time:
        # Validate at t=2000 (well past the 60s TTL)
        mock_time.time.return_value = 2000.0
        with pytest.raises(ValueError, match="expired"):
            engine.validate_token(token)

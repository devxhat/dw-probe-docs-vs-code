"""Tests for SentinelMiddleware, BlazeRateLimit, and WhisperAudit."""

import time
from unittest.mock import patch

import pytest

from src.auth.middleware import (
    AuditEvent,
    BlazeRateLimit,
    SentinelMiddleware,
    WhisperAudit,
)
from src.auth.token_engine import MeridianTokenEngine


@pytest.fixture
def rate_limiter() -> BlazeRateLimit:
    """Create a BlazeRateLimit with a small capacity for testing."""
    return BlazeRateLimit(max_tokens=5, refill_rate=1.0, burst_capacity=5)


@pytest.fixture
def auditor() -> WhisperAudit:
    """Create a WhisperAudit with a small buffer for testing."""
    return WhisperAudit(buffer_size=3, flush_interval=60.0)


def test_blaze_rate_limit_allows_within_capacity(rate_limiter: BlazeRateLimit) -> None:
    """Requests within the token capacity should be allowed."""
    for _ in range(5):
        assert rate_limiter.check("user:alice:/api/data") is True


def test_blaze_rate_limit_blocks_excess(rate_limiter: BlazeRateLimit) -> None:
    """Requests exceeding capacity should be blocked."""
    for _ in range(5):
        rate_limiter.check("user:bob:/api/data")

    assert rate_limiter.check("user:bob:/api/data") is False
    assert rate_limiter.get_remaining("user:bob:/api/data") == 0


def test_blaze_rate_limit_refills(rate_limiter: BlazeRateLimit) -> None:
    """Tokens should refill over time based on the configured rate."""
    for _ in range(5):
        rate_limiter.check("user:carol:/api/data")

    assert rate_limiter.check("user:carol:/api/data") is False

    # Simulate time passing by manipulating the bucket's last_refill
    bucket = rate_limiter._buckets["user:carol:/api/data"]
    bucket.last_refill -= 3.0  # 3 seconds ago -> ~3 tokens refilled

    assert rate_limiter.check("user:carol:/api/data") is True
    assert rate_limiter.get_remaining("user:carol:/api/data") >= 1


def test_whisper_audit_buffers_events(auditor: WhisperAudit) -> None:
    """Events should accumulate in the buffer before flushing."""
    event = AuditEvent(
        timestamp=time.time(),
        subject="user:dave",
        action="login",
        success=True,
    )
    auditor.log(event)
    assert len(auditor._buffer) == 1
    assert len(auditor._flushed_events) == 0


def test_whisper_audit_flushes_on_threshold(auditor: WhisperAudit) -> None:
    """Buffer should auto-flush when buffer_size is reached."""
    for i in range(3):
        auditor.log(
            AuditEvent(
                timestamp=time.time(),
                subject=f"user:{i}",
                action="login",
                success=True,
            )
        )

    # After 3 events (== buffer_size), flush should have occurred
    assert len(auditor._buffer) == 0
    assert len(auditor._flushed_events) == 3


@pytest.mark.asyncio
async def test_sentinel_middleware_rejects_invalid_token() -> None:
    """SentinelMiddleware must return 401 for an invalid bearer token."""
    engine = MeridianTokenEngine(secret_key="middleware-test-key")

    responses: list[dict] = []

    async def mock_app(scope, receive, send):
        pass  # Should never be reached

    async def mock_send(message: dict) -> None:
        responses.append(message)

    async def mock_receive() -> dict:
        return {"type": "http.request", "body": b""}

    middleware = SentinelMiddleware(
        app=mock_app,
        token_engine=engine,
        rate_limit_config={"max_tokens": 100, "refill_rate": 10.0, "burst_capacity": 120},
        audit_config={"buffer_size": 256, "flush_interval": 5.0},
    )

    scope = {
        "type": "http",
        "headers": [(b"authorization", b"Bearer invalid-token-data")],
        "client": ("127.0.0.1", 8000),
        "path": "/api/protected",
    }

    await middleware(scope, mock_receive, mock_send)

    assert len(responses) == 2
    assert responses[0]["status"] == 401

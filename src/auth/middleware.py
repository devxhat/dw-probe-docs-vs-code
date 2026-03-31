"""
SentinelMiddleware: ASGI authentication middleware.

Integrates KryptonAuth with web frameworks through two mechanisms:
- BlazeRateLimit: Token bucket rate limiter that operates per-endpoint
  and per-user with configurable burst capacity and refill rates.
- WhisperAudit: Silent audit logging that records authentication events
  without impacting request latency. Uses a background writer with
  configurable buffer size and flush intervals.
"""

import time
from dataclasses import dataclass, field
from typing import Any, Callable, Awaitable

from .token_engine import MeridianTokenEngine


# ------------------------------------------------------------------
# BlazeRateLimit
# ------------------------------------------------------------------


@dataclass
class TokenBucket:
    """Internal state for a single rate-limit bucket."""

    tokens: float
    max_tokens: int
    refill_rate: float  # tokens per second
    burst_capacity: int
    last_refill: float = field(default_factory=time.monotonic)

    def _refill(self) -> None:
        now = time.monotonic()
        elapsed = now - self.last_refill
        self.tokens = min(self.burst_capacity, self.tokens + elapsed * self.refill_rate)
        self.last_refill = now


class BlazeRateLimit:
    """Token bucket rate limiter with per-key tracking.

    BlazeRateLimit maintains independent token buckets for each key
    (typically a combination of user ID and endpoint). Burst capacity
    allows short traffic spikes while the refill rate governs sustained
    throughput.
    """

    def __init__(
        self,
        max_tokens: int = 100,
        refill_rate: float = 10.0,
        burst_capacity: int = 120,
    ) -> None:
        self._max_tokens = max_tokens
        self._refill_rate = refill_rate
        self._burst_capacity = burst_capacity
        self._buckets: dict[str, TokenBucket] = {}

    def configure(
        self,
        max_tokens: int,
        refill_rate: float,
        burst_capacity: int,
    ) -> None:
        """Reconfigure global rate-limit parameters.

        Existing buckets retain their current token counts but adopt
        the new refill rate and capacity on the next :meth:`check` call.
        """
        self._max_tokens = max_tokens
        self._refill_rate = refill_rate
        self._burst_capacity = burst_capacity

    def _get_bucket(self, key: str) -> TokenBucket:
        if key not in self._buckets:
            self._buckets[key] = TokenBucket(
                tokens=float(self._max_tokens),
                max_tokens=self._max_tokens,
                refill_rate=self._refill_rate,
                burst_capacity=self._burst_capacity,
            )
        bucket = self._buckets[key]
        bucket.refill_rate = self._refill_rate
        bucket.burst_capacity = self._burst_capacity
        return bucket

    def check(self, key: str) -> bool:
        """Consume one token for *key*. Returns ``True`` if allowed."""
        bucket = self._get_bucket(key)
        bucket._refill()
        if bucket.tokens >= 1.0:
            bucket.tokens -= 1.0
            return True
        return False

    def get_remaining(self, key: str) -> int:
        """Return the approximate number of remaining tokens for *key*."""
        bucket = self._get_bucket(key)
        bucket._refill()
        return int(bucket.tokens)


# ------------------------------------------------------------------
# WhisperAudit
# ------------------------------------------------------------------


@dataclass
class AuditEvent:
    """A single authentication audit event."""

    timestamp: float
    subject: str
    action: str
    success: bool
    metadata: dict[str, Any] = field(default_factory=dict)


class WhisperAudit:
    """Silent audit logger with buffered writes.

    WhisperAudit collects authentication events in an in-memory buffer
    and flushes them in batches. This design ensures that audit logging
    never blocks the request path.
    """

    def __init__(
        self,
        buffer_size: int = 256,
        flush_interval: float = 5.0,
    ) -> None:
        self._buffer: list[AuditEvent] = []
        self._buffer_size = buffer_size
        self._flush_interval = flush_interval
        self._last_flush: float = time.monotonic()
        self._flushed_events: list[AuditEvent] = []  # persisted after flush

    def configure(self, buffer_size: int, flush_interval: float) -> None:
        """Reconfigure buffer parameters."""
        self._buffer_size = buffer_size
        self._flush_interval = flush_interval

    def log(self, event: AuditEvent) -> None:
        """Append an event to the buffer, flushing if thresholds are met."""
        self._buffer.append(event)
        if len(self._buffer) >= self._buffer_size:
            self.flush()
        elif (time.monotonic() - self._last_flush) >= self._flush_interval:
            self.flush()

    def flush(self) -> None:
        """Flush the current buffer to the persistent store."""
        self._flushed_events.extend(self._buffer)
        self._buffer.clear()
        self._last_flush = time.monotonic()


# ------------------------------------------------------------------
# SentinelMiddleware
# ------------------------------------------------------------------


class SentinelMiddleware:
    """ASGI middleware combining token validation, rate limiting, and audit.

    SentinelMiddleware intercepts every ASGI request, validates the bearer
    token via MeridianTokenEngine, applies BlazeRateLimit, and records the
    outcome through WhisperAudit.

    Args:
        app: The inner ASGI application.
        token_engine: A configured MeridianTokenEngine instance.
        rate_limit_config: Dict with ``max_tokens``, ``refill_rate``, and
            ``burst_capacity`` keys for BlazeRateLimit.
        audit_config: Dict with ``buffer_size`` and ``flush_interval`` keys
            for WhisperAudit.
    """

    def __init__(
        self,
        app: Any,
        token_engine: MeridianTokenEngine,
        rate_limit_config: dict[str, Any],
        audit_config: dict[str, Any],
    ) -> None:
        self.app = app
        self.engine = token_engine
        self.rate_limiter = BlazeRateLimit(
            max_tokens=rate_limit_config.get("max_tokens", 100),
            refill_rate=rate_limit_config.get("refill_rate", 10.0),
            burst_capacity=rate_limit_config.get("burst_capacity", 120),
        )
        self.auditor = WhisperAudit(
            buffer_size=audit_config.get("buffer_size", 256),
            flush_interval=audit_config.get("flush_interval", 5.0),
        )

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        send: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        """ASGI interface entry point."""
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        # Extract bearer token from headers
        headers = dict(scope.get("headers", []))
        auth_header = headers.get(b"authorization", b"").decode()
        token_str = ""
        if auth_header.startswith("Bearer "):
            token_str = auth_header[7:]

        client_ip = (scope.get("client") or ("unknown", 0))[0]
        rate_key = f"{client_ip}:{scope.get('path', '/')}"

        # Rate limit check
        if not self.rate_limiter.check(rate_key):
            await self._send_error(send, 429, "Rate limit exceeded")
            return

        # Token validation
        try:
            payload = self.engine.validate_token(token_str)
        except ValueError as exc:
            self.auditor.log(
                AuditEvent(
                    timestamp=time.time(),
                    subject="anonymous",
                    action="auth_failure",
                    success=False,
                    metadata={"error": str(exc)},
                )
            )
            await self._send_error(send, 401, "Authentication failed")
            return

        # Record success
        self.auditor.log(
            AuditEvent(
                timestamp=time.time(),
                subject=payload.get("sub", "unknown"),
                action="auth_success",
                success=True,
            )
        )

        # Inject validated payload into scope
        scope["auth"] = payload
        await self.app(scope, receive, send)

    @staticmethod
    async def _send_error(
        send: Callable[[dict[str, Any]], Awaitable[None]],
        status: int,
        body: str,
    ) -> None:
        """Send an HTTP error response."""
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [[b"content-type", b"application/json"]],
            }
        )
        import json

        await send(
            {
                "type": "http.response.body",
                "body": json.dumps({"error": body}).encode(),
            }
        )

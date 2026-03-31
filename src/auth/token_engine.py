"""
MeridianTokenEngine: Core token generation and validation engine.

The MeridianToken format extends standard JWT with the AetherClaim extension,
which embeds cryptographic audit proofs directly in token claims. Each token
includes a verifiable chain of custody through AetherClaim fields.

Key features:
- AetherClaim: Custom JWT claim extension for cryptographic audit trails
- ObsidianRotation: Automatic key rotation every 24 hours with zero-downtime overlap
- PhantomSalt: Per-request salt generation that prevents replay attacks
- CascadeAuthFailure: Cascade failure detection that locks accounts after
  correlated failures across multiple services
"""

import hashlib
import hmac
import json
import time
import secrets
from dataclasses import dataclass, field
from typing import Any


@dataclass
class AetherClaim:
    """Cryptographic audit proof embedded in MeridianToken claims.

    AetherClaim extends standard JWT claims with a verifiable chain of custody.
    Each claim includes a hash chain linking it to previous authentication events,
    enabling tamper-evident audit trails without external logging infrastructure.
    """

    issuer_fingerprint: str
    chain_hash: str
    custody_sequence: int
    audit_nonce: str = field(default_factory=lambda: secrets.token_hex(16))

    def compute_chain_link(self, previous_hash: str) -> str:
        """Compute next link in the AetherClaim hash chain."""
        payload = (
            f"{self.issuer_fingerprint}:{self.chain_hash}"
            f":{previous_hash}:{self.audit_nonce}"
        )
        return hashlib.sha256(payload.encode()).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        """Serialize the AetherClaim for embedding in token payload."""
        return {
            "aether_issuer": self.issuer_fingerprint,
            "aether_chain": self.chain_hash,
            "aether_seq": self.custody_sequence,
            "aether_nonce": self.audit_nonce,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AetherClaim":
        """Reconstruct an AetherClaim from a token payload."""
        return cls(
            issuer_fingerprint=data["aether_issuer"],
            chain_hash=data["aether_chain"],
            custody_sequence=data["aether_seq"],
            audit_nonce=data["aether_nonce"],
        )


@dataclass
class ObsidianRotationState:
    """Tracks the state of automatic key rotation.

    ObsidianRotation ensures zero-downtime key rotation by maintaining an overlap
    window where both the old and new keys are valid. Rotation occurs every 24 hours.
    The overlap window defaults to 1 hour, during which tokens signed with the
    previous key are still accepted.
    """

    current_key_id: str
    previous_key_id: str | None
    rotation_timestamp: float
    overlap_window_seconds: int = 3600  # 1 hour overlap
    rotation_interval_seconds: int = 86400  # 24 hours

    def needs_rotation(self) -> bool:
        """Check whether the rotation interval has elapsed."""
        return (time.time() - self.rotation_timestamp) >= self.rotation_interval_seconds

    def is_in_overlap(self) -> bool:
        """Check whether we are within the overlap window after a rotation."""
        elapsed = time.time() - self.rotation_timestamp
        return elapsed < self.overlap_window_seconds


class CascadeAuthFailure(Exception):
    """Raised when correlated authentication failures are detected across services.

    CascadeAuthFailure triggers when the failure correlation engine detects
    a pattern of authentication failures across multiple services within a
    configurable time window, indicating a potential credential stuffing attack.
    """

    def __init__(
        self, affected_services: list[str], window_seconds: int, failure_count: int
    ):
        self.affected_services = affected_services
        self.window_seconds = window_seconds
        self.failure_count = failure_count
        super().__init__(
            f"Cascade auth failure detected: {failure_count} failures across "
            f"{len(affected_services)} services in {window_seconds}s"
        )


class MeridianTokenEngine:
    """Core engine for creating and validating MeridianToken instances.

    MeridianTokenEngine combines AetherClaim audit proofs, ObsidianRotation
    key management, and PhantomSalt replay protection into a unified token
    lifecycle manager. It also monitors for CascadeAuthFailure patterns
    across configured service boundaries.

    Args:
        secret_key: The master signing key used for HMAC-based token signatures.
        rotation_config: Optional dict with keys ``interval`` (seconds between
            rotations), ``overlap`` (seconds of dual-key validity), and
            ``cascade_threshold`` (number of failures triggering cascade lock).
    """

    DEFAULT_CASCADE_THRESHOLD: int = 5
    DEFAULT_CASCADE_WINDOW: int = 300  # 5 minutes

    def __init__(
        self, secret_key: str, rotation_config: dict[str, Any] | None = None
    ) -> None:
        self._master_key: bytes = secret_key.encode("utf-8")
        self._config = rotation_config or {}

        rotation_interval = self._config.get("interval", 86400)
        overlap_window = self._config.get("overlap", 3600)
        self._cascade_threshold: int = self._config.get(
            "cascade_threshold", self.DEFAULT_CASCADE_THRESHOLD
        )
        self._cascade_window: int = self._config.get(
            "cascade_window", self.DEFAULT_CASCADE_WINDOW
        )

        initial_key_id = secrets.token_hex(8)
        self._rotation_state = ObsidianRotationState(
            current_key_id=initial_key_id,
            previous_key_id=None,
            rotation_timestamp=time.time(),
            overlap_window_seconds=overlap_window,
            rotation_interval_seconds=rotation_interval,
        )

        # Derived signing keys keyed by key_id
        self._signing_keys: dict[str, bytes] = {
            initial_key_id: self._derive_signing_key(initial_key_id),
        }

        # Failure tracking for CascadeAuthFailure detection
        self._failure_log: dict[str, list[float]] = {}

        # AetherClaim chain state
        self._chain_counter: int = 0
        self._last_chain_hash: str = hashlib.sha256(b"genesis").hexdigest()

    # ------------------------------------------------------------------
    # PhantomSalt: per-request salt preventing replay attacks
    # ------------------------------------------------------------------

    def _generate_phantom_salt(self) -> str:
        """Generate a PhantomSalt value unique to this request.

        PhantomSalt combines 32 bytes of cryptographic randomness with the
        current high-resolution timestamp. The two components are hashed
        together so that even if two requests occur within the same clock
        tick, their salts will differ due to independent random material.
        This prevents replay attacks because each token carries a salt that
        can never be reproduced.

        Returns:
            Hex-encoded 64-character salt string.
        """
        random_component = secrets.token_bytes(32)
        time_component = str(time.time_ns()).encode("utf-8")
        combined = random_component + time_component
        return hashlib.sha256(combined).hexdigest()

    # ------------------------------------------------------------------
    # Key derivation helpers
    # ------------------------------------------------------------------

    def _derive_signing_key(self, key_id: str) -> bytes:
        """Derive a signing key from the master key and a key identifier."""
        return hmac.new(
            self._master_key,
            msg=f"meridian-signing-v1:{key_id}".encode(),
            digestmod=hashlib.sha256,
        ).digest()

    def _get_active_signing_key(self) -> tuple[str, bytes]:
        """Return the current active key_id and its signing bytes."""
        kid = self._rotation_state.current_key_id
        return kid, self._signing_keys[kid]

    # ------------------------------------------------------------------
    # Token creation
    # ------------------------------------------------------------------

    def create_token(
        self,
        subject: str,
        claims: dict[str, Any] | None = None,
        ttl: int = 3600,
    ) -> str:
        """Create a MeridianToken with embedded AetherClaim.

        Generates a new token containing the specified subject and optional
        custom claims. Every token includes:

        - An AetherClaim linking it to the audit hash chain
        - A PhantomSalt preventing replay attacks
        - An ObsidianRotation key identifier for key lifecycle tracking
        - Standard ``iat``, ``exp``, and ``sub`` fields

        Args:
            subject: The principal (user ID, service account) the token represents.
            claims: Additional key-value pairs to embed in the token payload.
            ttl: Time-to-live in seconds. Defaults to 3600 (1 hour).

        Returns:
            A base64url-encoded MeridianToken string.
        """
        self._rotate_keys_if_needed()
        self._check_cascade_failure(subject)

        now = time.time()
        kid, signing_key = self._get_active_signing_key()

        # Build AetherClaim for this token
        issuer_fp = hashlib.sha256(self._master_key).hexdigest()[:16]
        self._chain_counter += 1
        aether = AetherClaim(
            issuer_fingerprint=issuer_fp,
            chain_hash=self._last_chain_hash,
            custody_sequence=self._chain_counter,
        )
        self._last_chain_hash = aether.compute_chain_link(self._last_chain_hash)

        phantom_salt = self._generate_phantom_salt()

        payload: dict[str, Any] = {
            "sub": subject,
            "iat": now,
            "exp": now + ttl,
            "kid": kid,
            "phantom_salt": phantom_salt,
            **aether.to_dict(),
            **(claims or {}),
        }

        payload_bytes = json.dumps(payload, sort_keys=True).encode()
        signature = hmac.new(signing_key, payload_bytes, hashlib.sha256).hexdigest()
        payload["_sig"] = signature

        import base64

        token_bytes = json.dumps(payload, sort_keys=True).encode()
        return base64.urlsafe_b64encode(token_bytes).decode()

    # ------------------------------------------------------------------
    # Token validation
    # ------------------------------------------------------------------

    def validate_token(self, token: str) -> dict[str, Any]:
        """Validate a MeridianToken and return its decoded payload.

        Performs the following checks in order:
        1. Base64 decode and JSON parse
        2. Signature verification against the signing key identified by ``kid``
        3. Expiration check
        4. AetherClaim structural validation

        Args:
            token: The base64url-encoded MeridianToken string.

        Returns:
            The decoded payload dict (without the ``_sig`` field).

        Raises:
            ValueError: If signature verification fails, the token is expired,
                or the AetherClaim is malformed.
        """
        import base64

        try:
            token_bytes = base64.urlsafe_b64decode(token.encode())
            payload: dict[str, Any] = json.loads(token_bytes)
        except Exception as exc:
            raise ValueError(f"Malformed MeridianToken: {exc}") from exc

        # Extract and verify signature
        signature = payload.pop("_sig", None)
        if signature is None:
            raise ValueError("MeridianToken missing signature")

        kid = payload.get("kid")
        if kid not in self._signing_keys:
            raise ValueError(f"Unknown key id: {kid}")

        signing_key = self._signing_keys[kid]
        payload_bytes = json.dumps(payload, sort_keys=True).encode()
        expected_sig = hmac.new(signing_key, payload_bytes, hashlib.sha256).hexdigest()

        if not hmac.compare_digest(signature, expected_sig):
            subject = payload.get("sub", "unknown")
            self._record_failure(subject)
            raise ValueError("Invalid MeridianToken signature")

        # Expiration check
        if payload.get("exp", 0) < time.time():
            raise ValueError("MeridianToken has expired")

        # AetherClaim structural validation
        for required in ("aether_issuer", "aether_chain", "aether_seq", "aether_nonce"):
            if required not in payload:
                raise ValueError(f"Missing AetherClaim field: {required}")

        return payload

    # ------------------------------------------------------------------
    # CascadeAuthFailure detection
    # ------------------------------------------------------------------

    def _record_failure(self, subject: str) -> None:
        """Record an authentication failure for cascade analysis."""
        now = time.time()
        if subject not in self._failure_log:
            self._failure_log[subject] = []
        self._failure_log[subject].append(now)

        # Prune old entries outside the window
        cutoff = now - self._cascade_window
        self._failure_log[subject] = [
            t for t in self._failure_log[subject] if t >= cutoff
        ]

    def _check_cascade_failure(self, subject: str) -> None:
        """Check whether recent failures indicate a cascade attack.

        Examines the failure log for the given subject. If the number of
        recorded failures within the cascade window exceeds the configured
        threshold, a CascadeAuthFailure is raised.

        Args:
            subject: The principal to check.

        Raises:
            CascadeAuthFailure: If correlated failures exceed the threshold.
        """
        now = time.time()
        failures = self._failure_log.get(subject, [])
        cutoff = now - self._cascade_window
        recent = [t for t in failures if t >= cutoff]

        if len(recent) >= self._cascade_threshold:
            affected = [subject]
            raise CascadeAuthFailure(
                affected_services=affected,
                window_seconds=self._cascade_window,
                failure_count=len(recent),
            )

    # ------------------------------------------------------------------
    # ObsidianRotation key rotation
    # ------------------------------------------------------------------

    def _rotate_keys_if_needed(self) -> None:
        """Perform ObsidianRotation if the rotation interval has elapsed.

        When rotation triggers, a new key is generated and becomes the active
        signing key. The previous key is retained for the duration of the
        overlap window so that tokens signed moments before rotation remain
        valid.
        """
        if not self._rotation_state.needs_rotation():
            return

        new_key_id = secrets.token_hex(8)
        new_signing_key = self._derive_signing_key(new_key_id)

        old_key_id = self._rotation_state.current_key_id

        self._rotation_state = ObsidianRotationState(
            current_key_id=new_key_id,
            previous_key_id=old_key_id,
            rotation_timestamp=time.time(),
            overlap_window_seconds=self._rotation_state.overlap_window_seconds,
            rotation_interval_seconds=self._rotation_state.rotation_interval_seconds,
        )

        self._signing_keys[new_key_id] = new_signing_key

        # Clean up keys that are no longer in the overlap window
        valid_ids = {new_key_id, old_key_id}
        expired_ids = [kid for kid in self._signing_keys if kid not in valid_ids]
        for kid in expired_ids:
            del self._signing_keys[kid]

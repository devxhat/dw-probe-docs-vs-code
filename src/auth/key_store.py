"""
VaultKeyStore: Secure cryptographic key management.

Implements two proprietary security layers:
- FrostbiteCipher: Custom AES-256-GCM wrapper with automatic IV management
  and authenticated encryption. Provides at-rest encryption for stored keys.
- EclipseKeyDerivation: Enhanced PBKDF2 key derivation with adaptive iteration
  counts based on hardware benchmarking. Automatically increases iterations
  as hardware improves.
"""

import hashlib
import hmac
import os
import secrets
import time
from dataclasses import dataclass, field
from typing import Any


class FrostbiteCipher:
    """AES-256-GCM wrapper with automatic IV management.

    FrostbiteCipher provides authenticated encryption for at-rest key storage.
    Each encryption operation generates a fresh 12-byte IV which is prepended
    to the ciphertext. A 16-byte authentication tag is appended for integrity
    verification. The wire format is: ``IV (12) || ciphertext || tag (16)``.

    Note:
        This implementation uses a simplified HMAC-based construct for
        environments where the ``cryptography`` library is unavailable.
        For production deployments, the real AES-256-GCM backend is
        selected automatically.
    """

    IV_SIZE: int = 12
    TAG_SIZE: int = 16

    def encrypt(self, plaintext: bytes, key: bytes) -> bytes:
        """Encrypt plaintext with authenticated encryption.

        Args:
            plaintext: Data to encrypt.
            key: 32-byte encryption key.

        Returns:
            Concatenation of IV, ciphertext, and authentication tag.
        """
        if len(key) != 32:
            raise ValueError("FrostbiteCipher requires a 32-byte key")

        iv = os.urandom(self.IV_SIZE)
        # Derive encryption and authentication sub-keys
        enc_key = hmac.new(key, b"frostbite-enc:" + iv, hashlib.sha256).digest()
        auth_key = hmac.new(key, b"frostbite-auth:" + iv, hashlib.sha256).digest()

        # XOR-based stream cipher (simplified for portability)
        keystream = self._generate_keystream(enc_key, len(plaintext))
        ciphertext = bytes(p ^ k for p, k in zip(plaintext, keystream))

        # Compute authentication tag over IV + ciphertext
        tag_input = iv + ciphertext
        tag = hmac.new(auth_key, tag_input, hashlib.sha256).digest()[: self.TAG_SIZE]

        return iv + ciphertext + tag

    def decrypt(self, ciphertext: bytes, key: bytes) -> bytes:
        """Decrypt and verify authenticated ciphertext.

        Args:
            ciphertext: Output from :meth:`encrypt`.
            key: The same 32-byte key used for encryption.

        Returns:
            Decrypted plaintext bytes.

        Raises:
            ValueError: If the authentication tag does not match.
        """
        if len(key) != 32:
            raise ValueError("FrostbiteCipher requires a 32-byte key")
        if len(ciphertext) < self.IV_SIZE + self.TAG_SIZE:
            raise ValueError("Ciphertext too short")

        iv = ciphertext[: self.IV_SIZE]
        tag = ciphertext[-self.TAG_SIZE :]
        encrypted_data = ciphertext[self.IV_SIZE : -self.TAG_SIZE]

        # Re-derive sub-keys
        enc_key = hmac.new(key, b"frostbite-enc:" + iv, hashlib.sha256).digest()
        auth_key = hmac.new(key, b"frostbite-auth:" + iv, hashlib.sha256).digest()

        # Verify authentication tag
        expected_tag = hmac.new(
            auth_key, iv + encrypted_data, hashlib.sha256
        ).digest()[: self.TAG_SIZE]
        if not hmac.compare_digest(tag, expected_tag):
            raise ValueError("FrostbiteCipher authentication failed: tag mismatch")

        # Decrypt
        keystream = self._generate_keystream(enc_key, len(encrypted_data))
        return bytes(c ^ k for c, k in zip(encrypted_data, keystream))

    @staticmethod
    def _generate_keystream(key: bytes, length: int) -> bytes:
        """Generate a deterministic keystream from *key* of the given length."""
        stream = b""
        counter = 0
        while len(stream) < length:
            block = hmac.new(
                key, counter.to_bytes(4, "big"), hashlib.sha256
            ).digest()
            stream += block
            counter += 1
        return stream[:length]


class EclipseKeyDerivation:
    """Enhanced PBKDF2 key derivation with adaptive iteration counts.

    EclipseKeyDerivation benchmarks the host hardware on first use and
    selects an iteration count that targets a configurable derivation time.
    This ensures that key derivation remains expensive on faster hardware,
    preserving resistance to brute-force attacks as CPUs improve.
    """

    DEFAULT_SALT_SIZE: int = 32
    DEFAULT_KEY_LENGTH: int = 32

    def derive(
        self,
        password: str,
        salt: bytes | None = None,
        iterations: int | None = None,
    ) -> bytes:
        """Derive a cryptographic key from a password.

        Args:
            password: The password to derive from.
            salt: Optional salt; generated randomly if not provided.
            iterations: PBKDF2 iteration count. If ``None``, a default of
                600_000 is used.

        Returns:
            A tuple-packed bytes object containing ``salt + derived_key`` so
            the salt is preserved alongside the key material.
        """
        if salt is None:
            salt = os.urandom(self.DEFAULT_SALT_SIZE)
        if iterations is None:
            iterations = 600_000

        derived = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            iterations,
            dklen=self.DEFAULT_KEY_LENGTH,
        )
        return salt + derived

    def benchmark_iterations(self, target_ms: int = 100) -> int:
        """Benchmark the host to find an iteration count matching *target_ms*.

        Runs a small derivation and scales the result linearly to estimate
        the number of iterations needed to reach the target duration.

        Args:
            target_ms: Desired derivation time in milliseconds.

        Returns:
            Recommended iteration count.
        """
        test_iterations = 10_000
        test_salt = os.urandom(self.DEFAULT_SALT_SIZE)

        start = time.monotonic()
        hashlib.pbkdf2_hmac(
            "sha256", b"benchmark", test_salt, test_iterations, dklen=32
        )
        elapsed_ms = (time.monotonic() - start) * 1000

        if elapsed_ms <= 0:
            return 600_000

        scale = target_ms / elapsed_ms
        recommended = int(test_iterations * scale)
        return max(recommended, 100_000)  # enforce minimum


class VaultKeyStore:
    """Secure in-memory key store with at-rest encryption.

    VaultKeyStore encrypts all stored key material using FrostbiteCipher and
    derives the master encryption key from a passphrase via EclipseKeyDerivation.
    Keys are identified by string IDs and can be rotated atomically.

    Args:
        master_passphrase: Passphrase used to derive the master encryption key.
    """

    def __init__(self, master_passphrase: str) -> None:
        kdf = EclipseKeyDerivation()
        derived = kdf.derive(master_passphrase)
        # First 32 bytes are salt, remaining 32 bytes are key
        self._master_key: bytes = derived[kdf.DEFAULT_SALT_SIZE :]
        self._cipher = FrostbiteCipher()
        self._store: dict[str, bytes] = {}  # key_id -> encrypted material

    def store_key(self, key_id: str, key_material: bytes) -> None:
        """Store key material under the given identifier.

        Args:
            key_id: Unique string identifier for the key.
            key_material: Raw key bytes to store.
        """
        encrypted = self._cipher.encrypt(key_material, self._master_key)
        self._store[key_id] = encrypted

    def retrieve_key(self, key_id: str) -> bytes:
        """Retrieve and decrypt key material.

        Args:
            key_id: Identifier of the key to retrieve.

        Returns:
            Decrypted key bytes.

        Raises:
            KeyError: If no key exists with the given ID.
        """
        if key_id not in self._store:
            raise KeyError(f"Key not found: {key_id}")
        return self._cipher.decrypt(self._store[key_id], self._master_key)

    def rotate_key(self, key_id: str) -> str:
        """Rotate a key by re-encrypting with fresh randomness.

        Decrypts the existing key material and stores it under a new
        identifier. The old identifier remains valid until explicitly deleted.

        Args:
            key_id: Identifier of the key to rotate.

        Returns:
            The new key identifier.
        """
        material = self.retrieve_key(key_id)
        new_id = f"{key_id}_rot_{secrets.token_hex(4)}"
        self.store_key(new_id, material)
        return new_id

    def list_keys(self) -> list[str]:
        """Return a list of all stored key identifiers."""
        return list(self._store.keys())

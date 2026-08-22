"""
crypto/hashing.py
------------------
SHA-256 file integrity helpers.

SHA-256 is used ONLY for integrity verification in Secure-Vault — it
never encrypts anything. We rely entirely on Python's standard
`hashlib` module (no manual hashing implementation).

Workflow:
    Encryption: hash the original plaintext, store the digest
                (32 raw bytes) inside the package alongside the
                AES-encrypted file and RSA-protected key.
    Decryption: after AES decrypts the file, hash the recovered
                plaintext again and compare it against the stored
                digest. A mismatch means the file was corrupted or
                tampered with somewhere between encryption and
                decryption.
"""

import hashlib
import hmac

SHA256_DIGEST_SIZE = 32  # bytes


def sha256_digest(data: bytes) -> bytes:
    """Return the raw 32-byte SHA-256 digest of the given bytes."""
    return hashlib.sha256(data).digest()


def verify_digest(data: bytes, expected_digest: bytes) -> bool:
    """
    Recompute the SHA-256 digest of `data` and compare it to
    `expected_digest` using a constant-time comparison (hmac.compare_digest)
    to avoid leaking timing information.
    """
    actual_digest = hashlib.sha256(data).digest()
    return hmac.compare_digest(actual_digest, expected_digest)

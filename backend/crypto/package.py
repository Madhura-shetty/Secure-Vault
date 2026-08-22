"""
crypto/package.py
------------------
Builds and parses the Secure-Vault ".svenc" package format.

This module ties crypto/aes.py, crypto/rsa.py, and crypto/hashing.py
together into the full Phase 3 workflow:

    ENCRYPT:  file -> AES encrypt -> SHA-256 hash -> RSA-protect AES key -> package
    DECRYPT:  package -> RSA-recover AES key -> AES decrypt -> SHA-256 verify -> file

Package format (version 3 — AES + RSA + SHA-256):

    [ 4 bytes  ] MAGIC              b"SVP3"
    [ 4 bytes  ] key_len            big-endian uint32, length of the
                                     RSA-encrypted AES key that follows
    [ key_len  ] encrypted_aes_key  AES key encrypted with RSA-OAEP
    [ 16 bytes ] iv                 AES IV (random, unique per file)
    [ 32 bytes ] original_hash      SHA-256 digest of the ORIGINAL
                                     (pre-encryption) file, stored in
                                     the clear — a hash reveals nothing
                                     about the file's content
    [ N bytes  ] ciphertext         AES-256-CBC ciphertext (PKCS7 padded)

The hash is stored unencrypted alongside the ciphertext. This is safe
because a SHA-256 digest cannot be reversed to recover the original
file; it is only used to detect whether the recovered file, after
decryption, matches what was originally encrypted.

SHA-256 is used ONLY for integrity checking here — never for
encryption. Confidentiality is provided entirely by AES; key
protection entirely by RSA.
"""

import struct
from collections import namedtuple
from . import aes
from . import rsa as rsa_crypto
from . import hashing

MAGIC = b"SVP3"
OLD_MAGIC_PHASE1 = b"SVP1"  # Phase 1 packages: AES only, no RSA, no hash
OLD_MAGIC_PHASE2 = b"SVP2"  # Phase 2 packages: AES + RSA, no SHA-256 hash

IV_SIZE = aes.IV_SIZE
HASH_SIZE = hashing.SHA256_DIGEST_SIZE

HEADER_STRUCT = ">4sI"  # magic (4s) + key_len (uint32, big-endian)
HEADER_SIZE = struct.calcsize(HEADER_STRUCT)

# Result of a decrypt operation: the recovered file bytes, plus whether
# the SHA-256 integrity check passed.
DecryptResult = namedtuple("DecryptResult", ["plaintext", "integrity_verified"])


def build_package(plaintext: bytes, public_key) -> bytes:
    """
    Full Phase 3 encryption pipeline:
    generate AES key -> AES encrypt file -> SHA-256 hash original file
    -> RSA encrypt AES key -> package.
    """
    aes_key = aes.generate_aes_key()
    iv, ciphertext = aes.encrypt(plaintext, aes_key)
    original_hash = hashing.sha256_digest(plaintext)
    encrypted_aes_key = rsa_crypto.encrypt_key(public_key, aes_key)

    header = struct.pack(HEADER_STRUCT, MAGIC, len(encrypted_aes_key))
    return header + encrypted_aes_key + iv + original_hash + ciphertext


def parse_and_decrypt(package: bytes, private_key) -> DecryptResult:
    """
    Full Phase 3 decryption pipeline:
    parse package -> RSA recover AES key -> AES decrypt file ->
    SHA-256 verify integrity -> DecryptResult(plaintext, integrity_verified).

    Raises ValueError with a clear message for any malformed/corrupted/
    invalid/incompatible package. A SHA-256 mismatch does NOT raise —
    it is reported back via `integrity_verified=False` so the caller
    can still offer the recovered file for inspection while clearly
    warning the user.
    """
    if len(package) < HEADER_SIZE:
        raise ValueError("Invalid or corrupted Secure-Vault package (too short).")

    magic, key_len = struct.unpack(HEADER_STRUCT, package[:HEADER_SIZE])

    if magic == OLD_MAGIC_PHASE1:
        raise ValueError(
            "This file was encrypted with an older Secure-Vault version "
            "(Phase 1, AES only) and is not compatible with the current "
            "format. Please re-encrypt the original file."
        )

    if magic == OLD_MAGIC_PHASE2:
        raise ValueError(
            "This file was encrypted with an older Secure-Vault version "
            "(Phase 2, AES + RSA, no integrity hash) and is not compatible "
            "with the current format. Please re-encrypt the original file."
        )

    if magic != MAGIC:
        raise ValueError(
            "Invalid Secure-Vault package (unrecognized header). "
            "Is this really a Secure-Vault encrypted file?"
        )

    offset = HEADER_SIZE
    if len(package) < offset + key_len + IV_SIZE + HASH_SIZE:
        raise ValueError("Invalid or corrupted Secure-Vault package (truncated).")

    encrypted_aes_key = package[offset:offset + key_len]
    offset += key_len

    iv = package[offset:offset + IV_SIZE]
    offset += IV_SIZE

    original_hash = package[offset:offset + HASH_SIZE]
    offset += HASH_SIZE

    ciphertext = package[offset:]
    if len(ciphertext) == 0:
        raise ValueError("Invalid or corrupted Secure-Vault package (no file data).")

    aes_key = rsa_crypto.decrypt_key(private_key, encrypted_aes_key)
    plaintext = aes.decrypt(ciphertext, aes_key, iv)

    integrity_verified = hashing.verify_digest(plaintext, original_hash)

    return DecryptResult(plaintext=plaintext, integrity_verified=integrity_verified)

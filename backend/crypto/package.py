"""
crypto/package.py
------------------
Builds and parses the Secure-Vault ".svenc" package format.

This module ties crypto/aes.py and crypto/rsa.py together into the
Phase 2 workflow:

    ENCRYPT:  file -> AES encrypt -> RSA-protect AES key -> package
    DECRYPT:  package -> RSA-recover AES key -> AES decrypt -> file

Package format (version 2 — AES + RSA):

    [ 4 bytes  ] MAGIC              b"SVP2"
    [ 4 bytes  ] key_len            big-endian uint32, length of the
                                     RSA-encrypted AES key that follows
    [ key_len  ] encrypted_aes_key  AES key encrypted with RSA-OAEP
    [ 16 bytes ] iv                 AES IV (random, unique per file)
    [ N bytes  ] ciphertext         AES-256-CBC ciphertext (PKCS7 padded)

Storing key_len explicitly (rather than assuming a fixed RSA key size)
keeps the format simple to explain and easy to extend later.
"""

import struct
from . import aes
from . import rsa as rsa_crypto

MAGIC = b"SVP2"
OLD_MAGIC_PHASE1 = b"SVP1"  # Phase 1 packages had no RSA protection
IV_SIZE = aes.IV_SIZE
HEADER_STRUCT = ">4sI"  # magic (4s) + key_len (uint32, big-endian)
HEADER_SIZE = struct.calcsize(HEADER_STRUCT)


def build_package(plaintext: bytes, public_key) -> bytes:
    """
    Full Phase 2 encryption pipeline:
    generate AES key -> AES encrypt file -> RSA encrypt AES key -> package.
    """
    aes_key = aes.generate_aes_key()
    iv, ciphertext = aes.encrypt(plaintext, aes_key)
    encrypted_aes_key = rsa_crypto.encrypt_key(public_key, aes_key)

    header = struct.pack(HEADER_STRUCT, MAGIC, len(encrypted_aes_key))
    return header + encrypted_aes_key + iv + ciphertext


def parse_and_decrypt(package: bytes, private_key) -> bytes:
    """
    Full Phase 2 decryption pipeline:
    parse package -> RSA recover AES key -> AES decrypt file -> plaintext.

    Raises ValueError with a clear message for any malformed/corrupted/
    invalid package.
    """
    if len(package) < HEADER_SIZE:
        raise ValueError("Invalid or corrupted Secure-Vault package (too short).")

    magic, key_len = struct.unpack(HEADER_STRUCT, package[:HEADER_SIZE])

    if magic == OLD_MAGIC_PHASE1:
        raise ValueError(
            "This file was encrypted with an older Secure-Vault version "
            "(Phase 1, AES only) and is not compatible with the current "
            "RSA-protected format. Please re-encrypt the original file."
        )

    if magic != MAGIC:
        raise ValueError(
            "Invalid Secure-Vault package (unrecognized header). "
            "Is this really a Secure-Vault encrypted file?"
        )

    offset = HEADER_SIZE
    if len(package) < offset + key_len + IV_SIZE:
        raise ValueError("Invalid or corrupted Secure-Vault package (truncated).")

    encrypted_aes_key = package[offset:offset + key_len]
    offset += key_len

    iv = package[offset:offset + IV_SIZE]
    offset += IV_SIZE

    ciphertext = package[offset:]
    if len(ciphertext) == 0:
        raise ValueError("Invalid or corrupted Secure-Vault package (no file data).")

    aes_key = rsa_crypto.decrypt_key(private_key, encrypted_aes_key)
    plaintext = aes.decrypt(ciphertext, aes_key, iv)

    return plaintext

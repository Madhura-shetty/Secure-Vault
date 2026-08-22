"""
crypto/aes.py
-------------
AES-256 (CBC mode) file encryption/decryption helpers.

Only the file itself is encrypted with AES. The AES key is generated
fresh for every encryption and is protected separately using RSA
(see crypto/rsa.py) — this module never stores or handles the key
long-term, it only uses it in memory for one encrypt/decrypt call.

No cryptographic math is implemented manually - everything comes from
the `cryptography` library's audited primitives.
"""

import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding

AES_KEY_SIZE = 32   # 256-bit AES key
IV_SIZE = 16        # AES block size (bytes)


def generate_aes_key() -> bytes:
    """Generate a cryptographically secure random 256-bit AES key."""
    return os.urandom(AES_KEY_SIZE)


def encrypt(plaintext: bytes, key: bytes) -> tuple[bytes, bytes]:
    """
    Encrypt bytes using AES-256 in CBC mode with PKCS7 padding.
    Returns (iv, ciphertext).
    """
    iv = os.urandom(IV_SIZE)

    padder = padding.PKCS7(algorithms.AES.block_size).padder()
    padded_data = padder.update(plaintext) + padder.finalize()

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()

    return iv, ciphertext


def decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    """
    Decrypt AES-256-CBC ciphertext and remove PKCS7 padding.
    Raises ValueError if the key/iv are wrong or data is corrupted.
    """
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()

    try:
        padded_data = decryptor.update(ciphertext) + decryptor.finalize()
        unpadder = padding.PKCS7(algorithms.AES.block_size).unpadder()
        plaintext = unpadder.update(padded_data) + unpadder.finalize()
    except Exception as exc:
        raise ValueError("AES decryption failed (wrong key or corrupted data).") from exc

    return plaintext

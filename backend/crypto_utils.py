"""
crypto_utils.py
----------------
Cryptographic helper functions for Secure-Vault.

Phase 1 implements AES-256 (CBC mode) file encryption/decryption using the
`cryptography` library. No cryptographic math is implemented manually -
we rely entirely on the audited primitives provided by the library.

Package format produced by `encrypt_file_bytes()` (Phase 1):

    [ 4 bytes  ] MAGIC            b"SVP1"
    [ 32 bytes ] AES key          (raw, NOT protected yet)
    [ 16 bytes ] IV               (random, unique per encryption)
    [ N bytes  ] AES-CBC ciphertext (PKCS7 padded)

NOTE (important for viva / future phases):
    Storing the raw AES key inside the package is INSECURE and is done
    only so Phase 1 is a complete, working, self-contained demo before
    RSA is introduced. In Phase 2, the AES key section above is replaced
    by an RSA-encrypted version of the key, so the backend never has to
    store or trust a plaintext key inside the file itself.
"""

import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding

MAGIC = b"SVP1"          # Secure-Vault Package, version 1 (AES only)
AES_KEY_SIZE = 32        # 256-bit AES key
IV_SIZE = 16             # AES block size (bytes)


def generate_aes_key() -> bytes:
    """Generate a cryptographically secure random 256-bit AES key."""
    return os.urandom(AES_KEY_SIZE)


def aes_encrypt(plaintext: bytes, key: bytes) -> tuple[bytes, bytes]:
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


def aes_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    """
    Decrypt AES-256-CBC ciphertext and remove PKCS7 padding.
    Raises ValueError if the key/iv are wrong or data is corrupted
    (padding will not validate correctly).
    """
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded_data = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = padding.PKCS7(algorithms.AES.block_size).unpadder()
    plaintext = unpadder.update(padded_data) + unpadder.finalize()

    return plaintext


def encrypt_file_bytes(plaintext: bytes) -> bytes:
    """
    High-level helper: encrypt raw file bytes and build a Secure-Vault
    package ready to be downloaded by the user.
    """
    key = generate_aes_key()
    iv, ciphertext = aes_encrypt(plaintext, key)
    package = MAGIC + key + iv + ciphertext
    return package


def decrypt_file_bytes(package: bytes) -> bytes:
    """
    High-level helper: parse a Secure-Vault package and return the
    original decrypted file bytes.

    Raises ValueError if the package is malformed, has the wrong magic
    header, or fails to decrypt (bad/corrupted data).
    """
    if len(package) < len(MAGIC) + AES_KEY_SIZE + IV_SIZE:
        raise ValueError("Invalid or corrupted Secure-Vault package (too short).")

    magic = package[:4]
    if magic != MAGIC:
        raise ValueError("Invalid Secure-Vault package (bad header). "
                          "Is this really a Secure-Vault encrypted file?")

    offset = 4
    key = package[offset:offset + AES_KEY_SIZE]
    offset += AES_KEY_SIZE
    iv = package[offset:offset + IV_SIZE]
    offset += IV_SIZE
    ciphertext = package[offset:]

    try:
        plaintext = aes_decrypt(ciphertext, key, iv)
    except Exception as exc:
        raise ValueError("Decryption failed: the file may be corrupted "
                          "or is not a valid Secure-Vault package.") from exc

    return plaintext

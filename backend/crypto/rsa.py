"""
crypto/rsa.py
-------------
RSA key generation, storage, and AES-key protection helpers.

Responsibilities:
    - Generate a 2048-bit RSA key pair (once) and store it on disk
      under backend/keys/.
    - Load the key pair on backend startup.
    - Use the RSA public key (with OAEP padding) to encrypt/"protect"
      a freshly generated AES key before it is packaged with a file.
    - Use the RSA private key (with OAEP padding) to recover the AES
      key during decryption.

The private key NEVER leaves this backend process: it is not returned
by any API endpoint, not sent to the frontend, and not logged.
"""

import os
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes

RSA_KEY_SIZE = 2048
PUBLIC_EXPONENT = 65537

KEYS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "keys")
PRIVATE_KEY_PATH = os.path.join(KEYS_DIR, "private_key.pem")
PUBLIC_KEY_PATH = os.path.join(KEYS_DIR, "public_key.pem")

# The OAEP padding scheme used for every RSA encrypt/decrypt call.
# Must match exactly between encryption and decryption.
_OAEP_PADDING = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)


def _generate_and_save_keypair():
    """Generate a new RSA-2048 key pair and write both keys to disk."""
    os.makedirs(KEYS_DIR, exist_ok=True)

    private_key = rsa.generate_private_key(
        public_exponent=PUBLIC_EXPONENT,
        key_size=RSA_KEY_SIZE,
    )
    public_key = private_key.public_key()

    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    with open(PRIVATE_KEY_PATH, "wb") as f:
        f.write(private_bytes)
    # Private key: readable only by the owner (best effort; not enforced on all OSes)
    try:
        os.chmod(PRIVATE_KEY_PATH, 0o600)
    except OSError:
        pass

    with open(PUBLIC_KEY_PATH, "wb") as f:
        f.write(public_bytes)

    return private_key, public_key


def load_or_create_keypair():
    """
    Load the RSA key pair from backend/keys/. If it doesn't exist yet
    (first run), generate a new one and save it.

    Returns (private_key, public_key) objects.
    """
    if os.path.exists(PRIVATE_KEY_PATH) and os.path.exists(PUBLIC_KEY_PATH):
        with open(PRIVATE_KEY_PATH, "rb") as f:
            private_key = serialization.load_pem_private_key(f.read(), password=None)
        with open(PUBLIC_KEY_PATH, "rb") as f:
            public_key = serialization.load_pem_public_key(f.read())
        return private_key, public_key

    return _generate_and_save_keypair()


def encrypt_key(public_key, aes_key: bytes) -> bytes:
    """
    Encrypt (protect) an AES key using the RSA public key with OAEP padding.
    """
    return public_key.encrypt(aes_key, _OAEP_PADDING)


def decrypt_key(private_key, encrypted_aes_key: bytes) -> bytes:
    """
    Recover the original AES key using the RSA private key.
    Raises ValueError if the encrypted key is invalid/corrupted or
    does not match this key pair.
    """
    try:
        return private_key.decrypt(encrypted_aes_key, _OAEP_PADDING)
    except Exception as exc:
        raise ValueError(
            "Failed to recover the AES key using the RSA private key. "
            "The package may be corrupted or was not encrypted with this "
            "server's RSA public key."
        ) from exc

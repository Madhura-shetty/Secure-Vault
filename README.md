# Secure-Vault (Phase 2)

Secure-Vault is a web-based file encryption/decryption tool built for a
7th-Semester VTU Cryptography & Network Security mini-project.

**Phase 2 status:** AES-256 file encryption + RSA-2048 key protection.
SHA-256 (integrity verification) is added in Phase 3.

## What's implemented in this phase

- Flask backend with two endpoints: `/api/encrypt` and `/api/decrypt`
- Simple HTML/CSS/JS frontend that talks to the backend over `fetch`
- **AES-256 (CBC mode)** still does the actual file encryption — a
  fresh random key + IV is generated for every file
- **RSA-2048 (OAEP padding)** now protects that AES key: the backend
  generates an RSA key pair on first run (`backend/keys/`), uses the
  **public** key to encrypt the AES key, and uses the **private** key
  (which never leaves the backend) to recover it during decryption
- `.svenc` package format (v2): `MAGIC + key_len + RSA-encrypted AES key + IV + ciphertext`
- Old Phase 1 packages (AES-only) are detected and rejected with a
  clear "please re-encrypt" message instead of crashing

## Project structure

```
secure-vault/
├── backend/
│   ├── app.py               # Flask app, routes, RSA key loading, file handling
│   ├── crypto/
│   │   ├── __init__.py
│   │   ├── aes.py            # AES-256-CBC encrypt/decrypt helpers
│   │   ├── rsa.py            # RSA keypair gen/load + OAEP key encrypt/decrypt
│   │   └── package.py        # Builds/parses the .svenc package format
│   ├── keys/                 # RSA key pair, generated on first run (gitignored)
│   ├── requirements.txt
│   └── temp/                 # created at runtime, holds temp files (gitignored)
├── frontend/
│   ├── index.html
│   ├── style.css
│   └── script.js
├── .gitignore
└── README.md
```

## Installation

```bash
cd secure-vault/backend
python -m venv venv
source venv/bin/activate      # On Windows: venv\Scripts\activate
pip install -r requirements.txt
```

## How to run

```bash
cd secure-vault/backend
python app.py
```

Then open your browser at:

```
http://127.0.0.1:5000
```

The Flask app serves both the API and the frontend, so no separate
frontend server is needed.

## How to test

1. Open `http://127.0.0.1:5000` in your browser. On first run, the
   backend silently generates an RSA-2048 key pair in `backend/keys/`.
2. Under **Encrypt a File**, choose any file (txt, image, pdf, etc.)
   and click **Encrypt**. A file named `<originalname>.svenc` will
   download.
3. Under **Decrypt a File**, choose the `.svenc` file you just
   downloaded and click **Decrypt**. The original file will download
   again — open it and confirm it matches the original exactly (a
   binary `diff` against the original should show no differences).
4. Try uploading a random, non-`.svenc` file to the decrypt box, or a
   `.svenc` file with a few bytes changed in a hex editor — the backend
   should return a clear error instead of crashing.
5. Test with at least a TXT, a PDF, and a JPG/PNG to confirm binary
   files survive the round trip untouched.

You can also test the crypto pipeline directly from a Python shell:

```bash
cd secure-vault/backend
python
>>> from crypto import rsa as rsa_crypto, package as crypto_package
>>> priv, pub = rsa_crypto.load_or_create_keypair()
>>> pkg = crypto_package.build_package(b"hello secure vault", pub)
>>> crypto_package.parse_and_decrypt(pkg, priv)
b'hello secure vault'
```

## AES + RSA workflow (this phase)

**Encryption:** file → AES-256 encrypts the file with a freshly
generated key → that AES key is encrypted with the server's RSA
public key (OAEP padding) → the RSA-encrypted key, IV, and AES
ciphertext are packaged into one `.svenc` file → downloaded.

**Decryption:** `.svenc` package uploaded → the RSA-encrypted AES key
is extracted and decrypted using the server's RSA **private** key →
the recovered AES key decrypts the file → the original file is
returned.

The private key is generated once, stored only in `backend/keys/`,
loaded into memory at server startup, and is never returned by any
API response, written into any header, or referenced by any frontend
code.

## Algorithms used in this phase

- **AES-256, CBC mode** — encrypts/decrypts the actual file content
  (via `cryptography`'s `hazmat.primitives.ciphers`, PKCS7 padding).
- **RSA-2048, OAEP padding (SHA-256)** — protects the AES key
  (via `cryptography`'s `hazmat.primitives.asymmetric.rsa`).

## Next phase

- **Phase 3:** Add SHA-256 integrity verification and polish the final
  UI/README for submission.

## Academic disclaimer

This project is built for academic demonstration purposes as part of a
college mini-project. It is **not** intended for production or
real-world security use.

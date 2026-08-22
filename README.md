# Secure-Vault

A web-based file encryption, key-protection, and integrity-verification
application built for a 7th-Semester VTU **Cryptography & Network
Security** mini-project.

Secure-Vault lets you encrypt any file, download a self-contained
encrypted package, and later decrypt it back to the exact original —
while cryptographically confirming that nothing was corrupted or
tampered with in between.

> **Status: Final (Phase 3 complete).** All three phases — AES file
> encryption, RSA key protection, and SHA-256 integrity verification —
> are implemented and working together.

---

## Objective

Demonstrate, in a simple and clearly explainable application, how three
standard cryptographic primitives combine to provide a complete secure
file-handling workflow:

| Algorithm   | Role                          |
|-------------|--------------------------------|
| **AES-256** | **Confidentiality** — encrypts and decrypts the file itself |
| **RSA-2048**| **Key Protection** — encrypts the AES key so only the server can recover it |
| **SHA-256** | **Integrity** — detects whether the recovered file has been altered |

## Features

- Upload any file and encrypt it with AES-256 (CBC mode)
- The AES key is protected with RSA-2048 (OAEP padding) — never stored
  or transmitted in the clear
- A SHA-256 hash of the original file is generated and bundled with
  the encrypted package
- Download a single portable `.svenc` encrypted package
- Upload that package later and decrypt it back to the original file
- Automatic SHA-256 integrity check on every decryption, with a clear
  **Integrity Verified** / **Integrity Verification Failed** result
- Modern, responsive, dark-themed single-page interface with
  drag-and-drop upload
- Clear, specific error messages for invalid, corrupted, incomplete,
  or incompatible packages

## Technology stack

- **Backend:** Python, Flask
- **Cryptography:** Python's `cryptography` library (AES, RSA) and
  standard-library `hashlib` (SHA-256) — no cryptographic primitive is
  implemented manually
- **Frontend:** HTML, CSS, JavaScript (no framework, no build step)
- **Version control:** Git / GitHub

## System workflow

**Encryption**

```
User uploads file
      ↓
Generate a random AES-256 key
      ↓
AES encrypts the file
      ↓
Generate SHA-256 hash of the ORIGINAL file
      ↓
RSA (public key) encrypts/protects the AES key
      ↓
Package: [RSA-encrypted AES key | IV | SHA-256 hash | AES ciphertext]
      ↓
User downloads the .svenc package
```

**Decryption**

```
User uploads the .svenc package
      ↓
RSA (private key) decrypts the protected AES key
      ↓
AES decrypts the file using the recovered key
      ↓
SHA-256 hash is recalculated on the recovered file
      ↓
Calculated hash compared with the hash stored in the package
      ↓
Integrity Verified  /  Integrity Verification Failed
      ↓
User downloads the recovered file
```

## Package format (`.svenc`, version 3)

A single flat binary layout keeps the format easy to explain in a viva:

```
[ 4 bytes  ] MAGIC              "SVP3"
[ 4 bytes  ] key_len            length of the RSA-encrypted AES key
[ key_len  ] encrypted_aes_key  AES key, encrypted with RSA-OAEP
[ 16 bytes ] iv                 AES CBC initialization vector
[ 32 bytes ] original_hash      SHA-256 digest of the original file
[ N bytes  ] ciphertext         AES-256-CBC encrypted file (PKCS7 padded)
```

The hash is stored unencrypted — a SHA-256 digest cannot be reversed
to reveal the file's contents, so this is safe, and it lets the
backend verify integrity without needing to decrypt anything twice.

## Project structure

```
secure-vault/
├── backend/
│   ├── app.py               # Flask app: routes, RSA key loading, file I/O
│   ├── crypto/
│   │   ├── __init__.py
│   │   ├── aes.py            # AES-256-CBC encrypt/decrypt
│   │   ├── rsa.py            # RSA keypair gen/load + OAEP key encrypt/decrypt
│   │   ├── hashing.py        # SHA-256 digest + verification
│   │   └── package.py        # Builds/parses the .svenc package format
│   ├── keys/                 # RSA key pair, generated on first run (gitignored)
│   ├── requirements.txt
│   └── temp/                 # created at runtime for file streaming (gitignored)
├── frontend/
│   ├── index.html            # Single-page dashboard UI
│   ├── style.css             # Dark cybersecurity-themed styling
│   └── script.js              # Upload, drag-and-drop, API calls, result rendering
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

## Running the application

```bash
cd secure-vault/backend
python app.py
```

Open your browser at:

```
http://127.0.0.1:5000
```

On first run, the backend automatically generates an RSA-2048 key
pair in `backend/keys/` (private + public key `.pem` files). This
happens once — subsequent runs reuse the same key pair.

Flask serves both the API and the frontend, so nothing else needs to
run separately.

## Security approach

- A **new random AES-256 key** is generated for every single file —
  keys are never reused and never hardcoded.
- The **RSA private key never leaves the backend**: it is generated
  once, stored only in `backend/keys/private_key.pem`, loaded into
  memory at startup, and is never included in any API response,
  header, log line, or frontend code.
- RSA encryption uses **OAEP padding** (with SHA-256), the modern,
  recommended padding scheme — not legacy PKCS#1 v1.5.
- SHA-256 is used **exclusively for integrity checking**; it plays no
  role in encryption or key protection.
- Filenames from uploads are passed through `secure_filename()` before
  being used anywhere on disk.
- Temporary files written during encrypt/decrypt are removed
  immediately after the response is sent (`response.call_on_close`).
- `backend/keys/*.pem` and all `*.svenc` files are excluded from
  version control via `.gitignore` — private keys and encrypted
  payloads are never committed to GitHub.
- Every failure mode (missing file, invalid package, corrupted data,
  wrong format, tampered hash) returns a clear JSON error instead of
  crashing the server.

## Testing

Manual testing performed with:

1. A `.txt` file
2. A `.pdf`-style file
3. A `.jpg`-style binary file
4. A larger file (hundreds of KB) to confirm the workflow is practical
   at real file sizes, not just tiny samples

For each file:

- Encrypt → download `.svenc` package
- Decrypt that package → download the recovered file
- Confirm **recovered file == original file** exactly (byte-for-byte)
- Confirm the response reports **Integrity Verified**

Failure-path testing:

- Uploading a random, non-Secure-Vault file to decrypt → clear
  "invalid package" error
- Uploading a truncated `.svenc` file → clear "corrupted package" error
- Uploading an older Phase 1 / Phase 2 `.svenc` file → clear
  "incompatible format, please re-encrypt" error
- Tampering with the stored SHA-256 hash inside a valid package →
  decryption still succeeds, but the result correctly reports
  **Integrity Verification Failed**
- Tampering with the AES ciphertext itself → decryption fails outright
  with a clear error (as expected, since CBC/PKCS7 padding no longer
  validates)
- Uploading an empty file to encrypt, or submitting no file at all →
  clear validation errors, no server crash

## Future enhancements

*(Out of scope for this academic project, listed for completeness.)*

- User authentication and per-user key pairs
- Persistent storage / database of encryption history
- Chunked encryption for very large files
- HTTPS/TLS termination for production deployment

## Academic disclaimer

This project was built for academic demonstration purposes as part of
a college mini-project. It is **not** intended for production or
real-world security use. The development server (`python app.py`) is
not a production-grade WSGI server.

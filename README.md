# Secure-Vault (Phase 1)

Secure-Vault is a web-based file encryption/decryption tool built for a
7th-Semester VTU Cryptography & Network Security mini-project.

**Phase 1 status:** AES-256 file encryption and decryption only.
RSA (key protection) and SHA-256 (integrity verification) are added in
Phases 2 and 3.

## What's implemented in this phase

- Flask backend with two endpoints: `/api/encrypt` and `/api/decrypt`
- Simple HTML/CSS/JS frontend that talks to the backend over `fetch`
- AES-256 encryption in CBC mode (via the `cryptography` library),
  with a random key and random IV generated for every encryption
- A simple `.svenc` package format: `MAGIC + AES key + IV + ciphertext`
  (the key is stored in the package for now — this is intentionally
  temporary and is replaced by RSA protection in Phase 2)

## Project structure

```
secure-vault/
├── backend/
│   ├── app.py              # Flask app, routes, file handling
│   ├── crypto_utils.py     # AES encrypt/decrypt helpers
│   ├── requirements.txt
│   └── temp/                # created at runtime, holds temp files (gitignored)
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

1. Open `http://127.0.0.1:5000` in your browser.
2. Under **Encrypt a File**, choose any file (txt, image, pdf, etc.)
   and click **Encrypt**. A file named `<originalname>.svenc` will
   download.
3. Under **Decrypt a File**, choose the `.svenc` file you just
   downloaded and click **Decrypt**. The original file will download
   again — open it and confirm it matches the original exactly.
4. Try uploading a random, non-`.svenc` file to the decrypt box, or a
   `.svenc` file with a few bytes changed in a hex editor — the backend
   should return a clear error instead of crashing.

You can also test the crypto module directly from a Python shell:

```bash
cd secure-vault/backend
python
>>> import crypto_utils
>>> pkg = crypto_utils.encrypt_file_bytes(b"hello secure vault")
>>> crypto_utils.decrypt_file_bytes(pkg)
b'hello secure vault'
```

## Algorithm used in this phase

- **AES-256, CBC mode** — implemented using the `cryptography` library's
  `hazmat.primitives.ciphers` module (no manual AES math). PKCS7 padding
  is used so files of any length can be encrypted.

## Next phases

- **Phase 2:** Protect the AES key using RSA instead of storing it in
  the package directly.
- **Phase 3:** Add SHA-256 integrity verification and polish the final
  UI/README for submission.

## Academic disclaimer

This project is built for academic demonstration purposes as part of a
college mini-project. It is **not** intended for production or
real-world security use.

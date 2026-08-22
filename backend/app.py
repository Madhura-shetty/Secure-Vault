"""
app.py
------
Flask backend for Secure-Vault (Phase 3 — FINAL: AES file encryption +
RSA key protection + SHA-256 integrity verification).

Endpoints:
    GET  /                -> serves the frontend (index.html)
    POST /api/encrypt      -> accepts a file, returns an AES+RSA+SHA-256
                               encrypted .svenc package
    POST /api/decrypt      -> accepts a .svenc package, returns the
                               original file and reports whether SHA-256
                               integrity verification passed

Workflow:
    Encrypt: file -> AES encrypt -> SHA-256 hash -> RSA-protect AES key -> package
    Decrypt: package -> RSA-recover AES key -> AES decrypt -> SHA-256 verify -> file

The RSA private key lives only on the backend (backend/keys/private_key.pem)
and is never sent to the frontend or included in any API response.

The /api/decrypt response body is always the recovered file (so the
user can inspect it either way). The result of the SHA-256 integrity
check is reported separately via the `X-Integrity-Verified` response
header ("true" / "false") so the frontend can show a clear pass/fail
result without needing to parse the file body.
"""

import os
import uuid
from flask import Flask, request, send_file, jsonify
from werkzeug.utils import secure_filename

from crypto import package as crypto_package
from crypto import rsa as rsa_crypto

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FRONTEND_DIR = os.path.join(BASE_DIR, "..", "frontend")
TEMP_DIR = os.path.join(BASE_DIR, "temp")

os.makedirs(TEMP_DIR, exist_ok=True)

app = Flask(__name__, static_folder=FRONTEND_DIR, static_url_path="")

MAX_CONTENT_LENGTH = 50 * 1024 * 1024  # 50 MB, generous limit for an academic demo
app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_LENGTH

# Load (or generate on first run) the RSA key pair once at startup.
# The private key object stays only in this process's memory from here on.
RSA_PRIVATE_KEY, RSA_PUBLIC_KEY = rsa_crypto.load_or_create_keypair()


@app.route("/")
def serve_frontend():
    return app.send_static_file("index.html")


@app.route("/api/encrypt", methods=["POST"])
def encrypt():
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded."}), 400

    uploaded = request.files["file"]
    if uploaded.filename == "":
        return jsonify({"error": "No file selected."}), 400

    original_name = secure_filename(uploaded.filename)
    plaintext = uploaded.read()

    if len(plaintext) == 0:
        return jsonify({"error": "Uploaded file is empty."}), 400

    try:
        # file -> AES encrypt -> SHA-256 hash -> RSA-protect AES key -> package
        package = crypto_package.build_package(plaintext, RSA_PUBLIC_KEY)
    except Exception as exc:
        return jsonify({"error": f"Encryption failed: {exc}"}), 500

    token = uuid.uuid4().hex
    out_path = os.path.join(TEMP_DIR, f"{token}.svenc")
    with open(out_path, "wb") as f:
        f.write(package)

    download_name = f"{original_name}.svenc"

    response = send_file(
        out_path,
        as_attachment=True,
        download_name=download_name,
        mimetype="application/octet-stream",
    )

    @response.call_on_close
    def _cleanup():
        try:
            os.remove(out_path)
        except OSError:
            pass

    return response


@app.route("/api/decrypt", methods=["POST"])
def decrypt():
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded."}), 400

    uploaded = request.files["file"]
    if uploaded.filename == "":
        return jsonify({"error": "No file selected."}), 400

    original_name = secure_filename(uploaded.filename)
    if original_name.endswith(".svenc"):
        original_name = original_name[: -len(".svenc")]

    package = uploaded.read()

    try:
        # package -> RSA-recover AES key -> AES decrypt -> SHA-256 verify -> file
        result = crypto_package.parse_and_decrypt(package, RSA_PRIVATE_KEY)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Decryption failed: {exc}"}), 500

    token = uuid.uuid4().hex
    out_path = os.path.join(TEMP_DIR, f"{token}_{original_name}")
    with open(out_path, "wb") as f:
        f.write(result.plaintext)

    response = send_file(
        out_path,
        as_attachment=True,
        download_name=original_name or "decrypted_file",
        mimetype="application/octet-stream",
    )
    # Report the SHA-256 integrity result via a header (the response body
    # is the file itself). Never expose key material here — only a
    # boolean verification result.
    response.headers["X-Integrity-Verified"] = "true" if result.integrity_verified else "false"

    @response.call_on_close
    def _cleanup():
        try:
            os.remove(out_path)
        except OSError:
            pass

    return response


if __name__ == "__main__":
    app.run(debug=True, port=5001)

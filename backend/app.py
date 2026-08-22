"""
app.py
------
Flask backend for Secure-Vault (Phase 1).

Endpoints:
    GET  /                -> serves the frontend (index.html)
    POST /api/encrypt      -> accepts a file, returns an encrypted .svenc file
    POST /api/decrypt      -> accepts a .svenc file, returns the original file

Phase 1 uses AES-256 only. RSA and SHA-256 are added in later phases.
"""

import os
import uuid
from flask import Flask, request, send_file, jsonify
from werkzeug.utils import secure_filename

import crypto_utils

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FRONTEND_DIR = os.path.join(BASE_DIR, "..", "frontend")
TEMP_DIR = os.path.join(BASE_DIR, "temp")

os.makedirs(TEMP_DIR, exist_ok=True)

app = Flask(__name__, static_folder=FRONTEND_DIR, static_url_path="")

MAX_CONTENT_LENGTH = 50 * 1024 * 1024  # 50 MB, generous limit for an academic demo
app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_LENGTH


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
        package = crypto_utils.encrypt_file_bytes(plaintext)
    except Exception as exc:
        return jsonify({"error": f"Encryption failed: {exc}"}), 500

    # Write to a temp file so we can use Flask's send_file for a clean download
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
    # Strip the .svenc extension (if present) to recover a sensible output name
    if original_name.endswith(".svenc"):
        original_name = original_name[: -len(".svenc")]

    package = uploaded.read()

    try:
        plaintext = crypto_utils.decrypt_file_bytes(package)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Decryption failed: {exc}"}), 500

    token = uuid.uuid4().hex
    out_path = os.path.join(TEMP_DIR, f"{token}_{original_name}")
    with open(out_path, "wb") as f:
        f.write(plaintext)

    response = send_file(
        out_path,
        as_attachment=True,
        download_name=original_name or "decrypted_file",
        mimetype="application/octet-stream",
    )

    @response.call_on_close
    def _cleanup():
        try:
            os.remove(out_path)
        except OSError:
            pass

    return response


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=True)

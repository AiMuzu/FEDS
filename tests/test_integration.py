import io
import os
import pytest

from app import create_app
from database.models import db, Operation
from database.service import (
    record_operation,
    recent_operations,
    operation_statistics,
)
from encryption.encrypt import encrypt_bytes
from encryption.decrypt import decrypt_bytes, DecryptionError


# --------------------------------------------------
# 1-4. EXISTING INTEGRATION TESTS
# --------------------------------------------------

@pytest.mark.parametrize(
    "url",
    [
        "/",
        "/history",
        "/encrypt",
        "/decrypt",
    ],
)
def test_application_pages_load(client, url):
    response = client.get(url)
    assert response.status_code in (200, 302)


# --------------------------------------------------
# HELPER: CSRF TOKEN
# --------------------------------------------------

def get_csrf(client, url="/encrypt"):
    client.get(url)
    with client.session_transaction() as sess:
        return sess["csrf_token"]


def post_encrypt(client, data, filename="sample.txt",
                 password="StrongPassword123",
                 confirm=None, csrf=None):

    if csrf is None:
        csrf = get_csrf(client)

    if confirm is None:
        confirm = password

    return client.post(
        "/encrypt",
        data={
            "csrf_token": csrf,
            "password": password,
            "confirm_password": confirm,
            "file": (io.BytesIO(data), filename),
        },
        content_type="multipart/form-data",
    )


# --------------------------------------------------
# 5. CSRF TOKEN PROTECTION
# --------------------------------------------------

def test_csrf_token_protection(client):
    response = client.post(
        "/encrypt",
        data={
            "password": "StrongPassword123",
            "confirm_password": "StrongPassword123",
            "file": (io.BytesIO(b"hello"), "sample.txt"),
        },
        content_type="multipart/form-data",
    )
    assert response.status_code == 405


# --------------------------------------------------
# 6. ENCRYPTION AND ATTACHMENT DOWNLOAD
# --------------------------------------------------

def test_encryption_attachment_download(client):
    response = post_encrypt(client, b"FEN D N C test data")

    assert response.status_code == 200
    assert response.headers.get("Content-Disposition", "").startswith(
        "attachment;"
    )
    assert response.data.startswith(b"FEDNC")


# --------------------------------------------------
# 7. AUTHENTICATED DECRYPTION AND FILE RECOVERY
# --------------------------------------------------

def test_authenticated_decryption_file_recovery():
    original = b"FEN D N C recovery test"
    encrypted = encrypt_bytes(original, "StrongPassword123")

    recovered = decrypt_bytes(encrypted, "StrongPassword123")

    assert recovered == original


# --------------------------------------------------
# 8. INCORRECT PASSWORD REJECTION
# --------------------------------------------------

def test_incorrect_password_rejection():
    encrypted = encrypt_bytes(
        b"secret data",
        "StrongPassword123"
    )

    with pytest.raises(DecryptionError):
        decrypt_bytes(encrypted, "WrongPassword123")


# --------------------------------------------------
# 9. MODIFIED CIPHERTEXT, HEADER AND TAG REJECTION
# --------------------------------------------------

@pytest.mark.parametrize("position", ["header", "ciphertext", "tag"])
def test_modified_encrypted_data_rejection(position):
    encrypted = bytearray(
        encrypt_bytes(b"tamper test", "StrongPassword123")
    )

    if position == "header":
        encrypted[0] ^= 1
    elif position == "ciphertext":
        encrypted[38] ^= 1
    else:
        encrypted[-1] ^= 1

    with pytest.raises((ValueError, DecryptionError)):
        decrypt_bytes(bytes(encrypted), "StrongPassword123")


# --------------------------------------------------
# 10. INVALID EXTENSION AND MISSING FILE REJECTION
# --------------------------------------------------

def test_invalid_extension_rejection(client):
    csrf = get_csrf(client)

    response = client.post(
        "/encrypt",
        data={
            "csrf_token": csrf,
            "password": "StrongPassword123",
            "confirm_password": "StrongPassword123",
            "file": (io.BytesIO(b"data"), "sample.exe"),
        },
        content_type="multipart/form-data",
    )

    assert response.status_code == 400


def test_missing_file_rejection(client):
    csrf = get_csrf(client)

    response = client.post(
        "/encrypt",
        data={
            "csrf_token": csrf,
            "password": "StrongPassword123",
            "confirm_password": "StrongPassword123",
        },
        content_type="multipart/form-data",
    )

    assert response.status_code == 400


# --------------------------------------------------
# 11. OVERSIZED UPLOAD REJECTION
# --------------------------------------------------

def test_oversized_upload_rejection(client):
    csrf = get_csrf(client)

    response = client.post(
        "/encrypt",
        data={
            "csrf_token": csrf,
            "password": "StrongPassword123",
            "confirm_password": "StrongPassword123",
            "file": (
                io.BytesIO(b"A" * (10 * 1024 * 1024 + 1)),
                "large.txt",
            ),
        },
        content_type="multipart/form-data",
    )

    assert response.status_code == 413


# --------------------------------------------------
# 12. PASSPHRASE VALIDATION
# --------------------------------------------------

def test_passphrase_validation(client):
    response = post_encrypt(
        client,
        b"password test",
        password="short",
        confirm="short",
    )

    assert response.status_code == 400


# --------------------------------------------------
# 13. EMPTY FILE ROUND TRIP
# --------------------------------------------------

def test_empty_file_round_trip():
    encrypted = encrypt_bytes(b"", "StrongPassword123")
    recovered = decrypt_bytes(encrypted, "StrongPassword123")

    assert recovered == b""


# --------------------------------------------------
# 14. FILENAME SANITIZATION AND PRIVATE STORAGE
# --------------------------------------------------

def test_filename_sanitization_and_private_storage(app):
    with app.app_context():
        row = record_operation(
            "encrypt",
            "../../unsafe.txt",
            10,
            "success",
            is_demo=False,
        )

        assert row.filename == "unsafe.txt"

        assert os.path.isdir(app.config["UPLOAD_FOLDER"])
        assert os.path.isdir(app.config["ENCRYPTED_FOLDER"])
        assert os.path.isdir(app.config["DECRYPTED_FOLDER"])


# --------------------------------------------------
# 15. REAL ACTIVITY HISTORY AND DEMO SEPARATION
# --------------------------------------------------

def test_real_activity_history_and_demo_separation(app):
    with app.app_context():
        record_operation(
            "encrypt",
            "real-file.txt",
            100,
            "success",
            is_demo=False,
        )

        record_operation(
            "encrypt",
            "demo-file.txt",
            100,
            "success",
            is_demo=True,
        )

        real_stats = operation_statistics(is_demo=False)
        demo_stats = operation_statistics(is_demo=True)

        assert real_stats["encrypted"] >= 1
        assert demo_stats["encrypted"] >= 1

        records = recent_operations()

        assert any(
            r.filename == "real-file.txt" and not r.is_demo
            for r in records
        )


# --------------------------------------------------
# 16. SECURITY HEADERS AND TRUSTED HOST VALIDATION
# --------------------------------------------------

def test_security_headers_and_trusted_host_validation(client):
    response = client.get("/")

    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "no-referrer"
    assert "Content-Security-Policy" in response.headers

    bad_host_response = client.get(
        "/",
        headers={"Host": "evil.example"},
    )

    assert bad_host_response.status_code in (400, 404)
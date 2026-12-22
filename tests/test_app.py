
import pytest

from app import create_app

from utils.file_utils import (
    allowed_file,
    safe_display_name,
    generate_storage_name
)


@pytest.fixture
def app(tmp_path):

    return create_app({
        "TESTING": True,
        "STORAGE_ROOT": tmp_path
    })


def test_homepage(app):

    client = app.test_client()

    response = client.get("/")

    assert response.status_code == 200
    assert b"File Encryption" in response.data


def test_health_endpoint(app):

    client = app.test_client()

    response = client.get("/health")

    assert response.status_code == 200
    assert response.get_json()["status"] == "running"


def test_storage_directories(app):
    import os

    assert os.path.isdir(app.config["UPLOAD_FOLDER"])
    assert os.path.isdir(app.config["ENCRYPTED_FOLDER"])
    assert os.path.isdir(app.config["DECRYPTED_FOLDER"])


def test_file_extension(app):

    extensions = app.config["ALLOWED_EXTENSIONS"]

    assert allowed_file("example.pdf", extensions)
    assert not allowed_file("example.exe", extensions)


def test_safe_filename():

    result = safe_display_name("../../secret.txt")

    assert result == "secret.txt"


def test_unique_storage_names():

    first = generate_storage_name()
    second = generate_storage_name()

    assert first != second


def test_private_storage_not_public(app):

    root = app.config["STORAGE_ROOT"]

    (root / "secret.txt").write_text("test data")

    client = app.test_client()

    response = client.get("/instance/secret.txt")

    assert response.status_code == 404


def test_configuration(app):

    assert app.config["AES_KEY_SIZE"] == 32
    assert app.config["SALT_SIZE"] == 16
    assert app.config["NONCE_SIZE"] == 12
    assert app.config["DEBUG"] is False
def test_preview_post_blocked(client):

    for route in ("/encrypt", "/decrypt"):

        response = client.post(
            route,
            data={"password": "demo-only"}
        )

        assert response.status_code == 405
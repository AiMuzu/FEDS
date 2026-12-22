import pytest

from sqlalchemy.exc import IntegrityError

from app import create_app
from database import db
from database.models import Operation
from database.service import (
    record_operation,
    recent_operations,
    find_by_filename,
    operation_statistics,
)


@pytest.fixture
def app():
    app = create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": "sqlite://",
        "SQLALCHEMY_TRACK_MODIFICATIONS": False,
    })

    with app.app_context():
        db.create_all()
        yield app

        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    return app.test_client()


def test_record_valid_encrypt(app):
    with app.app_context():
        row = record_operation(
            "encrypt", "sample.txt", 1024,
            "success", is_demo=False
        )

        assert row.operation == "encrypt"
        assert row.filename == "sample.txt"
        assert row.file_size == 1024


def test_record_valid_decrypt(app):
    with app.app_context():
        row = record_operation(
            "decrypt", "sample.txt", 512,
            "success", is_demo=False
        )

        assert row.operation == "decrypt"


def test_invalid_operation(app):
    with app.app_context():
        with pytest.raises(ValueError):
            record_operation(
                "invalid", "sample.txt", 128,
                "success", is_demo=True
            )

        assert recent_operations() == []


def test_invalid_status(app):
    with app.app_context():
        with pytest.raises(ValueError):
            record_operation(
                "encrypt", "sample.txt", 128,
                "unknown", is_demo=True
            )


def test_negative_file_size(app):
    with app.app_context():
        with pytest.raises(ValueError):
            record_operation(
                "encrypt", "sample.txt", -100,
                "success", is_demo=True
            )


def test_non_integer_file_size(app):
    with app.app_context():
        with pytest.raises(ValueError):
            record_operation(
                "encrypt", "sample.txt", 12.5,
                "success", is_demo=True
            )


def test_invalid_demo_flag(app):
    with app.app_context():
        with pytest.raises(ValueError):
            record_operation(
                "encrypt", "sample.txt", 100,
                "success", is_demo="yes"
            )


def test_empty_filename(app):
    with app.app_context():
        with pytest.raises(ValueError):
            record_operation(
                "encrypt", "", 100,
                "success", is_demo=True
            )


def test_filename_path_sanitization(app):
    with app.app_context():
        row = record_operation(
            "encrypt",
            "../../sample.txt",
            100,
            "success",
            is_demo=False
        )

        assert row.filename == "sample.txt"


def test_recent_operations_limit(app):
    with app.app_context():
        for i in range(3):
            record_operation(
                "encrypt",
                f"file_{i}.txt",
                100,
                "success",
                is_demo=False
            )

        assert len(recent_operations(limit=2)) == 2


def test_find_by_filename(app):
    with app.app_context():
        record_operation(
            "encrypt", "sample.txt", 100,
            "success", is_demo=False
        )

        results = find_by_filename("sample.txt")

        assert len(results) == 1
        assert results[0].filename == "sample.txt"


def test_operation_statistics(app):
    with app.app_context():
        record_operation(
            "encrypt", "real.txt", 100,
            "success", is_demo=False
        )

        record_operation(
            "decrypt", "demo.txt", 200,
            "success", is_demo=True
        )

        real_stats = operation_statistics(is_demo=False)
        demo_stats = operation_statistics(is_demo=True)

        assert real_stats["encrypted"] == 1
        assert real_stats["decrypted"] == 0

        assert demo_stats["encrypted"] == 0
        assert demo_stats["decrypted"] == 1


def test_database_constraint_rejects_invalid_operation(app):
    with app.app_context():
        invalid_row = Operation(
            operation="invalid",
            filename="sample.txt",
            file_size=100,
            status="success",
            is_demo=True
        )

        db.session.add(invalid_row)

        with pytest.raises(IntegrityError):
            db.session.commit()

        db.session.rollback()


        # Existing code
def test_existing_function(app):
    # Existing test code
    pass


# New test - add below existing code
def test_parameterized_query(app):

    with app.app_context():

        record_operation(
            "encrypt",
            "sample.txt",
            128,
            "success",
            is_demo=True
        )

        assert len(
            find_by_filename("sample.txt")
        ) == 1

        assert find_by_filename(
            "' OR '1'='1"
        ) == []

        assert len(recent_operations()) == 1


# New test - paste below
def test_private_database(app):

    client = app.test_client()

    response = client.get(
        "/instance/operations.db"
    )

    assert response.status_code == 404

from pathlib import Path


class Config:

    APP_NAME = "File Encryption and Decryption Tool"
    APP_VERSION = "1.0.0"

    BASE_DIR = Path(__file__).resolve().parent

    STORAGE_ROOT = BASE_DIR / "instance"

    MAX_FILE_SIZE = 10 * 1024 * 1024

    MAX_CONTENT_LENGTH = 11 * 1024 * 1024

    ALLOWED_EXTENSIONS = {
        "txt", "pdf", "png", "jpg",
        "jpeg", "docx", "xlsx", "enc"
    }

    AES_KEY_SIZE = 32
    SALT_SIZE = 16
    NONCE_SIZE = 12

    PBKDF2_ITERATIONS = 600_000

    DEBUG = False
    TESTING = False

    SQLALCHEMY_TRACK_MODIFICATIONS = False

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"

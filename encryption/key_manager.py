
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


KEY_SIZE = 32
SALT_SIZE = 16
ITERATIONS = 600_000


def generate_salt():

    return os.urandom(SALT_SIZE)


def derive_key(password, salt):

    if not isinstance(password, str) or not password:
        raise ValueError("Password cannot be empty.")

    if len(salt) != SALT_SIZE:
        raise ValueError("Invalid salt length.")

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=ITERATIONS,
    )

    return kdf.derive(password.encode("utf-8"))

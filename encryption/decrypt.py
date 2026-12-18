
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from encryption.encrypt import (
    HEADER,
    MAGIC,
    VERSION,
    TAG_SIZE,
    MAX_FILE_SIZE
)

from encryption.key_manager import (
    derive_key,
    ITERATIONS
)


OVERHEAD = HEADER.size + TAG_SIZE

MAX_ENCRYPTED_SIZE = MAX_FILE_SIZE + OVERHEAD


class DecryptionError(ValueError):
    pass


def parse_header(blob):

    # Validate encrypted file size
    if not OVERHEAD <= len(blob) <= MAX_ENCRYPTED_SIZE:
        raise DecryptionError(
            "Invalid encrypted file size."
        )

    # Extract binary header
    header = blob[:HEADER.size]

    magic, version, rounds, salt, nonce = (
        HEADER.unpack(header)
    )

    # Validate file format
    if magic != MAGIC:
        raise DecryptionError(
            "Unrecognized encrypted file format."
        )

    # Validate format version
    if version != VERSION:
        raise DecryptionError(
            "Unsupported file version."
        )

    # Reject unsupported KDF parameters
    if rounds != ITERATIONS:
        raise DecryptionError(
            "Unsupported PBKDF2 parameters."
        )

    # Extract ciphertext and authentication tag
    payload = blob[HEADER.size:]

    return header, salt, nonce, payload


def decrypt_bytes(blob, password):

    # Parse and validate encrypted data
    header, salt, nonce, payload = parse_header(blob)

    # Reconstruct original AES-256 key
    key = derive_key(password, salt)

    try:

        # Authenticate and decrypt
        return AESGCM(key).decrypt(
            nonce,
            payload,
            header
        )

    except InvalidTag:

        raise DecryptionError(
            "Incorrect password or damaged encrypted file."
        ) from None


def decrypt_file(source, destination, password):

    source = Path(source)
    destination = Path(destination)

    if not source.is_file() or source.suffix.lower() != ".enc":
        raise DecryptionError(
            "Select an existing .enc file."
        )

    # Read only a bounded amount of data
    with source.open("rb") as f:
        blob = f.read(MAX_ENCRYPTED_SIZE + 1)

    # Authenticate before creating output
    plaintext = decrypt_bytes(blob, password)

    # Create output exclusively
    # Existing files cannot be overwritten
    fd = os.open(
        destination,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600
    )

    try:

        with os.fdopen(fd, "wb") as f:
            f.write(plaintext)

    except OSError:

        # Remove incomplete output after a write error
        destination.unlink(missing_ok=True)
        raise

    return destination

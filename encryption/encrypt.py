
import os
import struct

from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from config import Config

from encryption.key_manager import (
    derive_key,
    generate_salt,
    ITERATIONS
)


MAGIC = b"FEDNC"
VERSION = 1

NONCE_SIZE = 12
TAG_SIZE = 16

HEADER = struct.Struct(">5sBI16s12s")

MAX_FILE_SIZE = Config.MAX_FILE_SIZE


def encrypt_bytes(data, password):

    if len(data) > MAX_FILE_SIZE:
        raise ValueError("File exceeds the size limit.")

    # Generate fresh cryptographic parameters
    salt = generate_salt()
    nonce = os.urandom(NONCE_SIZE)

    # Derive the AES-256 key
    key = derive_key(password, salt)

    # Build the versioned file header
    header = HEADER.pack(
        MAGIC,
        VERSION,
        ITERATIONS,
        salt,
        nonce
    )

    # Encrypt and authenticate the data
    ciphertext = AESGCM(key).encrypt(
        nonce,
        data,
        header
    )

    # Return header, ciphertext and GCM tag
    return header + ciphertext


def encrypt_file(source, destination, password):

    source = Path(source)
    destination = Path(destination)

    if not source.is_file():
        raise ValueError("Select an existing regular file.")

    if destination.suffix.lower() != ".enc":
        raise ValueError("Output must use the .enc extension.")

    # Read a bounded amount of data
    with source.open("rb") as file:
        data = file.read(MAX_FILE_SIZE + 1)

    # Encrypt file contents
    encrypted = encrypt_bytes(data, password)

    # Exclusive creation prevents overwriting
    with destination.open("xb") as file:
        file.write(encrypted)

    return destination

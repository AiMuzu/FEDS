
import pytest

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from encryption import encrypt as enc

from encryption.key_manager import (
    derive_key,
    generate_salt
)


PASSWORD = "demo-only-passphrase"
DATA = b"Confidential test data"


# Test helper: separate encrypted file components
def split(blob):

    header = blob[:enc.HEADER.size]

    magic, version, rounds, salt, nonce = (
        enc.HEADER.unpack(header)
    )

    return (
        header, magic, version, rounds,
        salt, nonce, blob[len(header):]
    )


# Test helper: verify encrypted data
def restore(blob, password=PASSWORD):

    header, _, _, _, salt, nonce, payload = split(blob)

    key = derive_key(password, salt)

    return AESGCM(key).decrypt(
        nonce,
        payload,
        header
    )


# Test 01: Key derivation
def test_key_derivation():

    salt = generate_salt()
    key = derive_key(PASSWORD, salt)

    assert len(key) == 32
    assert key == derive_key(PASSWORD, salt)


# Test 02: Different salts
def test_different_salts():

    a = generate_salt()
    b = generate_salt()

    assert a != b
    assert derive_key(PASSWORD, a) != derive_key(PASSWORD, b)


# Test 03: File format and round trip
def test_format_and_round_trip():

    blob = enc.encrypt_bytes(DATA, PASSWORD)

    _, magic, version, rounds, salt, nonce, payload = split(blob)

    assert (magic, version, rounds) == (
        b"FEDNC", 1, 600_000
    )

    assert len(salt) == 16
    assert len(nonce) == 12
    assert len(blob) == len(DATA) + enc.HEADER.size + enc.TAG_SIZE
    assert len(payload) == len(DATA) + 16

    assert restore(blob) == DATA


# Test 04: Empty file content
def test_empty_file_content():

    blob = enc.encrypt_bytes(b"", PASSWORD)

    assert restore(blob) == b""


# Test 05: Randomized encryption
def test_randomized_encryption():

    first = enc.encrypt_bytes(DATA, PASSWORD)
    second = enc.encrypt_bytes(DATA, PASSWORD)

    assert first != second
    assert split(first)[4] != split(second)[4]
    assert split(first)[5] != split(second)[5]


# Test 06: Incorrect password
def test_wrong_password():

    blob = enc.encrypt_bytes(DATA, PASSWORD)

    with pytest.raises(InvalidTag):
        restore(blob, "wrong-password")


# Test 07: Modified ciphertext
def test_modified_ciphertext():

    blob = bytearray(
        enc.encrypt_bytes(DATA, PASSWORD)
    )

    blob[enc.HEADER.size] ^= 1

    with pytest.raises(InvalidTag):
        restore(bytes(blob))


# Test 08: Modified header
def test_modified_header():

    blob = bytearray(
        enc.encrypt_bytes(DATA, PASSWORD)
    )

    blob[0] ^= 1

    with pytest.raises(InvalidTag):
        restore(bytes(blob))


# Test 09: Oversized file
def test_oversized_file(tmp_path, monkeypatch):

    monkeypatch.setattr(enc, "MAX_FILE_SIZE", 8)

    source = tmp_path / "sample.txt"
    source.write_bytes(b"123456789")

    output = tmp_path / "sample.enc"

    with pytest.raises(ValueError):
        enc.encrypt_file(source, output, PASSWORD)

    assert not output.exists()


# Test 10: Empty password
def test_empty_password():

    with pytest.raises(ValueError):
        enc.encrypt_bytes(DATA, "")


# Test 11: Original file preservation
def test_original_preserved(tmp_path):

    source = tmp_path / "sample.txt"
    source.write_bytes(DATA)

    output = tmp_path / "sample.enc"

    assert enc.encrypt_file(
        source, output, PASSWORD
    ) == output

    assert source.read_bytes() == DATA
    assert restore(output.read_bytes()) == DATA


# Test 12: Prevent overwriting
def test_no_overwrite(tmp_path):

    source = tmp_path / "sample.txt"
    source.write_bytes(DATA)

    output = tmp_path / "sample.enc"
    output.write_bytes(b"existing data")

    with pytest.raises(FileExistsError):
        enc.encrypt_file(source, output, PASSWORD)

    assert output.read_bytes() == b"existing data"

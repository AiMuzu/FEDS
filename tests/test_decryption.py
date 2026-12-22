
import hashlib
import pytest

from encryption import decrypt as dec
from encryption.encrypt import encrypt_bytes


PASSWORD = "demo-only-passphrase"

DATA = b"Confidential test data"


@pytest.fixture
def blob():

    return encrypt_bytes(DATA, PASSWORD)


# Test 01: Text recovery
def test_text(blob):

    assert dec.decrypt_bytes(
        blob, PASSWORD
    ) == DATA


# Test 02: Binary data recovery
def test_binary():

    data = bytes(range(256))

    encrypted = encrypt_bytes(data, PASSWORD)

    assert dec.decrypt_bytes(
        encrypted, PASSWORD
    ) == data


# Test 03: Empty file recovery
def test_empty():

    encrypted = encrypt_bytes(b"", PASSWORD)

    assert dec.decrypt_bytes(
        encrypted, PASSWORD
    ) == b""


# Test 04: Incorrect password
def test_wrong_password(blob, tmp_path):

    source = tmp_path / "sample.enc"
    source.write_bytes(blob)

    output = tmp_path / "restored.txt"

    with pytest.raises(
        dec.DecryptionError,
        match="Incorrect password"
    ):

        dec.decrypt_file(
            source, output, "wrong"
        )

    assert not output.exists()


# Test 05: Modified ciphertext
def test_ciphertext(blob):

    modified = bytearray(blob)

    modified[dec.HEADER.size] ^= 1

    with pytest.raises(dec.DecryptionError):

        dec.decrypt_bytes(
            bytes(modified), PASSWORD
        )


# Test 06: Modified authentication tag
def test_tag(blob):

    modified = bytearray(blob)

    modified[-1] ^= 1

    with pytest.raises(dec.DecryptionError):

        dec.decrypt_bytes(
            bytes(modified), PASSWORD
        )


# Test 07: Modified salt and nonce
def test_authenticated_header(blob):

    for offset in (9, 25):

        modified = bytearray(blob)

        modified[offset] ^= 1

        with pytest.raises(dec.DecryptionError):

            dec.decrypt_bytes(
                bytes(modified), PASSWORD
            )


# Test 08: Invalid file format
def test_invalid_format(blob, monkeypatch):

    def unexpected(*args):

        pytest.fail(
            "KDF must not run for invalid format"
        )

    monkeypatch.setattr(
        dec, "derive_key", unexpected
    )

    # Modify magic, version and iteration count
    for offset in (0, 4, 5):

        modified = bytearray(blob)

        modified[offset] ^= 1

        with pytest.raises(dec.DecryptionError):

            dec.decrypt_bytes(
                bytes(modified), PASSWORD
            )


# Test 09: Truncated encrypted data
def test_truncated(blob):

    for damaged in (
        blob[:10],
        blob[:-1]
    ):

        with pytest.raises(dec.DecryptionError):

            dec.decrypt_bytes(
                damaged, PASSWORD
            )


# Test 10: Oversized encrypted data
def test_oversized(blob, monkeypatch):

    monkeypatch.setattr(
        dec,
        "MAX_ENCRYPTED_SIZE",
        len(blob) - 1
    )

    with pytest.raises(dec.DecryptionError):

        dec.decrypt_bytes(
            blob, PASSWORD
        )


# Test 11: Prevent overwriting
def test_no_overwrite(blob, tmp_path):

    source = tmp_path / "sample.enc"

    source.write_bytes(blob)

    output = tmp_path / "restored.txt"

    output.write_bytes(b"existing")

    with pytest.raises(FileExistsError):

        dec.decrypt_file(
            source, output, PASSWORD
        )

    assert output.read_bytes() == b"existing"


# Test 12: SHA-256 integrity and preservation
def test_file_integrity(blob, tmp_path):

    source = tmp_path / "sample.enc"

    source.write_bytes(blob)

    output = tmp_path / "restored.txt"

    assert dec.decrypt_file(
        source, output, PASSWORD
    ) == output

    assert (
        hashlib.sha256(output.read_bytes()).digest()
        ==
        hashlib.sha256(DATA).digest()
    )

    assert source.read_bytes() == blob

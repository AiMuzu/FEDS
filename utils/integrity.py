
import hashlib

from pathlib import Path


def calculate_sha256(file_path):

    file_path = Path(file_path)

    sha256 = hashlib.sha256()

    with file_path.open("rb") as file:

        for chunk in iter(
            lambda: file.read(65536),
            b""
        ):

            sha256.update(chunk)

    return sha256.hexdigest()


def verify_integrity(original, recovered):

    original_hash = calculate_sha256(original)

    recovered_hash = calculate_sha256(recovered)

    return original_hash == recovered_hash

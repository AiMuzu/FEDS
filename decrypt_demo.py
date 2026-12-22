
from pathlib import Path
from getpass import getpass

from encryption.decrypt import (
    decrypt_file,
    DecryptionError
)

from utils.integrity import calculate_sha256


BASE_DIR = Path(__file__).resolve().parent

source = (
    BASE_DIR / "instance/encrypted_files/sample.txt.enc"
)

destination = (
    BASE_DIR / "instance/decrypted_files/sample.txt"
)

original = (
    BASE_DIR / "instance/uploads/sample.txt"
)


def main():

    print("=" * 55)
    print("FILE ENCRYPTION AND DECRYPTION TOOL")
    print("AES-256-GCM Decryption Demo")
    print("=" * 55)

    print("Selected file:", source.name)

    password = getpass(
        "Enter decryption password: "
    )

    if not password:

        print("[ERROR] Password cannot be empty.")
        return

    try:

        output = decrypt_file(
            source,
            destination,
            password
        )

    except FileExistsError:

        print("[ERROR] Output file already exists.")
        return

    except (DecryptionError, ValueError, OSError) as error:

        print("[ERROR]", error)
        return

    print("\n[SUCCESS] File decrypted.")
    print("Algorithm: AES-256-GCM")
    print("Authentication: PASSED")
    print("Output:", output)
    print("Recovered size:", output.stat().st_size, "bytes")

    if original.is_file():

        try:

            original_hash = calculate_sha256(original)

            recovered_hash = calculate_sha256(output)

        except OSError as error:

            print("[WARNING] Hash verification failed:", error)
            return

        print("\n--- SHA-256 VERIFICATION ---")

        print("Original hash:", original_hash)

        print("Recovered hash:", recovered_hash)

        if original_hash == recovered_hash:

            print("[PASS] File integrity verified.")

        else:

            print("[FAIL] File hashes do not match.")

    else:

        print("[INFO] Original file unavailable for comparison.")

    print("\nEncrypted source file preserved.")


if __name__ == "__main__":
    main()
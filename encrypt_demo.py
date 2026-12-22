
from pathlib import Path
from getpass import getpass

from encryption.encrypt import encrypt_file


BASE_DIR = Path(__file__).resolve().parent

source = BASE_DIR / "instance/uploads/sample.txt"

destination = (
    BASE_DIR / "instance/encrypted_files/sample.txt.enc"
)


def main():

    print("=" * 50)
    print("FILE ENCRYPTION AND DECRYPTION TOOL")
    print("AES-256-GCM Encryption Demo")
    print("=" * 50)

    print("Selected file:", source.name)

    password = getpass("Enter encryption password: ")
    confirm = getpass("Confirm password: ")

    if not password:
        print("[ERROR] Password cannot be empty.")
        return

    if password != confirm:
        print("[ERROR] Passwords do not match.")
        return

    try:

        output = encrypt_file(
            source,
            destination,
            password
        )

        print("\n[SUCCESS] File encrypted.")
        print("Algorithm: AES-256-GCM")
        print("Key derivation: PBKDF2-HMAC-SHA256")
        print("Original size:", source.stat().st_size, "bytes")
        print("Encrypted size:", output.stat().st_size, "bytes")
        print("Output:", output)
        print("Original file preserved.")

    except FileExistsError:
        print("[ERROR] Output file already exists.")

    except (ValueError, OSError) as error:
        print("[ERROR]", error)


if __name__ == "__main__":
    main()

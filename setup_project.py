
from pathlib import Path
import shutil

BASE_DIR = Path(__file__).resolve().parent

directories = [
    "encryption",
    "database",
    "utils",
    "templates",
    "static/css",
    "static/js",
    "instance/uploads",
    "instance/encrypted_files",
    "instance/decrypted_files",
    "tests",
    "labs"
]

files = [
    "config.py",
    "README.md",
    ".gitignore",
    "encryption/__init__.py",
    "encryption/encrypt.py",
    "encryption/decrypt.py",
    "encryption/key_manager.py",
    "database/__init__.py",
    "database/models.py",
    "utils/__init__.py",
    "utils/file_utils.py",
    "templates/index.html",
    "templates/encrypt.html",
    "templates/decrypt.html",
    "templates/history.html",
    "static/css/style.css",
    "static/js/script.js",
    "tests/__init__.py",
    "tests/test_app.py",
    "tests/test_encryption.py",
    "tests/test_decryption.py"
]

for directory in directories:
    path = BASE_DIR / directory
    path.mkdir(parents=True, exist_ok=True)
    print(f"[OK] Directory: {directory}")

for filename in files:
    path = BASE_DIR / filename

    if not path.exists():
        path.touch()
        print(f"[CREATED] {filename}")
    else:
        print(f"[EXISTS] {filename}")

lab_files = [
    "encoding_demo.py",
    "hashing_demo.py",
    "random_demo.py",
    "key_derivation_demo.py",
    "aes_demo.py",
    "crypto_lab.py"
]

for filename in lab_files:
    source = BASE_DIR / filename
    destination = BASE_DIR / "labs" / filename

    if source.is_file() and not destination.exists():
        shutil.move(str(source), str(destination))
        print(f"[MOVED] {filename} -> labs/")

print("\nProject structure created successfully.")

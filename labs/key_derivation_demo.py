
import os
from getpass import getpass
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

def derive_key(password, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600_000
    )
    return kdf.derive(password.encode("utf-8"))

password = getpass("Enter a demo password: ")

if not password:
    raise ValueError("Password cannot be empty.")

salt1 = os.urandom(16)
salt2 = os.urandom(16)

key1 = derive_key(password, salt1)
key2 = derive_key(password, salt1)
key3 = derive_key(password, salt2)

print("Key length:", len(key1), "bytes")
print("Same password and salt:", key1 == key2)
print("Same password, different salt:", key1 == key3)

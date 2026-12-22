
import os
from getpass import getpass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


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

message = b"Confidential cybersecurity information"

salt = os.urandom(16)
nonce = os.urandom(12)

key = derive_key(password, salt)
aes = AESGCM(key)

ciphertext = aes.encrypt(nonce, message, None)

print("\nOriginal:", message.decode())
print("Encrypted:", ciphertext.hex())


# Test 1: Correct password
correct_key = derive_key(password, salt)
restored = AESGCM(correct_key).decrypt(
    nonce, ciphertext, None
)

print("\n[TEST 1] Correct password")
print("Decrypted:", restored.decode())
print("Result:", "PASS" if restored == message else "FAIL")


# Test 2: Incorrect password
wrong_key = derive_key(password + "wrong", salt)

print("\n[TEST 2] Incorrect password")

try:
    AESGCM(wrong_key).decrypt(nonce, ciphertext, None)
    print("Result: FAIL")
except InvalidTag:
    print("Result: PASS - Incorrect password rejected")


# Test 3: Modified ciphertext
modified = bytearray(ciphertext)
modified[0] ^= 1

print("\n[TEST 3] Modified ciphertext")

try:
    aes.decrypt(nonce, bytes(modified), None)
    print("Result: FAIL")
except InvalidTag:
    print("Result: PASS - Tampered data rejected")

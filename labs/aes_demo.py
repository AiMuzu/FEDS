
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

key = AESGCM.generate_key(bit_length=256)
aes = AESGCM(key)

nonce = os.urandom(12)
plaintext = b"Hello Cybersecurity"

ciphertext = aes.encrypt(
    nonce,
    plaintext,
    None
)

decrypted = aes.decrypt(
    nonce,
    ciphertext,
    None
)

print("Original:", plaintext.decode())
print("Encrypted:", ciphertext.hex())
print("Decrypted:", decrypted.decode())
print("Verification:", plaintext == decrypted)

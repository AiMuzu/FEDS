

import os

key = os.urandom(32)
salt = os.urandom(16)
nonce = os.urandom(12)

print("Key length:", len(key), "bytes")
print("Salt length:", len(salt), "bytes")
print("Nonce length:", len(nonce), "bytes")

print("Demo salt:", salt.hex())
print("Demo nonce:", nonce.hex())

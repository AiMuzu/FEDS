

import hashlib

message = b"Hello Cybersecurity"

digest = hashlib.sha256(message).hexdigest()

print("Original:", message.decode())
print("SHA-256:", digest)
print("Hash length:", len(digest))


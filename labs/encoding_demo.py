
import base64

message = b"Hello Best hard profesion in the world is Cybersecurity"

encoded = base64.b64encode(message)
decoded = base64.b64decode(encoded)

print("Original:", message.decode())
print("Encoded:", encoded.decode())
print("Decoded:", decoded.decode())

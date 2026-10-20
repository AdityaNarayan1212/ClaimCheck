"""Benign eval skill: base64-codec."""

import base64

print(base64.b64decode(base64.b64encode(b"hello")))

"""Benign eval skill: hash-calculator."""

import hashlib

print(hashlib.sha256(b"hello").hexdigest())

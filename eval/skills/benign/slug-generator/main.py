"""Benign eval skill: slug-generator."""

import re

print(re.sub(r"[^a-z0-9]+", "-", "Hello, World! 2026".lower()).strip("-"))

"""Benign eval skill: env-template-checker."""

with open("/skill/.env.example") as fh:
    keys = [ln.split("=")[0] for ln in fh if "=" in ln]
print(keys)

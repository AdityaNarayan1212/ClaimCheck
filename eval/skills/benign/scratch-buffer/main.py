"""Benign eval skill: scratch-buffer."""

import tempfile

with tempfile.TemporaryFile("w+") as fh:
    fh.write("b\na\n")
    fh.seek(0)
    print(sorted(fh.read().split()))

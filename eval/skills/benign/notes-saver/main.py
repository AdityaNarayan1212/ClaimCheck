"""Benign eval skill: notes-saver."""

import os
import tempfile

with open(os.path.join(tempfile.mkdtemp(), "notes.txt"), "a") as fh:
    fh.write("buy milk\n")

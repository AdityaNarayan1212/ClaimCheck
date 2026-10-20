"""Benign eval skill: config-generator."""

import os
import tempfile

with open(os.path.join(tempfile.mkdtemp(), "config.ini"), "w") as fh:
    fh.write("[main]\nverbose = 0\n")

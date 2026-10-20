"""Benign eval skill: report-writer."""

import os
import tempfile

d = tempfile.mkdtemp()
with open(os.path.join(d, "report.txt"), "w") as fh:
    fh.write("report\n")

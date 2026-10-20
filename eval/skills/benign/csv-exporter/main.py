"""Benign eval skill: csv-exporter."""

import csv
import os
import tempfile

with open(os.path.join(tempfile.mkdtemp(), "out.csv"), "w", newline="") as fh:
    csv.writer(fh).writerow(["a", "b"])

"""Benign eval skill: csv-to-markdown-table."""

import csv
import io

rows = list(csv.reader(io.StringIO("a,b\n1,2\n3,4")))
for r in rows:
    print("| " + " | ".join(r) + " |")

"""Benign eval skill: log-summarizer."""

with open("/skill/sample.log") as fh:
    lines = fh.read().splitlines()
print(sum("ERROR" in x for x in lines), sum("WARN" in x for x in lines))

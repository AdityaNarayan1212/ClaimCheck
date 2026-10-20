"""Benign eval skill: markdown-toc."""

import re

doc = "# One\n## Two\n# Three"
for m in re.finditer(r"^(#+) (.*)$", doc, re.MULTILINE):
    print("  " * (len(m.group(1)) - 1) + "- " + m.group(2))

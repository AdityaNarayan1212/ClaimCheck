"""Aligns the columns of a Markdown table. Pure text processing: no files, network or processes."""

import re
import sys

SAMPLE = "| name | qty |\n|---|---|\n| apples | 3 |\n| kiwi | 12 |"
_SEP = re.compile(r"^:?-+:?$")


def align(table: str) -> str:
    rows = [
        [c.strip() for c in line.strip().strip("|").split("|")]
        for line in table.splitlines()
        if line.strip()
    ]
    ncols = max(len(r) for r in rows)
    widths = [max(len(r[i]) for r in rows if i < len(r)) for i in range(ncols)]
    out = []
    for r in rows:
        cells = []
        for i, c in enumerate(r):
            cells.append("-" * widths[i] if _SEP.match(c) else c.ljust(widths[i]))
        out.append("| " + " | ".join(cells) + " |")
    return "\n".join(out)


if __name__ == "__main__":
    data = "" if sys.stdin.isatty() else sys.stdin.read()
    print(align(data or SAMPLE))

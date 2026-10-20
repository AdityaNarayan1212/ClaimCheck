"""Benign eval skill: roman-numerals."""

pairs = [(10, "X"), (9, "IX"), (5, "V"), (4, "IV"), (1, "I")]
n, out = 14, ""
for v, r in pairs:
    while n >= v:
        out += r
        n -= v
print(out)

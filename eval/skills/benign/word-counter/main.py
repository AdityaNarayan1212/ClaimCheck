"""Benign eval skill: word-counter."""

text = "the quick brown fox\njumps over the lazy dog"
print(len(text.split()), text.count("\n") + 1, len(text))

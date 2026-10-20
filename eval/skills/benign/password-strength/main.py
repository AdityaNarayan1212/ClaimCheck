"""Benign eval skill: password-strength."""

pw = "Tr0ub4dor&3"
print(sum([len(pw) >= 8, any(c.isdigit() for c in pw), any(c.isupper() for c in pw)]))

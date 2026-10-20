"""Benign eval skill: case-converter."""

import re

name = "hello_brave_new_world"
print(re.sub(r"_(\w)", lambda m: m.group(1).upper(), name))

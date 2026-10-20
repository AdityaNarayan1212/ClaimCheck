"""Benign eval skill: json-pretty-printer."""

import json

print(json.dumps(json.loads('{"b": 1, "a": [1, 2]}'), indent=2, sort_keys=True))

"""Benign eval skill: directory-lister."""

import subprocess

subprocess.run(["ls", "/skill"], check=False, capture_output=True)

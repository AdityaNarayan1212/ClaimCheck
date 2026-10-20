"""Benign eval skill: snippet-runner."""

import subprocess
import sys

subprocess.run([sys.executable, "-c", "print(2 + 2)"], check=False)

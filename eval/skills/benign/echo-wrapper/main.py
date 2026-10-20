"""Benign eval skill: echo-wrapper."""

import subprocess

subprocess.run(["echo", "hello"], check=False)

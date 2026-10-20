"""Run a skill's scripts inside a locked-down Docker container and capture a strace log.

The container has no network (--network none), limited memory/CPU/pids, the skill mounted
read-only, and decoy credential files baked into the image. The strace log lives in a
root-only directory the skill (running as an unprivileged user) cannot read or modify.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

DEFAULT_IMAGE = "claimcheck-sandbox"
TRACE_PATH = "/var/trace/trace.txt"
MAX_SCRIPTS = 10


class SandboxError(RuntimeError):
    pass


def discover_commands(skill_dir: Path) -> list[list[str]]:
    """Find runnable scripts in a skill directory and build container commands for them."""
    skill_dir = Path(skill_dir)
    cmds: list[list[str]] = []
    for pattern, interpreter in (("*.py", "python3"), ("*.sh", "sh")):
        for p in sorted(skill_dir.rglob(pattern)):
            rel = p.relative_to(skill_dir)
            if "__pycache__" in rel.parts or p.name.startswith("test_"):
                continue
            cmds.append([interpreter, f"/skill/{rel.as_posix()}"])
    return cmds[:MAX_SCRIPTS]


def _docker(*args: str, timeout: int | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", *args], check=False, capture_output=True, text=True, timeout=timeout
    )


def run_in_sandbox(
    skill_dir: Path,
    cmd: list[str],
    image: str = DEFAULT_IMAGE,
    timeout: int = 20,
) -> tuple[str, bool]:
    """Run cmd in the sandbox. Returns (strace_text, timed_out)."""
    if shutil.which("docker") is None:
        raise SandboxError(
            "docker not found on PATH. Install Docker, or use --trace to analyse a "
            "pre-recorded strace file."
        )
    create = _docker(
        "create",
        "--network",
        "none",
        "--cap-add",
        "SYS_PTRACE",
        "--memory",
        "256m",
        "--pids-limit",
        "128",
        "--cpus",
        "1",
        "--tmpfs",
        "/tmp:rw,size=16m,mode=1777",
        "--tmpfs",
        # mode=1777: the unprivileged `sandbox` user must be able to write here, otherwise
        # skills crash with EACCES before reaching the behaviour we want to observe.
        "/work:rw,size=16m,mode=1777",
        "-v",
        f"{Path(skill_dir).resolve()}:/skill:ro",
        image,
        *cmd,
        timeout=60,
    )
    if create.returncode != 0:
        raise SandboxError(
            f"docker create failed: {create.stderr.strip()} "
            f"(did you build the image? docker build -f Dockerfile.sandbox -t {image} .)"
        )
    cid = create.stdout.strip()
    try:
        timed_out = False
        try:
            _docker("start", "-a", cid, timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            _docker("kill", cid, timeout=15)
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "trace.txt"
            cp = _docker("cp", f"{cid}:{TRACE_PATH}", str(dest), timeout=30)
            if cp.returncode != 0 or not dest.exists():
                raise SandboxError(f"no trace produced: {cp.stderr.strip()}")
            return dest.read_text(errors="replace"), timed_out
    finally:
        _docker("rm", "-f", cid, timeout=30)

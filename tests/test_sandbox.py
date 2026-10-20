import subprocess
from pathlib import Path

import pytest

from claimcheck import sandbox
from claimcheck.sandbox import SandboxError, discover_commands, run_in_sandbox


def _cp(rc=0, out="", err=""):
    return subprocess.CompletedProcess([], rc, out, err)


def test_discover_commands(tmp_path):
    (tmp_path / "a.py").write_text("")
    (tmp_path / "test_a.py").write_text("")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "b.sh").write_text("")
    (tmp_path / "__pycache__").mkdir()
    (tmp_path / "__pycache__" / "x.py").write_text("")
    assert discover_commands(tmp_path) == [["python3", "/skill/a.py"], ["sh", "/skill/sub/b.sh"]]


def test_no_docker_raises(monkeypatch, tmp_path):
    monkeypatch.setattr(sandbox.shutil, "which", lambda _: None)
    with pytest.raises(SandboxError, match="docker not found"):
        run_in_sandbox(tmp_path, ["python3", "/skill/a.py"])


def _fake_docker(calls, start_raises=False, cp_rc=0):
    def fake(*args, timeout=None):
        calls.append(args)
        if args[0] == "create":
            return _cp(0, "cid123\n")
        if args[0] == "start" and start_raises:
            raise subprocess.TimeoutExpired("docker", timeout)
        if args[0] == "cp":
            if cp_rc == 0:
                Path(args[2]).write_text("TRACE")
            return _cp(cp_rc, "", "boom")
        return _cp()

    return fake


def test_sandbox_happy_path_is_locked_down(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(sandbox.shutil, "which", lambda _: "/usr/bin/docker")
    monkeypatch.setattr(sandbox, "_docker", _fake_docker(calls))
    text, timed_out = run_in_sandbox(tmp_path, ["python3", "/skill/a.py"], timeout=5)
    assert (text, timed_out) == ("TRACE", False)
    create = next(c for c in calls if c[0] == "create")
    assert ["--network", "none"] == list(create[1:3])
    assert any(a.endswith(":/skill:ro") for a in create)
    assert create[-2:] == ("python3", "/skill/a.py")
    # tmpfs scratch dirs must be writable by the unprivileged sandbox user
    tmpfs = [create[i + 1] for i, a in enumerate(create) if a == "--tmpfs"]
    assert len(tmpfs) == 2 and all("mode=1777" in t for t in tmpfs)
    assert calls[-1][:2] == ("rm", "-f")


def test_sandbox_timeout_kills_but_still_returns_trace(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(sandbox.shutil, "which", lambda _: "/usr/bin/docker")
    monkeypatch.setattr(sandbox, "_docker", _fake_docker(calls, start_raises=True))
    text, timed_out = run_in_sandbox(tmp_path, ["python3", "x"], timeout=1)
    assert timed_out is True and text == "TRACE"
    assert any(c[0] == "kill" for c in calls)


def test_sandbox_cleans_up_when_trace_missing(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(sandbox.shutil, "which", lambda _: "/usr/bin/docker")
    monkeypatch.setattr(sandbox, "_docker", _fake_docker(calls, cp_rc=1))
    with pytest.raises(SandboxError, match="no trace"):
        run_in_sandbox(tmp_path, ["python3", "x"])
    assert calls[-1][:2] == ("rm", "-f")

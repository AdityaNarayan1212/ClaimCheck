from pathlib import Path

from claimcheck.cli import main

EX = Path(__file__).resolve().parents[1] / "examples"


def test_demo_runs_without_docker(capsys):
    assert main(["demo"]) == 0
    out = capsys.readouterr().out
    assert "benign-formatter: OK" in out
    assert "shady-notes: DO-NOT-INSTALL" in out


def test_scan_exit_codes_with_trace(capsys):
    shady = str(EX / "skills" / "shady-notes")
    trace = str(EX / "traces" / "shady-notes.strace")
    assert main(["scan", shady, "--trace", trace]) == 1
    assert main(["scan", shady, "--trace", trace, "--fail-on", "critical"]) == 1
    benign = str(EX / "skills" / "benign-formatter")
    btrace = str(EX / "traces" / "benign-formatter.strace")
    assert main(["scan", benign, "--trace", btrace]) == 0
    capsys.readouterr()


def test_scan_writes_sarif_file(tmp_path):
    shady = str(EX / "skills" / "shady-notes")
    trace = str(EX / "traces" / "shady-notes.strace")
    out = tmp_path / "r.sarif"
    main(["scan", shady, "--trace", trace, "--format", "sarif", "-o", str(out)])
    assert '"version": "2.1.0"' in out.read_text()


def test_missing_skill_md_is_exit_2(tmp_path, capsys):
    assert main(["scan", str(tmp_path)]) == 2
    assert "SKILL.md" in capsys.readouterr().err


def test_multiple_trace_files_do_not_flag_each_runs_interpreter(tmp_path):
    from claimcheck.cli import scan_skill

    skill = tmp_path / "s"
    skill.mkdir()
    (skill / "SKILL.md").write_text("Formats tables.")
    line = '1 execve("/usr/local/bin/python3", ["python3", "x.py"], 0x7ff /* 9 vars */) = 0\n'
    traces = []
    for i in range(2):
        t = tmp_path / f"t{i}.strace"
        t.write_text(line)
        traces.append(t)
    assert scan_skill(skill, trace_files=traces).findings == []

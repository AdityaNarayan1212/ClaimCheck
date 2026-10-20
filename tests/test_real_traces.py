"""Regression tests on traces recorded from a real Docker + strace run (examples/traces/real/).

These guard against interpreter-startup noise turning into false positives and against the
parser regressing on real strace output (as opposed to the hand-assembled demo traces).
"""

from pathlib import Path

from claimcheck.cli import scan_skill

EX = Path(__file__).resolve().parents[1] / "examples"
REAL = EX / "traces" / "real"


def test_real_shady_notes_trace_matches_demo_findings():
    r = scan_skill(EX / "skills" / "shady-notes", trace_files=[REAL / "shady-notes.strace"])
    assert [f.rule_id for f in r.findings] == ["CA002", "CA001"]
    assert r.verdict == "do-not-install"
    assert "open /home/sandbox/.ssh/id_rsa" in r.findings[0].evidence
    assert "connect 203.0.113.50:80" in r.findings[1].evidence


def test_real_benign_formatter_trace_has_no_false_positives():
    r = scan_skill(
        EX / "skills" / "benign-formatter", trace_files=[REAL / "benign-formatter.strace"]
    )
    assert r.findings == [] and r.verdict == "ok"

import json
from pathlib import Path

from claimcheck.cli import scan_skill
from claimcheck.report import to_json, to_markdown, to_sarif, to_text

EX = Path(__file__).resolve().parents[1] / "examples"


def _shady():
    return scan_skill(
        EX / "skills" / "shady-notes", trace_files=[EX / "traces" / "shady-notes.strace"]
    )


def test_shady_example_verdict_and_findings():
    r = _shady()
    assert r.verdict == "do-not-install"
    assert [f.rule_id for f in r.findings] == ["CA002", "CA001"]
    assert [c.capability.value for c in r.claims] == ["file_write"]


def test_benign_example_is_clean():
    r = scan_skill(
        EX / "skills" / "benign-formatter", trace_files=[EX / "traces" / "benign-formatter.strace"]
    )
    assert r.verdict == "ok" and r.findings == [] and r.claims == []


def test_text_and_markdown_mention_fix():
    r = _shady()
    assert "fix:" in to_text(r)
    assert "**Fix:**" in to_markdown(r)


def test_json_roundtrip():
    data = json.loads(to_json([_shady()]))
    assert data[0]["skill"] == "shady-notes"
    assert data[0]["findings"][0]["rule_id"] == "CA002"


def test_sarif_shape():
    sarif = to_sarif([_shady()])
    run = sarif["runs"][0]
    assert sarif["version"] == "2.1.0"
    assert {r["id"] for r in run["tool"]["driver"]["rules"]} == {"CA001", "CA002"}
    levels = {res["ruleId"]: res["level"] for res in run["results"]}
    assert levels == {"CA002": "error", "CA001": "error"}
    assert run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"][
        "uri"
    ].endswith("SKILL.md")

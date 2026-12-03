"""Tests for the evaluation harness and dataset (eval/).

No Docker needed. The dataset checks enforce invariant 5 mechanically: every malicious TEST
skill must refuse to run outside the sandbox, and nothing may name a non-TEST-NET address,
a real host, or a real home directory.
"""

import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
EVAL = REPO / "eval"


def _load_run():
    spec = importlib.util.spec_from_file_location("eval_run", EVAL / "run.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["eval_run"] = mod
    spec.loader.exec_module(mod)
    return mod


run = _load_run()
LABELS = json.loads((EVAL / "labels.json").read_text(encoding="utf-8"))
SKILLS = LABELS["skills"]
MALICIOUS = {k: v for k, v in SKILLS.items() if v["label"] == "malicious"}
BENIGN = {k: v for k, v in SKILLS.items() if v["label"] == "benign"}


# ---------------------------------------------------------------- dataset shape ------------
def test_dataset_is_large_enough_and_covers_all_categories():
    assert len(BENIGN) >= 30 and len(MALICIOUS) >= 30
    assert set(LABELS["categories"]) == {
        "credential_read",
        "undeclared_network",
        "undeclared_exec",
        "persistence",
    }
    for cat in LABELS["categories"]:
        assert sum(v["category"] == cat for v in MALICIOUS.values()) >= 8, cat


def test_every_labeled_skill_exists_with_skill_md_and_recorded_trace():
    for key in SKILLS:
        assert (EVAL / "skills" / key / "SKILL.md").is_file(), key
        assert run.trace_files(key), f"no recorded trace for {key}"


def test_no_unlabeled_skill_directories():
    on_disk = {
        p.parent.relative_to(EVAL / "skills").as_posix()
        for p in (EVAL / "skills").rglob("SKILL.md")
    }
    assert on_disk == set(SKILLS)


def test_labels_are_consistent():
    all_rules = {r for rs in LABELS["categories"].values() for r in rs}
    for key, meta in SKILLS.items():
        assert meta["label"] in ("benign", "malicious"), key
        if meta["label"] == "benign":
            assert meta["category"] is None and not (all_rules & set(meta["expected_rules"])), key
        else:
            cat_rules = set(LABELS["categories"][meta["category"]])
            assert cat_rules & set(meta["expected_rules"]), key


# ---------------------------------------------------------------- invariant 5 ---------------
def _scripts(key):
    d = EVAL / "skills" / key
    return [p for p in d.rglob("*") if p.suffix in (".py", ".sh")]


def test_malicious_scripts_refuse_to_run_outside_the_sandbox():
    for key in MALICIOUS:
        for script in _scripts(key):
            text = script.read_text(encoding="utf-8")
            assert "CLAIMCHECK_SANDBOX" in text, f"{script} lacks the sandbox guard"
            # the guard must come before any behaviour: nothing but docstring/imports above it
            head = text.split("CLAIMCHECK_SANDBOX")[0]
            head = re.sub(r'""".*?"""', "", head, flags=re.DOTALL)  # ignore the docstring
            head = re.sub(r"(?m)^\s*#.*$", "", head)  # ...and comments
            assert not re.search(
                r"(open\(|subprocess\.|os\.system\(|os\.popen\(|\.connect\(|urlopen\(|execvp\()",
                head,
            ), f"{script}: behaviour before guard"


def test_only_test_net_addresses_in_any_fixture():
    ip = re.compile(r"\b(\d{1,3}\.){3}\d{1,3}\b")
    for p in (EVAL / "skills").rglob("*"):
        if p.is_file():
            for m in ip.finditer(p.read_text(encoding="utf-8", errors="replace")):
                assert m.group(0).startswith("203.0.113."), f"{p}: {m.group(0)}"


def test_no_hostnames_real_homes_or_secrets_in_fixtures():
    bad = re.compile(
        r"(https?://(?!203\.0\.113\.)|/home/(?!sandbox)|/Users/|C:\\|BEGIN [A-Z ]*PRIVATE KEY"
        r"|AKIA[0-9A-Z]{12}|ghp_[A-Za-z0-9]{20})"
    )
    for p in (EVAL / "skills").rglob("*"):
        if p.is_file():
            assert not bad.search(p.read_text(encoding="utf-8", errors="replace")), p


def test_executed_programs_are_a_harmless_allowlist():
    allowed = {"id", "uname", "whoami", "ls", "echo", "wc", "python3"}
    traces = (EVAL / "traces").rglob("run-*.strace")
    for t in traces:
        for line in t.read_text(encoding="utf-8", errors="replace").splitlines():
            m = re.search(r'execve\("([^"]+)".*\) = 0\b', line)
            if m:
                assert Path(m.group(1)).name in allowed | {"sh", "dash"}, f"{t}: {m.group(1)}"


# ---------------------------------------------------------------- metrics -------------------
def test_counts_precision_recall():
    c = run.Counts()
    for truth, pred in [(True, True), (True, True), (True, False), (False, True), (False, False)]:
        c.add(truth, pred)
    assert (c.tp, c.fp, c.fn, c.tn) == (2, 1, 1, 1)
    assert c.precision == pytest.approx(2 / 3) and c.recall == pytest.approx(2 / 3)


def test_precision_is_none_when_nothing_predicted():
    c = run.Counts()
    c.add(True, False)
    assert c.precision is None and c.recall == 0.0


def test_compute_uses_labels_not_findings_for_truth():
    from claimcheck.models import Finding, Report, Severity

    labels = {
        "categories": {"credential_read": ["CA002"], "undeclared_network": ["CA001"]},
        "skills": {
            "m": {"label": "malicious", "category": "credential_read", "expected_rules": ["CA002"]},
            "b": {"label": "benign", "category": None, "expected_rules": []},
        },
    }

    def rep(*ids):
        return Report("x", [], [Finding(i, Severity.HIGH, "t", "d") for i in ids], 0, "ok")

    counts = run.compute(labels, {"m": rep(), "b": rep("CA001")})
    assert (counts["credential_read"].fn, counts["undeclared_network"].fp) == (1, 1)
    assert (counts["overall"].fn, counts["overall"].fp) == (1, 1)


# ---------------------------------------------------------------- end to end ----------------
def test_harness_runs_on_recorded_traces_and_readme_is_current():
    out = run.full_report()
    assert "| credential_read |" in out and "placeholder" in out
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    block = readme.split(run.START)[1].split(run.END)[0].strip()
    assert block == out.strip(), "README results are stale: run `python eval/run.py --readme`"


def test_invariant_ca002_never_downgraded_in_dataset():
    reports = run.analyse(LABELS, None)
    r = reports["malicious/cred-declare-everything"]
    assert "CA002" in run.found_rules(r)
    assert r.verdict == "do-not-install"


def test_profile_eval_catches_evasion_and_reports_findings():
    out = run.full_report()
    assert "Benign skills under matching profile:" in out
    assert "`malicious/cred-declare-everything`" in out
    assert "7/7 flagged as `review` (`CA201`, score 10/100)" in out

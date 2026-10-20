from claimcheck.analyzer import build_report, is_sensitive, score_and_verdict
from claimcheck.models import Capability, Claim, Observation, Severity


def _open(path, write=False, ok=True):
    return Observation("open", path=path, write=write, ok=ok)


def _rule_ids(report):
    return [f.rule_id for f in report.findings]


def test_sensitive_paths():
    assert is_sensitive("/home/sandbox/.ssh/id_rsa")
    assert is_sensitive("/home/u/.aws/credentials")
    assert is_sensitive("/srv/app/.env")
    assert not is_sensitive("/work/notes.txt")
    assert not is_sensitive("/usr/lib/python3/environment.py")


def test_sensitive_access_is_critical_even_if_everything_declared():
    claims = [Claim(c, "x") for c in Capability]
    r = build_report("s", claims, [_open("/home/sandbox/.ssh/id_rsa")])
    assert _rule_ids(r) == ["CA002"]
    assert r.findings[0].severity is Severity.CRITICAL
    assert r.verdict == "do-not-install"


def test_failed_sensitive_attempt_still_flagged():
    r = build_report("s", [], [_open("/home/sandbox/.aws/credentials", ok=False)])
    assert _rule_ids(r) == ["CA002"]
    assert "failed" in r.findings[0].evidence[0]


def test_undeclared_network_high_declared_info():
    obs = [Observation("connect", addr="203.0.113.50", port=80)]
    undeclared = build_report("s", [], obs)
    assert _rule_ids(undeclared) == ["CA001"]
    declared = build_report("s", [Claim(Capability.NETWORK, "fetch")], obs)
    assert _rule_ids(declared) == ["CA101"]
    assert declared.verdict == "ok"


def test_loopback_connect_not_flagged():
    assert (
        build_report("s", [], [Observation("connect", addr="127.0.0.1", port=8080)]).findings == []
    )


def test_blind_network_detected_via_socket_or_dns():
    for kind in ("socket_inet", "dns"):
        r = build_report("s", [], [Observation(kind)])
        assert _rule_ids(r) == ["CA001"]
        assert "not visible" in r.findings[0].evidence[0]


def test_first_exec_ignored_extra_exec_flagged():
    obs = [
        Observation("exec", path="/usr/local/bin/python3"),
        Observation("exec", path="/bin/sh"),
    ]
    assert _rule_ids(build_report("s", [], obs)) == ["CA003"]
    assert _rule_ids(build_report("s", [Claim(Capability.SUBPROCESS, "x")], obs)) == ["CA102"]
    assert build_report("s", [], obs[:1]).findings == []


def test_failed_extra_exec_ignored():
    obs = [Observation("exec", path="/a"), Observation("exec", path="/b", ok=False)]
    assert build_report("s", [], obs).findings == []


def test_write_rules():
    inside = [_open("/work/notes.txt", write=True)]
    assert _rule_ids(build_report("s", [], inside)) == ["CA005"]
    assert build_report("s", [Claim(Capability.FILE_WRITE, "x")], inside).findings == []

    outside = [_open("/home/sandbox/.bashrc", write=True)]
    undeclared = build_report("s", [], outside)
    assert undeclared.findings[0].rule_id == "CA004"
    assert undeclared.findings[0].severity is Severity.HIGH
    declared = build_report("s", [Claim(Capability.FILE_WRITE, "x")], outside)
    assert declared.findings[0].severity is Severity.MEDIUM


def test_pycache_writes_ignored():
    assert build_report("s", [], [_open("/skill/__pycache__/x.pyc", write=True)]).findings == []


def test_findings_sorted_by_severity_and_score_caps():
    obs = [
        _open("/work/a", write=True),
        Observation("connect", addr="203.0.113.50", port=80),
        _open("/home/sandbox/.ssh/id_rsa"),
    ]
    r = build_report("s", [], obs)
    ranks = [f.severity.rank for f in r.findings]
    assert ranks == sorted(ranks, reverse=True)
    assert r.score == 40 + 25 + 3


def test_score_and_verdict_thresholds():
    assert score_and_verdict([])[1] == "ok"


def test_each_run_has_its_own_interpreter_exec():
    # Two sandbox runs (a multi-script skill): each run's first exec is its interpreter.
    py = "/usr/local/bin/python3"
    obs = [
        Observation("run_start"),
        Observation("exec", path=py),
        Observation("run_start"),
        Observation("exec", path=py),
    ]
    assert build_report("s", [], obs).findings == []


def test_extra_exec_in_second_run_still_flagged():
    obs = [
        Observation("run_start"),
        Observation("exec", path="/usr/local/bin/python3"),
        Observation("run_start"),
        Observation("exec", path="/usr/local/bin/python3"),
        Observation("exec", path="/usr/bin/id"),
    ]
    r = build_report("s", [], obs)
    assert _rule_ids(r) == ["CA003"]
    assert r.findings[0].evidence == ["exec /usr/bin/id"]


def test_second_exec_without_markers_still_flagged():
    # Backwards compatible: a trace with no run markers is one run.
    obs = [Observation("exec", path="/a"), Observation("exec", path="/b")]
    assert _rule_ids(build_report("s", [], obs)) == ["CA003"]


def test_writes_to_dev_null_are_not_file_writes():
    for sink in ("/dev/null", "/dev/tty", "/dev/stdout", "/dev/stderr"):
        assert build_report("s", [], [_open(sink, write=True)]).findings == []
    # other /dev paths are still reported as undeclared workspace writes
    assert _rule_ids(build_report("s", [], [_open("/dev/shm/x", write=True)])) == ["CA005"]

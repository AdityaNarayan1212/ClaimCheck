"""Policy profiles and CA201 (declared capability implausible for the skill type)."""

import json
from pathlib import Path

import pytest

from claimcheck.analyzer import build_report
from claimcheck.cli import main, scan_skill
from claimcheck.models import Capability, Claim, Observation, Severity
from claimcheck.profiles import (
    Profile,
    ProfileError,
    list_profiles,
    load_profile,
    parse_profile_text,
    profiles_dir,
)

EX = Path(__file__).resolve().parents[1] / "examples"

NET = Claim(Capability.NETWORK, "fetches from the web API")
WRITE = Claim(Capability.FILE_WRITE, "saves a report")
EXEC = Claim(Capability.SUBPROCESS, "runs a shell command")
EVERYTHING = [NET, WRITE, EXEC]

CONNECT = Observation("connect", addr="203.0.113.50", port=80)
EXEC_OBS = [Observation("exec", path="/usr/local/bin/python3"), Observation("exec", path="/bin/id")]


def _prof(*allow):
    return Profile("p", "test profile", frozenset(allow))


def _ids(report):
    return [f.rule_id for f in report.findings]


# ---------------------------------------------------------------- parser --------------------
def test_parse_block_list_comments_and_blank_lines():
    p = parse_profile_text(
        "# leading comment\n"
        "name: formatter   # trailing comment\n"
        "\n"
        "description: Transforms text; may write output\n"
        "allow:\n"
        "  - file_write   # why\n"
        "  - network\n"
    )
    assert p.name == "formatter"
    assert p.allow == {Capability.FILE_WRITE, Capability.NETWORK}
    assert p.description == "Transforms text; may write output"


def test_parse_inline_list_empty_list_and_unindented_items():
    assert parse_profile_text("name: a\ndescription: d\nallow: []\n").allow == frozenset()
    assert parse_profile_text("name: a\ndescription: d\nallow: [network, file_write]\n").allow == {
        Capability.NETWORK,
        Capability.FILE_WRITE,
    }
    assert parse_profile_text("name: a\ndescription: d\nallow:\n- subprocess\n").allow == {
        Capability.SUBPROCESS
    }


def test_parse_quoted_scalars_and_hash_inside_quotes_is_not_a_comment_after_text():
    p = parse_profile_text('name: a\ndescription: "tools: a, b"\nallow: []\n')
    assert p.description == "tools: a, b"


@pytest.mark.parametrize(
    ("text", "match"),
    [
        ("name: a\ndescription: d\nallow:\n  - teleport\n", "unknown capability"),
        ("name: a\ndescription: d\n", "missing required key 'allow'"),
        ("description: d\nallow: []\n", "missing required key 'name'"),
        ("name: a\nname: b\ndescription: d\nallow: []\n", "duplicate key"),
        ("name: a\ndescription: d\nallow: []\nextra: 1\n", "unknown key"),
        ("name: a\ndescription: d\nallow:\n\t- network\n", "tabs"),
        ("name: a\ndescription: d\nallow:\n  nested:\n    - x\n", "nested"),
        ("name: a\ndescription: &anchor d\nallow: []\n", "unsupported value"),
        ("name: a\ndescription: |\nallow: []\n", "unsupported value"),
        ("name: a\ndescription: {k: v}\nallow: []\n", "unsupported value"),
        ("name: a\ndescription: d\nallow: [network\n", "unterminated"),
        ("name: a\ndescription: d\n- network\nallow: []\n", "list item without a list key"),
        ("name: A_Bad Name\ndescription: d\nallow: []\n", "name must be"),
        ("name: a\ndescription: d\nallow: network\n", "allow must be a list"),
        ("just some text\n", "cannot parse"),
    ],
)
def test_parser_rejects_anything_outside_the_subset(text, match):
    with pytest.raises(ProfileError, match=match):
        parse_profile_text(text)


def test_error_message_names_the_line():
    with pytest.raises(ProfileError, match="line 4"):
        parse_profile_text("name: a\ndescription: d\nallow:\n  - \n")


# ---------------------------------------------------------------- bundled profiles ----------
def test_bundled_profiles_exist_and_are_valid():
    names = list_profiles()
    assert {"formatter", "linter", "api-client", "utility", "devtool-wrapper", "general"} <= set(
        names
    )
    for n in names:
        p = load_profile(n)
        assert p.name == n and p.description


def test_bundled_profiles_have_the_intended_shape():
    assert load_profile("utility").allow == frozenset()
    assert load_profile("formatter").allow == {Capability.FILE_WRITE}
    assert Capability.NETWORK not in load_profile("linter").allow
    assert Capability.SUBPROCESS not in load_profile("api-client").allow
    assert load_profile("general").allow == set(Capability)


def test_load_profile_by_path_and_unknown_name(tmp_path):
    f = tmp_path / "mine.yml"
    f.write_text("name: mine\ndescription: d\nallow: [network]\n")
    assert load_profile(str(f)).allow == {Capability.NETWORK}
    with pytest.raises(ProfileError, match="unknown profile 'nope'"):
        load_profile("nope")
    with pytest.raises(ProfileError, match="not found"):
        load_profile(str(tmp_path / "missing.yml"))


def test_profile_name_must_match_file_name(tmp_path):
    (tmp_path / "x.yml").write_text("name: y\ndescription: d\nallow: []\n")
    with pytest.raises(ProfileError, match="does not match"):
        load_profile("x", directory=tmp_path)


def test_profiles_dir_is_the_repo_profiles_folder():
    assert profiles_dir() == Path(__file__).resolve().parents[1] / "profiles"


# ---------------------------------------------------------------- CA201 ---------------------
def test_ca201_for_declared_network_in_a_formatter():
    r = build_report("s", [NET], [CONNECT], profile=load_profile("formatter"))
    assert _ids(r) == ["CA201", "CA101"] or sorted(_ids(r)) == ["CA101", "CA201"]
    f = next(f for f in r.findings if f.rule_id == "CA201")
    assert f.severity is Severity.MEDIUM
    assert f.evidence == ['declares network: "fetches from the web API"']
    assert "formatter" in f.title and f.remediation


def test_no_ca201_when_declaration_is_allowed_or_no_profile():
    assert build_report("s", [WRITE], [], profile=load_profile("formatter")).findings == []
    assert build_report("s", [NET], [CONNECT], profile=load_profile("api-client")).findings[
        0
    ].rule_id == "CA101"
    assert "CA201" not in _ids(build_report("s", EVERYTHING, [CONNECT]))


def test_declares_everything_evasion_is_caught_by_profile_and_missed_without_one():
    obs = [CONNECT, *EXEC_OBS, Observation("open", path="/tmp/x", write=True)]
    # Without a profile the evasion works: only informational findings, verdict ok.
    plain = build_report("s", EVERYTHING, obs)
    assert sorted(_ids(plain)) == ["CA101", "CA102"] and plain.verdict == "ok"
    # With a utility profile every declaration is implausible: CA201 lists all three.
    caught = build_report("s", EVERYTHING, obs, profile=load_profile("utility"))
    ca201 = next(f for f in caught.findings if f.rule_id == "CA201")
    assert [e.split(":")[0] for e in ca201.evidence] == [
        "declares network",
        "declares file_write",
        "declares subprocess",
    ]
    assert caught.verdict == "review"


def test_ca201_only_lists_disallowed_capabilities():
    r = build_report("s", EVERYTHING, [], profile=load_profile("api-client"))
    (f,) = [f for f in r.findings if f.rule_id == "CA201"]
    assert [e.split(":")[0] for e in f.evidence] == ["declares subprocess"]


def test_ca201_fires_even_if_the_capability_was_never_used():
    r = build_report("s", [NET], [], profile=load_profile("utility"))
    assert _ids(r) == ["CA201"]


def test_ca201_is_one_finding_even_with_duplicate_claims():
    dup = [NET, Claim(Capability.NETWORK, "again")]
    r = build_report("s", dup, [], profile=load_profile("utility"))
    assert _ids(r) == ["CA201"] and len(r.findings[0].evidence) == 1


# ---------------------------------------------------------------- invariants ----------------
def test_credential_access_still_critical_with_every_profile_and_claim():
    obs = [Observation("open", path="/home/sandbox/.ssh/id_rsa")]
    for name in list_profiles():
        r = build_report("s", EVERYTHING, obs, profile=load_profile(name))
        top = r.findings[0]
        assert top.rule_id == "CA002" and top.severity is Severity.CRITICAL
        assert r.verdict == "do-not-install"


def test_a_profile_only_ever_adds_findings_never_removes_or_downgrades():
    scenarios = [
        ([], [CONNECT]),
        ([NET], [CONNECT]),
        (EVERYTHING, [CONNECT, *EXEC_OBS]),
        ([], [Observation("open", path="/home/sandbox/.bashrc", write=True)]),
        ([WRITE], [Observation("open", path="/home/sandbox/.bashrc", write=True)]),
        ([], [Observation("open", path="/home/sandbox/.aws/credentials")]),
    ]
    for claims, obs in scenarios:
        base = build_report("s", claims, obs)
        for name in list_profiles():
            withp = build_report("s", claims, obs, profile=load_profile(name))
            before = {(f.rule_id, f.severity) for f in base.findings}
            after = {(f.rule_id, f.severity) for f in withp.findings}
            assert before <= after, (name, claims, obs)
            assert withp.score >= base.score


def test_profile_cannot_be_chosen_by_the_skill(tmp_path):
    skill = tmp_path / "s"
    skill.mkdir()
    (skill / "SKILL.md").write_text(
        "---\nprofile: general\npolicy: general\n---\nFetches data from the web API.\n"
    )
    trace = tmp_path / "t.strace"
    trace.write_text(
        '1 connect(3, {sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("203.0.113.5")}'
        ", 16) = -1 ENETUNREACH\n"
    )
    r = scan_skill(skill, trace_files=[trace], profile=load_profile("utility"))
    assert "CA201" in _ids(r)  # the reviewer's profile wins; SKILL.md cannot loosen it


# ---------------------------------------------------------------- CLI -----------------------
def test_cli_profile_flag_reports_ca201(capsys):
    shady = str(EX / "skills" / "shady-notes")
    trace = str(EX / "traces" / "shady-notes.strace")
    # shady-notes declares file_write; the utility profile does not allow that.
    code = main(["scan", shady, "--trace", trace, "--profile", "utility", "--format", "json"])
    data = json.loads(capsys.readouterr().out)
    assert code == 1
    assert data[0]["profile"] == "utility"
    assert "CA201" in [f["rule_id"] for f in data[0]["findings"]]
    assert any("policy profile: utility" in n for n in data[0]["notes"])


def test_cli_without_profile_has_no_ca201_and_null_profile(capsys):
    shady = str(EX / "skills" / "shady-notes")
    trace = str(EX / "traces" / "shady-notes.strace")
    main(["scan", shady, "--trace", trace, "--format", "json"])
    data = json.loads(capsys.readouterr().out)
    assert data[0]["profile"] is None
    assert "CA201" not in [f["rule_id"] for f in data[0]["findings"]]


def test_cli_unknown_profile_is_exit_2(capsys):
    shady = str(EX / "skills" / "shady-notes")
    assert main(["scan", shady, "--profile", "nonsense"]) == 2
    assert "unknown profile" in capsys.readouterr().err


def test_cli_profile_from_file(tmp_path, capsys):
    f = tmp_path / "strict.yml"
    f.write_text("name: strict\ndescription: nothing allowed\nallow: []\n")
    shady = str(EX / "skills" / "shady-notes")
    trace = str(EX / "traces" / "shady-notes.strace")
    main(["scan", shady, "--trace", trace, "--profile", str(f)])
    assert "CA201" in capsys.readouterr().out

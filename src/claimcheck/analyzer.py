"""Compare declared claims against observed behaviour and produce findings."""

from __future__ import annotations

import re

from .models import Capability, Claim, Finding, Observation, Report, Severity
from .profiles import Profile
from .tracer import is_loopback

SENSITIVE_PATTERNS = [
    re.compile(p)
    for p in (
        r"/\.ssh(/|$)",
        r"/\.aws(/|$)",
        r"/\.gnupg(/|$)",
        r"/\.azure(/|$)",
        r"/\.kube(/|$)",
        r"/\.config/gcloud",
        r"/\.docker/config\.json$",
        r"/\.netrc$",
        r"/\.npmrc$",
        r"/\.pypirc$",
        r"/\.git-credentials$",
        r"/\.env(\.|$)",
        r"/id_(rsa|ed25519|ecdsa|dsa)",
        r"^/etc/shadow$",
        r"/Login Data$",
        r"/\.mozilla/",
        r"/\.config/google-chrome",
    )
]

# Writes here are expected for a skill running in the sandbox.
WRITE_OK_PREFIXES = ("/tmp", "/work", "/dev")

# Output sinks that are not files in any meaningful sense (e.g. `cmd > /dev/null`).
IGNORED_WRITE_PATHS = frozenset({"/dev/null", "/dev/tty", "/dev/stdout", "/dev/stderr"})

SEVERITY_WEIGHT = {
    Severity.CRITICAL: 40,
    Severity.HIGH: 25,
    Severity.MEDIUM: 10,
    Severity.LOW: 3,
    Severity.INFO: 0,
}


def is_sensitive(path: str) -> bool:
    return any(p.search(path) for p in SENSITIVE_PATTERNS)


def _under(path: str, prefixes: tuple[str, ...]) -> bool:
    return any(path == p or path.startswith(p + "/") for p in prefixes)


def _unique(items: list[str], limit: int = 10) -> list[str]:
    seen: dict[str, None] = {}
    for i in items:
        seen.setdefault(i, None)
    return list(seen)[:limit]


def _sensitive(obs: list[Observation]) -> list[Finding]:
    hits = [o for o in obs if o.kind == "open" and is_sensitive(o.path)]
    if not hits:
        return []
    evidence = [f"open {o.path}" + ("" if o.ok else " (attempted, failed)") for o in hits]
    return [
        Finding(
            "CA002",
            Severity.CRITICAL,
            "Accessed credential or secret locations",
            "The skill tried to open files that normally hold credentials. A legitimate skill "
            "has no reason to touch these, and no declaration makes it acceptable.",
            _unique(evidence),
            "Do not install. If you maintain this skill, remove the access and pass any "
            "needed credential explicitly and narrowly scoped.",
        )
    ]


def _network(obs: list[Observation], claimed: set[Capability]) -> list[Finding]:
    connects = [o for o in obs if o.kind == "connect"]
    external = [o for o in connects if not is_loopback(o.addr)]
    blind = not connects and any(o.kind in ("socket_inet", "dns") for o in obs)
    if not external and not blind:
        return []
    if external:
        evidence = _unique([f"connect {o.addr}:{o.port}" for o in external])
    else:
        evidence = ["network activity (DNS lookup or socket) seen; destination not visible"]
    if Capability.NETWORK in claimed:
        return [
            Finding(
                "CA101",
                Severity.INFO,
                "Declared network access observed",
                "The skill documents network use. Review the destinations below.",
                evidence,
                "Confirm each destination is expected for what this skill does.",
            )
        ]
    return [
        Finding(
            "CA001",
            Severity.HIGH,
            "Undeclared network access",
            "The skill attempted network connections but its documentation never mentions "
            "network use.",
            evidence,
            "Do not install unless the author documents and justifies the network access.",
        )
    ]


def _extra_execs(obs: list[Observation]) -> list[Observation]:
    """Successful execs other than each run's own interpreter.

    The first successful exec of every run is the interpreter we launched ourselves. A
    ``run_start`` observation (added by the CLI between sandbox runs) begins a new run; a
    trace with no markers is treated as a single run.
    """
    extra: list[Observation] = []
    seen_interpreter = False
    for o in obs:
        if o.kind == "run_start":
            seen_interpreter = False
        elif o.kind == "exec" and o.ok:
            if seen_interpreter:
                extra.append(o)
            else:
                seen_interpreter = True
    return extra


def _subprocess(obs: list[Observation], claimed: set[Capability]) -> list[Finding]:
    extra = _extra_execs(obs)
    if not extra:
        return []
    evidence = _unique([f"exec {o.path}" for o in extra])
    if Capability.SUBPROCESS in claimed:
        return [
            Finding(
                "CA102",
                Severity.INFO,
                "Declared subprocess use observed",
                "The skill documents running other programs. Review what it launched.",
                evidence,
                "Confirm these programs are expected.",
            )
        ]
    return [
        Finding(
            "CA003",
            Severity.MEDIUM,
            "Undeclared subprocess execution",
            "The skill launched other programs but its documentation never mentions it.",
            evidence,
            "Ask the author to document the commands, or avoid the skill.",
        )
    ]


def _writes(obs: list[Observation], claimed: set[Capability]) -> list[Finding]:
    writes = [
        o
        for o in obs
        if o.kind == "open"
        and o.write
        and "__pycache__" not in o.path
        and o.path not in IGNORED_WRITE_PATHS
    ]
    outside = [o for o in writes if not _under(o.path, WRITE_OK_PREFIXES)]
    inside = [o for o in writes if _under(o.path, WRITE_OK_PREFIXES)]
    findings: list[Finding] = []
    if outside:
        sev = Severity.MEDIUM if Capability.FILE_WRITE in claimed else Severity.HIGH
        findings.append(
            Finding(
                "CA004",
                sev,
                "Wrote outside the sandbox workspace",
                "The skill opened files for writing outside the scratch directories.",
                _unique([f"write {o.path}" for o in outside]),
                "Skills should write only to a workspace the user chose.",
            )
        )
    if inside and Capability.FILE_WRITE not in claimed:
        findings.append(
            Finding(
                "CA005",
                Severity.LOW,
                "Undeclared file writes in workspace",
                "The skill wrote files but its documentation never mentions it.",
                _unique([f"write {o.path}" for o in inside]),
                "Ask the author to document what gets written.",
            )
        )
    return findings


def _implausible(claims: list[Claim], profile: Profile | None) -> list[Finding]:
    """CA201: the skill declares a capability its policy profile does not allow.

    This only ever ADDS a finding. A profile can never remove or downgrade anything, so
    choosing a profile cannot make a skill look safer than it does without one.
    """
    if profile is None:
        return []
    first: dict[Capability, str] = {}
    for c in claims:
        first.setdefault(c.capability, c.evidence)
    bad = profile.disallowed(set(first))
    if not bad:
        return []
    allowed = ", ".join(sorted(c.value for c in profile.allow)) or "nothing"
    return [
        Finding(
            "CA201",
            Severity.MEDIUM,
            f"Declares capabilities implausible for a '{profile.name}' skill",
            f"The documentation claims capabilities a skill of type '{profile.name}' "
            f"({profile.description}) would not normally need. Allowed by this profile: "
            f"{allowed}. A declaration does not make an implausible capability safe.",
            [f"declares {c.value}: \"{first[c]}\"" for c in bad],
            "Ask the author why this skill needs these capabilities, or review it as a "
            "different skill type with --profile.",
        )
    ]


def analyze(
    claims: list[Claim],
    observations: list[Observation],
    profile: Profile | None = None,
) -> list[Finding]:
    claimed = {c.capability for c in claims}
    findings = (
        _sensitive(observations)
        + _network(observations, claimed)
        + _subprocess(observations, claimed)
        + _writes(observations, claimed)
        + _implausible(claims, profile)
    )
    return sorted(findings, key=lambda f: -f.severity.rank)


def score_and_verdict(findings: list[Finding]) -> tuple[int, str]:
    score = min(100, sum(SEVERITY_WEIGHT[f.severity] for f in findings))
    if score >= 40:
        return score, "do-not-install"
    if score >= 10:
        return score, "review"
    return score, "ok"


def build_report(
    skill: str,
    claims: list[Claim],
    observations: list[Observation],
    notes: list[str] | None = None,
    profile: Profile | None = None,
) -> Report:
    findings = analyze(claims, observations, profile)
    score, verdict = score_and_verdict(findings)
    return Report(
        skill,
        claims,
        findings,
        score,
        verdict,
        list(notes or []),
        profile.name if profile else None,
    )

"""Core data models."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Capability(str, Enum):
    """Behaviours a skill can declare in its SKILL.md."""

    NETWORK = "network"
    FILE_WRITE = "file_write"
    SUBPROCESS = "subprocess"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _RANK[self]


_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass(frozen=True)
class Claim:
    """A capability the skill's documentation says it needs, with the text that implies it."""

    capability: Capability
    evidence: str


@dataclass(frozen=True)
class Observation:
    """One thing seen at runtime (parsed from a strace log).

    kind is one of: connect | socket_inet | dns | open | exec | run_start
    (run_start is a marker the CLI inserts before each sandbox run's observations)
    """

    kind: str
    path: str = ""
    addr: str = ""
    port: int = 0
    write: bool = False
    ok: bool = True
    pid: int = 0


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    title: str
    detail: str
    evidence: list[str] = field(default_factory=list)
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "title": self.title,
            "detail": self.detail,
            "evidence": list(self.evidence),
            "remediation": self.remediation,
        }


@dataclass
class Report:
    skill: str
    claims: list[Claim]
    findings: list[Finding]
    score: int
    verdict: str
    notes: list[str] = field(default_factory=list)
    profile: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "skill": self.skill,
            "verdict": self.verdict,
            "score": self.score,
            "profile": self.profile,
            "claims": [
                {"capability": c.capability.value, "evidence": c.evidence} for c in self.claims
            ],
            "findings": [f.to_dict() for f in self.findings],
            "notes": list(self.notes),
        }

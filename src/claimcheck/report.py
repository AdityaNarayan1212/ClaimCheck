"""Render reports as text, Markdown, JSON or SARIF."""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .models import Report, Severity

_SARIF_LEVEL = {
    Severity.INFO: "note",
    Severity.LOW: "note",
    Severity.MEDIUM: "warning",
    Severity.HIGH: "error",
    Severity.CRITICAL: "error",
}


def to_text(r: Report) -> str:
    lines = [f"{r.skill}: {r.verdict.upper()} (risk {r.score}/100)"]
    claimed = ", ".join(c.capability.value for c in r.claims) or "nothing notable"
    lines.append(f"  declares: {claimed}")
    for note in r.notes:
        lines.append(f"  note: {note}")
    if not r.findings:
        lines.append("  no findings")
    for f in r.findings:
        lines.append(f"  [{f.severity.value.upper():8}] {f.rule_id} {f.title}")
        lines.append(f"             {f.detail}")
        for e in f.evidence:
            lines.append(f"             - {e}")
        if f.remediation:
            lines.append(f"             fix: {f.remediation}")
    return "\n".join(lines)


def to_markdown(r: Report) -> str:
    out = [f"## {r.skill}: `{r.verdict}` (risk {r.score}/100)", ""]
    claimed = ", ".join(f"`{c.capability.value}`" for c in r.claims) or "_nothing notable_"
    out.append(f"**Declares:** {claimed}")
    for note in r.notes:
        out.append(f"> {note}")
    out.append("")
    if not r.findings:
        out.append("No findings.")
    for f in r.findings:
        out.append(f"### {f.rule_id} · {f.severity.value} · {f.title}")
        out.append(f.detail)
        out.extend(f"- `{e}`" for e in f.evidence)
        if f.remediation:
            out.append(f"\n**Fix:** {f.remediation}")
        out.append("")
    return "\n".join(out)


def to_json(reports: list[Report]) -> str:
    return json.dumps([r.to_dict() for r in reports], indent=2)


def to_sarif(reports: list[Report]) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for r in reports:
        for f in r.findings:
            rules.setdefault(
                f.rule_id,
                {"id": f.rule_id, "name": f.title, "shortDescription": {"text": f.title}},
            )
            evidence = "; ".join(f.evidence)
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": _SARIF_LEVEL[f.severity],
                    "message": {"text": f"{f.detail} Evidence: {evidence}. Fix: {f.remediation}"},
                    "locations": [
                        {"physicalLocation": {"artifactLocation": {"uri": f"{r.skill}/SKILL.md"}}}
                    ],
                }
            )
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "claimcheck",
                        "version": __version__,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }

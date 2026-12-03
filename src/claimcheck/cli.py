"""Command line interface."""

from __future__ import annotations

import argparse
import json
import shlex
import sys
from pathlib import Path

from . import __version__
from . import report as rpt
from .analyzer import build_report
from .claims import extract_claims
from .models import Observation, Report, Severity
from .profiles import Profile, ProfileError, list_profiles, load_profile
from .sandbox import DEFAULT_IMAGE, SandboxError, discover_commands, run_in_sandbox
from .tracer import parse_strace


def load_observations(trace_files: list[Path]) -> list[Observation]:
    """Parse recorded strace files; each file is one sandbox run (marked with run_start)."""
    observations: list[Observation] = []
    for tf in trace_files:
        observations.append(Observation("run_start"))
        observations += parse_strace(Path(tf).read_text(encoding="utf-8", errors="replace"))
    return observations


def scan_skill(
    skill_dir: Path,
    *,
    profile: Profile | None = None,
    llm: str | None = None,
    ollama_url: str = "http://localhost:11434",
    trace_files: list[Path] | None = None,
    cmd: str | None = None,
    image: str = DEFAULT_IMAGE,
    timeout: int = 20,
) -> Report:
    skill_dir = Path(skill_dir)
    skill_md = skill_dir / "SKILL.md"
    if not skill_md.is_file():
        raise FileNotFoundError(f"{skill_md} not found")
    claims, notes = extract_claims(
        skill_md.read_text(encoding="utf-8", errors="replace"), llm, ollama_url
    )

    observations: list[Observation] = []
    if trace_files:
        observations = load_observations(trace_files)
        notes.append(f"used {len(trace_files)} pre-recorded trace file(s)")
    else:
        commands = [shlex.split(cmd)] if cmd else discover_commands(skill_dir)
        if not commands:
            notes.append("no runnable scripts found; only declared claims, nothing observed")
        for c in commands:
            text, timed_out = run_in_sandbox(skill_dir, c, image, timeout)
            observations.append(Observation("run_start"))
            observations += parse_strace(text)
            if timed_out:
                notes.append(f"`{' '.join(c)}` hit the {timeout}s timeout (trace may be partial)")
        if commands:
            notes.append(
                f"dynamic analysis only sees code paths exercised by {len(commands)} run(s)"
            )
    if profile:
        notes.append(f"policy profile: {profile.name} ({profile.description})")
    return build_report(skill_dir.name, claims, observations, notes, profile)


def _render(reports: list[Report], fmt: str) -> str:
    if fmt == "json":
        return rpt.to_json(reports)
    if fmt == "sarif":
        return json.dumps(rpt.to_sarif(reports), indent=2)
    if fmt == "markdown":
        return "\n\n".join(rpt.to_markdown(r) for r in reports)
    return "\n\n".join(rpt.to_text(r) for r in reports)


def _demo_dir() -> Path:
    return Path(__file__).resolve().parents[2] / "examples"


def cmd_demo(_args: argparse.Namespace) -> int:
    ex = _demo_dir()
    skills = sorted(p for p in (ex / "skills").glob("*") if (p / "SKILL.md").is_file())
    if not skills:
        print("demo needs a source checkout (examples/ not found)", file=sys.stderr)
        return 2
    print("Demo uses bundled strace logs, so it needs no Docker.\n")
    for s in skills:
        trace = ex / "traces" / f"{s.name}.strace"
        print(rpt.to_text(scan_skill(s, trace_files=[trace])))
        print()
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    try:
        profile = load_profile(args.profile) if args.profile else None
        reports = [
            scan_skill(
                Path(d),
                profile=profile,
                llm=args.llm,
                ollama_url=args.ollama_url,
                trace_files=[Path(t) for t in args.trace] or None,
                cmd=args.cmd,
                image=args.image,
                timeout=args.timeout,
            )
            for d in args.skills
        ]
    except (FileNotFoundError, SandboxError, ProfileError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    out = _render(reports, args.format)
    if args.output:
        Path(args.output).write_text(out, encoding="utf-8")
    else:
        print(out)
    threshold = Severity(args.fail_on).rank
    failed = any(f.severity.rank >= threshold for r in reports for f in r.findings)
    return 1 if failed else 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="claimcheck",
        description="Compare what an AI agent skill claims to do with what it actually does.",
    )
    p.add_argument("--version", action="version", version=f"claimcheck {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="analyse one or more skill directories")
    s.add_argument("skills", nargs="+", help="skill directories (each containing SKILL.md)")
    s.add_argument("--llm", metavar="MODEL", help="extract claims with a local Ollama model")
    s.add_argument("--ollama-url", default="http://localhost:11434")
    s.add_argument(
        "--trace",
        action="append",
        default=[],
        metavar="FILE",
        help="analyse a pre-recorded strace file instead of running Docker",
    )
    s.add_argument("--cmd", help="command to run in the sandbox, e.g. 'python3 /skill/run.py'")
    s.add_argument(
        "--profile",
        metavar="NAME_OR_FILE",
        help="policy profile for this skill type (bundled: "
        + ", ".join(list_profiles() or ["none found"])
        + "). Flags declared capabilities the type would not need (CA201). "
        "Chosen by you, never by the skill.",
    )
    s.add_argument("--image", default=DEFAULT_IMAGE)
    s.add_argument("--timeout", type=int, default=20)
    s.add_argument("--format", choices=["text", "json", "markdown", "sarif"], default="text")
    s.add_argument("-o", "--output")
    s.add_argument(
        "--fail-on",
        choices=[v.value for v in Severity],
        default="high",
        help="exit 1 if any finding is at least this severe (default: high)",
    )
    s.set_defaults(func=cmd_scan)

    d = sub.add_parser("demo", help="run the bundled examples (no Docker needed)")
    d.set_defaults(func=cmd_demo)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

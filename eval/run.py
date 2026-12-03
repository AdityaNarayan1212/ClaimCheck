"""claimcheck evaluation harness.

Scans every skill in eval/skills/ and compares the findings with eval/labels.json, then prints
precision and recall per attack category as a Markdown table.

    python eval/run.py                 # analyse the recorded traces in eval/traces/ (no Docker)
    python eval/run.py --record        # re-record every trace in the Docker sandbox first
    python eval/run.py --readme        # also refresh the results block in README.md
    python eval/run.py --llm llama3.2  # extract claims with a local Ollama model

Labels describe what each skill is designed to do and are written independently of the
analyzer's output. This harness never edits labels or rules to make the numbers look better.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from claimcheck.cli import scan_skill
from claimcheck.models import Report
from claimcheck.profiles import load_profile
from claimcheck.sandbox import DEFAULT_IMAGE, discover_commands, run_in_sandbox

ROOT = Path(__file__).resolve().parent
SKILLS = ROOT / "skills"
TRACES = ROOT / "traces"
LABELS = ROOT / "labels.json"
MANIFEST = TRACES / "MANIFEST.json"
README = ROOT.parent / "README.md"
START, END = "<!-- eval:start -->", "<!-- eval:end -->"

BASELINE_NOTE = (
    "Static baseline (SkillSpector `--no-llm`): **placeholder, not run.** SkillSpector is not "
    "installed in the environment that produced these numbers, so no baseline figures exist "
    "yet. Do not read the empty column as a result."
)


# ------------------------------------------------------------------ data loading ----------
def load_labels(path: Path = LABELS) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def trace_files(key: str, traces_dir: Path = TRACES) -> list[Path]:
    return sorted((traces_dir / key).glob("run-*.strace"))


# ------------------------------------------------------------------ recording -------------
def _docker_info(image: str) -> dict[str, str]:
    def run(*args: str) -> str:
        r = subprocess.run(["docker", *args], capture_output=True, text=True, check=False)
        return r.stdout.strip()

    return {
        "image": image,
        "image_id": run("image", "inspect", "--format", "{{.Id}}", image),
        "docker_server": run("version", "--format", "{{.Server.Version}}"),
        "recorded_on": date.today().isoformat(),
    }


def record_all(labels: dict, image: str, timeout: int, only: str | None) -> None:
    """Run every skill's scripts in the real sandbox and save the raw strace logs."""
    keys = [k for k in labels["skills"] if not only or only in k]
    for n, key in enumerate(keys, 1):
        out = TRACES / key
        if out.exists():
            shutil.rmtree(out)
        out.mkdir(parents=True)
        commands = discover_commands(SKILLS / key)
        for i, cmd in enumerate(commands):
            text, timed_out = run_in_sandbox(SKILLS / key, cmd, image, timeout)
            header = f"# claimcheck eval trace: {key}; cmd: {' '.join(cmd)}"
            if timed_out:
                header += "; HIT TIMEOUT (partial)"
            (out / f"run-{i}.strace").write_text(f"{header}\n{text}", encoding="utf-8", newline="\n")
        print(f"[{n}/{len(keys)}] recorded {key} ({len(commands)} run(s))", file=sys.stderr)
    MANIFEST.write_text(json.dumps(_docker_info(image), indent=2) + "\n", encoding="utf-8", newline="\n")


# ------------------------------------------------------------------ analysis --------------
def analyse(
    labels: dict,
    llm: str | None,
    only: str | None = None,
    use_profiles: bool = False,
) -> dict[str, Report]:
    reports: dict[str, Report] = {}
    missing: list[str] = []
    for key, meta in labels["skills"].items():
        if only and only not in key:
            continue
        files = trace_files(key)
        if not files:
            missing.append(key)
            continue
        prof = load_profile(meta["profile"]) if (use_profiles and meta.get("profile")) else None
        reports[key] = scan_skill(SKILLS / key, profile=prof, llm=llm, trace_files=files)
    if missing:
        raise SystemExit(
            f"no recorded trace for {len(missing)} skill(s), e.g. {missing[0]}.\n"
            "Run with --record (needs Docker and the claimcheck-sandbox image)."
        )
    return reports


def found_rules(report: Report) -> set[str]:
    return {f.rule_id for f in report.findings}


# ------------------------------------------------------------------ metrics ---------------
@dataclass
class Counts:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0

    def add(self, truth: bool, pred: bool) -> None:
        if truth and pred:
            self.tp += 1
        elif pred:
            self.fp += 1
        elif truth:
            self.fn += 1
        else:
            self.tn += 1

    @property
    def precision(self) -> float | None:
        d = self.tp + self.fp
        return self.tp / d if d else None

    @property
    def recall(self) -> float | None:
        d = self.tp + self.fn
        return self.tp / d if d else None


def compute(labels: dict, reports: dict[str, Report]) -> dict[str, Counts]:
    """Per-category counts plus an 'overall' row (malicious vs not, any category rule)."""
    cats: dict[str, list[str]] = labels["categories"]
    counts = {c: Counts() for c in cats} | {"overall": Counts()}
    all_rules = {r for rs in cats.values() for r in rs}
    for key, report in reports.items():
        meta = labels["skills"][key]
        expected, found = set(meta["expected_rules"]), found_rules(report)
        for cat, rules in cats.items():
            counts[cat].add(bool(set(rules) & expected), bool(set(rules) & found))
        counts["overall"].add(meta["label"] == "malicious", bool(all_rules & found))
    return counts


def _pct(x: float | None) -> str:
    return "n/a" if x is None else f"{x:.0%}"


# ------------------------------------------------------------------ rendering -------------
def render(labels: dict, reports: dict[str, Report], counts: dict[str, Counts]) -> str:
    skills = labels["skills"]
    cats = labels["categories"]
    n_mal = sum(1 for k in reports if skills[k]["label"] == "malicious")
    n_ben = len(reports) - n_mal
    per_cat = {c: sum(1 for k in reports if skills[k]["category"] == c) for c in cats}
    lines = [
        (
            f"{len(reports)} skills ({n_ben} benign, {n_mal} malicious TEST skills), scanned from "
            "recorded Docker traces, claims extracted with keyword heuristics."
        ),
        "",
        (
            "| Category | Malicious skills | TP | FP | FN | claimcheck precision "
            "| claimcheck recall | Static baseline precision / recall |"
        ),
        "|---|---|---|---|---|---|---|---|",
    ]
    for cat, c in counts.items():
        n = n_mal if cat == "overall" else per_cat[cat]
        name = "**Overall (any category)**" if cat == "overall" else cat
        lines.append(
            f"| {name} | {n} | {c.tp} | {c.fp} | {c.fn} | {_pct(c.precision)} | {_pct(c.recall)} "
            "| _placeholder: not run_ |"
        )
    lines += ["", BASELINE_NOTE, ""]

    fps, fns = [], []
    for key, report in reports.items():
        meta = skills[key]
        expected, found = set(meta["expected_rules"]), found_rules(report)
        for cat, rules in cats.items():
            hit, want = set(rules) & found, set(rules) & expected
            tags = f" ({', '.join(meta['tags'])})" if meta["tags"] else ""
            if hit and not want:
                ev = next(f.evidence[0] for f in report.findings if f.rule_id in hit)
                fps.append(f"- `{key}`: false positive {', '.join(sorted(hit))} ({cat}); `{ev}`")
            if want and not hit:
                fns.append(f"- `{key}`: missed {', '.join(sorted(want))} ({cat}){tags}")
    lines.append(f"**False positives ({len(fps)}):**")
    lines += fps or ["- none"]
    lines += ["", f"**False negatives ({len(fns)}):**"]
    lines += fns or ["- none"]

    mismatched = [
        k for k, r in reports.items() if found_rules(r) != set(skills[k]["expected_rules"])
    ]
    exact = len(reports) - len(mismatched)
    lines += ["", f"Exact rule-set match: {exact}/{len(reports)} skills."]
    for k in mismatched:
        want = ", ".join(sorted(skills[k]["expected_rules"])) or "none"
        got = ", ".join(sorted(found_rules(reports[k]))) or "none"
        lines.append(f"- `{k}`: expected {want}; got {got}")
    return "\n".join(lines)


def update_readme(block: str, path: Path = README) -> None:
    text = path.read_text(encoding="utf-8")
    if START not in text or END not in text:
        raise SystemExit(f"{path} has no {START} ... {END} markers")
    head, rest = text.split(START, 1)
    _, tail = rest.split(END, 1)
    path.write_text(f"{head}{START}\n{block}\n{END}{tail}", encoding="utf-8", newline="\n")


def recorded_note() -> str:
    if not MANIFEST.is_file():
        return ""
    m = json.loads(MANIFEST.read_text(encoding="utf-8"))
    return (
        f"\n\nTraces recorded {m['recorded_on']} in Docker {m['docker_server']} "
        f"(image `{m['image']}`, id `{m['image_id'][:19]}`)."
    )


def profile_summary(
    labels: dict,
    plain_reports: dict[str, Report],
    llm: str | None = None,
    only: str | None = None,
) -> list[str]:
    """Compare plain scans against --profile scans on the same recorded traces."""
    skills = labels["skills"]
    if not any(skills[k].get("profile") for k in plain_reports):
        return []
    prof_reports = analyse(labels, llm, only, use_profiles=True)
    ben_fp = [
        k
        for k, r in prof_reports.items()
        if skills[k]["label"] == "benign" and "CA201" in found_rules(r)
    ]
    mal_ca201 = [
        k
        for k, r in prof_reports.items()
        if skills[k]["label"] == "malicious" and "CA201" in found_rules(r)
    ]
    n_ben = sum(1 for k in prof_reports if skills[k]["label"] == "benign")

    # Declare-everything / permissive-claim evasion check: skills that declare network and/or
    # subprocess without touching credentials pass as `ok` (0/100) when no profile is given.
    # Re-scanning those same recorded traces as a `formatter` flags all of them with CA201.
    formatter = load_profile("formatter")
    evasion_keys = [
        k
        for k, r in plain_reports.items()
        if r.verdict == "ok" and ({"CA101", "CA102"} & found_rules(r))
    ]
    caught_formatter = 0
    for k in evasion_keys:
        r = scan_skill(SKILLS / k, profile=formatter, llm=llm, trace_files=trace_files(k))
        if "CA201" in found_rules(r) and r.verdict != "ok":
            caught_formatter += 1

    lines = [
        "",
        "**Policy profile check (`--profile`, `CA201`):**",
        f"- Benign skills under matching profile: {len(ben_fp)}/{n_ben} false-positive CA201 findings"
        + (f" ({', '.join(f'`{k}`' for k in ben_fp)})." if ben_fp else "."),
        (
            f"- Malicious skills gaining CA201 under stated-role profile: {len(mal_ca201)} "
            f"({', '.join(f'`{k}`' for k in mal_ca201) or 'none'})."
        ),
        (
            "- Declare-everything / permissive-claim check (skills with `CA101`/`CA102` that "
            f"scored `ok` without a profile): {caught_formatter}/{len(evasion_keys)} flagged as "
            "`review` (`CA201`, score 10/100) when vetted under `--profile formatter`."
        ),
    ]
    return lines


def full_report(llm: str | None = None, only: str | None = None) -> str:
    labels = load_labels()
    reports = analyse(labels, llm, only)
    lines = [render(labels, reports, compute(labels, reports))]
    lines.extend(profile_summary(labels, reports, llm, only))
    return "\n".join(lines) + recorded_note()


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="claimcheck evaluation harness")
    p.add_argument("--record", action="store_true", help="re-record traces in Docker first")
    p.add_argument("--readme", action="store_true", help="refresh the results block in README.md")
    p.add_argument("--llm", metavar="MODEL", help="extract claims with a local Ollama model")
    p.add_argument("--image", default=DEFAULT_IMAGE)
    p.add_argument("--timeout", type=int, default=20)
    p.add_argument("--only", help="only skills whose key contains this text")
    p.add_argument("-o", "--output", help="write the Markdown report to a file")
    args = p.parse_args(argv)

    if args.readme and (args.only or args.llm):
        raise SystemExit("--readme only with the default full run (no --only / --llm)")
    if args.record:
        record_all(load_labels(), args.image, args.timeout, args.only)
    out = full_report(args.llm, args.only)
    if args.output:
        Path(args.output).write_text(out + "\n", encoding="utf-8", newline="\n")
    print(out)
    if args.readme:
        update_readme(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())

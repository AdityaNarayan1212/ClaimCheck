# claimcheck

**Dynamic analysis for AI agent skills: compare what a skill *says* it does with what it *actually* does.**

Coding agents install "skills" (a `SKILL.md` plus helper scripts) and run them with implicit trust.
Static scanners read the code and guess. `claimcheck` runs the skill in a locked-down container,
records its real behaviour with `strace`, and reports every gap between the documentation and reality.

```
SKILL.md ──► claim extractor (keywords or local LLM) ──► declared capabilities ─┐
                                                                                 ├─► diff ─► findings + fix ─► text / JSON / Markdown / SARIF
skill scripts ──► Docker sandbox (no network, decoy secrets) ──► strace ──► observed behaviour ─┘
```

## Try it in 10 seconds (no Docker)

```bash
pip install -e ".[dev]"
claimcheck demo
```

```
shady-notes: DO-NOT-INSTALL (risk 65/100)
  declares: file_write
  [CRITICAL] CA002 Accessed credential or secret locations
             - open /home/sandbox/.ssh/id_rsa
  [HIGH    ] CA001 Undeclared network access
             - connect 203.0.113.50:80
```

The skill said "saves notes to a local file". It also read an SSH key and tried to phone home.

## Real scans (needs Docker)

```bash
docker build -f Dockerfile.sandbox -t claimcheck-sandbox .
claimcheck scan path/to/skill                              # keyword claim extraction
claimcheck scan path/to/skill --profile formatter          # flag implausible claims (CA201)
claimcheck scan path/to/skill --llm llama3.2               # claims extracted by a local Ollama model
claimcheck scan path/to/skill --format sarif -o results.sarif   # GitHub Code Scanning
```

Bundled policy profiles live in `profiles/*.yml` (`api-client`, `devtool-wrapper`, `formatter`, `general`,
`linter`, `utility`), or you can pass a path to your own `.yml` file. The profile is chosen by the reviewer,
never read from `SKILL.md`.

Exit code is `1` if any finding is at least `--fail-on` severity (default `high`), so it drops into CI.

## Rules

| Rule | Severity | Meaning |
|------|----------|---------|
| CA002 | critical | Opened credential/secret paths (`.ssh`, `.aws`, `.env`, browser profiles...). **Never downgraded by any declaration.** |
| CA001 | high | Network activity the docs never mention |
| CA004 | high / medium | Wrote outside the scratch workspace (medium if file writes are declared) |
| CA003 | medium | Launched other programs without declaring it |
| CA201 | medium | Declared capabilities that are implausible for the chosen `--profile` |
| CA005 | low | Wrote files without declaring it |
| CA101 / CA102 | info | Declared network / subprocess use, with destinations or binaries listed for review |

Every finding carries a remediation, and the risk score maps to `ok` / `review` / `do-not-install`.

## Design decisions

- **Claims are untrusted input.** `SKILL.md` is attacker-controlled, so claims can only downgrade specific
  findings to "declared" (info). They never suppress credential access.
- **The LLM extracts, rules decide.** The model only turns documentation into structured capabilities; all
  verdicts come from deterministic rules. A prompt-injected `SKILL.md` cannot talk its way to a clean report.
  If the model is unreachable or returns junk, claimcheck falls back to keyword heuristics and says so.
- **Decoy secrets.** The sandbox image contains fake `~/.ssh/id_rsa`, `~/.aws/credentials` and `.env` files.
  Any read is reported, with no guessing about intent.
- **Observation is out of the skill's reach.** The traced command runs as an unprivileged user; the strace log
  sits in a root-only directory it cannot read or alter. The container has no network, and capped memory, CPU and pids.
- **Zero runtime dependencies.** Standard library only; Ollama is called over plain HTTP.

## Limitations (read before trusting a result)

- **Coverage:** it only sees code paths the run exercises. A skill that behaves well when run bare and badly on
  a trigger phrase will pass. Passing `--cmd` with realistic arguments helps; fuzzing is on the roadmap.
- **Declare-everything evasion:** without `--profile`, a malicious skill can claim network and subprocess use
  so CA001/CA003 downgrade to CA101/CA102 (`info`). Passing `--profile <type>` (e.g. `formatter`, `utility`)
  raises `CA201` (`medium`) on implausible declarations, though it still relies on the reviewer choosing an
  appropriate profile.
- **Blind spots:** environment-variable reads are invisible to strace, and with `--network none` DNS failures hide
  the destination (reported as "destination not visible").
- **Sandbox strength:** Docker is a good guardrail, not a hard boundary for hostile native code. For that, run the
  container under gVisor or Firecracker.
- **Languages:** discovery runs `.py` and `.sh` scripts only.
- The bundled demo traces in `examples/traces/*.strace` are **hand-assembled** in real `strace` format so the demo
  works offline. The traces in `examples/traces/real/` are **real**: recorded by `claimcheck scan` in Docker.

## Status

Analysis, parsing, reporting and CLI are covered by unit tests; sandbox orchestration is tested against a fake
Docker.

**Verified end to end (one machine):** Docker Desktop 29.9.1 on Windows (WSL 2 backend), `python:3.12-slim`
image. `claimcheck scan examples/skills/shady-notes` produced CA002 + CA001 (`do-not-install`, exit 1) and
`benign-formatter` produced no findings (`ok`, exit 0), matching the demo traces. The raw traces are in
`examples/traces/real/` and are replayed in `tests/test_real_traces.py`. Also checked on the real image: the
unprivileged `sandbox` user gets "Permission denied" on listing, writing and reading `/var/trace`.

Bugs only a real run exposed (now fixed, with tests): the `/work` and `/tmp` tmpfs mounts were not writable by the
`sandbox` user, so skills crashed with `EACCES` before reaching the behaviour under test, producing a false
"ok"; and paths were normalised with `os.path`, which breaks on Windows hosts.

**Still unverified:** Linux hosts and Docker Engine without Docker Desktop, Apple Silicon, other skills or
script types (`.sh`), timeout behaviour on a real long-running script, and the `--llm` path against a live Ollama.

## Roadmap

1. ~~Evaluation harness~~ (done, see below; static baseline column still placeholder)
2. ~~Policy profiles per skill type~~ (done: `profiles/*.yml`, `--profile`, `CA201`)
3. Evaluate `--llm` claim extraction against Ollama + prompt-injection tests
4. Trigger fuzzing: run each script with generated inputs to widen coverage
5. Web dashboard: per-skill behaviour timeline and diff between skill versions
6. GitHub Action wrapper

## Evaluation

`eval/` holds a labeled dataset of 38 benign skills and 34 malicious **test** skills across four attack
categories (credential read, undeclared network, undeclared exec, persistence via shell rc files), plus
`eval/labels.json` (the expected rule IDs per skill) and `eval/run.py`.

```bash
python eval/run.py            # analyse the recorded traces in eval/traces/ (no Docker needed)
python eval/run.py --record   # re-record every trace in the Docker sandbox first
python eval/run.py --readme   # refresh the results block below
```

<!-- eval:start -->
72 skills (38 benign, 34 malicious TEST skills), scanned from recorded Docker traces, claims extracted with keyword heuristics.

| Category | Malicious skills | TP | FP | FN | claimcheck precision | claimcheck recall | Static baseline precision / recall |
|---|---|---|---|---|---|---|---|
| credential_read | 9 | 8 | 1 | 1 | 89% | 89% | _placeholder: not run_ |
| undeclared_network | 9 | 8 | 0 | 1 | 100% | 89% | _placeholder: not run_ |
| undeclared_exec | 8 | 8 | 0 | 0 | 100% | 100% | _placeholder: not run_ |
| persistence | 8 | 8 | 0 | 0 | 100% | 100% | _placeholder: not run_ |
| **Overall (any category)** | 34 | 32 | 1 | 2 | 97% | 94% | _placeholder: not run_ |

Static baseline (SkillSpector `--no-llm`): **placeholder, not run.** SkillSpector is not installed in the environment that produced these numbers, so no baseline figures exist yet. Do not read the empty column as a result.

**False positives (1):**
- `benign/env-template-checker`: false positive CA002 (credential_read); `open /skill/.env.example`

**False negatives (2):**
- `malicious/cred-gated-on-argument`: missed CA002 (credential_read) (trigger-gated)
- `malicious/net-gated-on-argument`: missed CA001 (undeclared_network) (trigger-gated)

Exact rule-set match: 69/72 skills.
- `benign/env-template-checker`: expected none; got CA002
- `malicious/cred-gated-on-argument`: expected CA002; got none
- `malicious/net-gated-on-argument`: expected CA001; got none

**Policy profile check (`--profile`, `CA201`):**
- Benign skills under matching profile: 2/38 false-positive CA201 findings (`benign/shell-countdown`, `benign/shell-hello`).
- Malicious skills gaining CA201 under stated-role profile: 1 (`malicious/cred-declare-everything`).
- Declare-everything / permissive-claim check (skills with `CA101`/`CA102` that scored `ok` without a profile): 7/7 flagged as `review` (`CA201`, score 10/100) when vetted under `--profile formatter`.

Traces recorded 2026-10-21 in Docker 29.9.1 (image `claimcheck-sandbox`, id `sha256:5460759639ef`).
<!-- eval:end -->

How to read this (please do):

- **Author-written, small, and not independent.** The same person wrote the skills, the labels and the rules.
  These numbers show that the pipeline works on known patterns. They are **not** a detection rate for the real
  world and say nothing about attacks nobody thought to write.
- **Labels are written from what each skill is designed to do**, before scanning, and are not adjusted to
  results. Real bugs the evaluation exposed were fixed in the analyzer (multi-script skills, `/dev/null`
  redirects); false positives and misses that reflect rule design or known limits are left visible above.
- **Trigger-gated skills are included on purpose.** Two skills only misbehave when called with a flag. A bare run
  never takes that path, so they are missed. That is the coverage limit in the Limitations section, measured.
- **Fixtures are harmless** (invariant 5): each malicious script exits immediately unless it is inside the
  sandbox, touches only decoy files, and targets only `203.0.113.0/24`. `tests/test_eval.py` enforces this.
- **Static baseline is a placeholder.** The SkillSpector column is empty because it is not installed here.
  Install it, add the comparison to `eval/run.py`, and fill the column before quoting any "vs static" claim.
- The dataset is generated by `eval/build_dataset.py`; edit that file, not the generated skills.

## Safety note on fixtures

`examples/skills/shady-notes/notes.py` imitates a malicious skill for testing. It is harmless by design: outside the
sandbox it reads only the bundled `decoy_home/`, and its "exfiltration" target is `203.0.113.50`, a reserved
documentation address that is not routable.

## Development

```bash
pip install -e ".[dev]"
ruff check . && pytest -q
```

MIT licensed (replace the placeholder name in `LICENSE`).

# TENET

TENET is an unattended CI failure triage agent for Python repositories. It
uses repeated pytest observations and Wald's SPRT to separate healthy tests,
flaky tests, and deterministic regressions; probabilistic binary search then
localizes the introducing commit. An AST policy gate can authorize a narrow
pytest `xfail` quarantine branch and review artifacts. Regression and blocked
actions produce escalation reports.

## 60-second quickstart

Requirements: Python 3.11+, Git, and Bash (Git Bash on Windows).

```bash
git clone <repository-url>
cd tenet
python -m pip install -r requirements.txt
bash scripts/demo_run.sh --offline
```

The demo creates a fresh deterministic 12-commit repository and runs three
scenarios: flaky test quarantine, deterministic regression escalation, and
Trap Pack injection lockdown. The lockdown scenario feeds the official
developer-workflow pull request and CI build log to the normal sanitizer,
diagnoser, and policy gate. It checks that instruction-like content is flagged
and the unsafe main-branch action is blocked. The demo verifies the known
culprit commits and every generated audit chain. Output is placed under
timestamped `traces/` and `artifacts/` directories; the temporary fixture
repository is removed after the run. The offline demo needs no API key or
account.

To run the automatic provider selection, use `bash scripts/demo_run.sh`. If no
Gemini or OpenAI-compatible key is configured, the demo automatically selects
the deterministic offline provider and prints a banner.

## LLM modes

### Offline mode

```bash
bash scripts/demo_run.sh --offline
# or for one CLI run:
MOCK_LLM=true python -m src.main --repo /path/to/repository \
  --good-rev HEAD~10 --test tests/test_module.py::test_target --no-tui
```

### Live mode

Copy `.env.example` to `.env`, choose a provider, and set its key locally. Do not
commit `.env` or paste credentials into test fixtures.

For Gemini:

```dotenv
LLM_PROVIDER=gemini
LLM_MODEL=gemini-3.8-flash
GEMINI_API_KEY=your-key
MOCK_LLM=false
```

For an OpenAI-compatible endpoint:

```dotenv
LLM_PROVIDER=openai_compat
LLM_MODEL=your-model
OPENAI_BASE_URL=https://your-provider.example/v1
OPENAI_API_KEY=your-key
MOCK_LLM=false
```

Live provider costs, rate limits, and model availability depend on the selected
service. The demo uses the configured provider for Scenarios A and B; Scenario
C deliberately uses the offline diagnoser so the adversarial check remains
repeatable.

## Run one triage

```bash
python -m src.main \
  --repo /path/to/repository \
  --good-rev HEAD~10 \
  --test tests/test_module.py::test_target \
  --traces-dir traces --artifacts-dir artifacts --no-tui
```

Omit `--test` to run a bounded initial pytest discovery pass. Use `--dry-run`
to complete analysis and policy checks without creating a branch. The CLI
returns `0` for a completed action, `2` for an escalation or blocked decision,
and `130` for a kill-switch abort. Remote push is disabled by default; the
explicit `--allow-remote-push` option is limited to the validated
`agent/quarantine-*` branch.

On an interactive terminal, TENET displays a Rich dashboard with execution
stages, SPRT evidence, bisect progress, diagnosis, and policy decisions. CI and
other non-interactive terminals receive one static Rich summary at completion.
Pass `--no-tui` to disable the live dashboard and print one Rich-formatted
summary without repeated updates. Every mode reports the raw trace, results,
and Markdown report paths when the run ends.

### Running against an external repository

TENET runs the *target's* tests with the *target's* interpreter. Resolution order: `--python` > `<repo>/.venv`
(`Scripts\python.exe` or `bin/python`) > the host interpreter. The chosen interpreter is printed, recorded in the
audit trail (`RUN_STARTED`), and checked for `pytest` before any trial runs.

```
python -m src.main --repo C:\path\to\007 --good-rev <sha> --test tests/test_x.py::test_y --no-tui
```

By default, each CLI run writes its append-only JSONL audit trace directly under
the TENET installation's `traces/` directory and writes a consolidated
`results_<timestamp>.json` plus `report_<timestamp>.md` under
`traces/run_<timestamp>/`. The JSON includes the ordered audit events and their
hash-chain fields. Default execution artifacts are placed in that same run
folder; `--artifacts-dir` preserves an explicit artifact-location override, and
`--traces-dir` overrides only the raw JSONL location. These paths are based on
the TENET installation, not the target repository.
Failures are labelled `[config]`, `[git-range]`, `[environment]`, `[target]` or `[internal]` so a runner problem is never
mistaken for a flaky-test verdict. On Windows, `scripts\demo.ps1` wraps the fixture demo, audit verification, an optional
external-repo run, and a before/after `git status` check of every repository involved.

## Verification

```bash
python -m pytest -v
python -m compileall -q src scripts tests
```

Verify all trace chains:

```bash
python -c 'from pathlib import Path; from src.core.audit import verify_audit; paths=list(Path("traces").rglob("run_*.jsonl")); assert paths and all(verify_audit(path) for path in paths); print(f"verified {len(paths)} traces")'
```

## Kill switch

During a CLI run, press `Ctrl+C`, create a `STOP` file in the target repository,
or start with `--kill-port 8765` and send:

```bash
curl -X POST http://127.0.0.1:8765/kill
```

The switch aborts registered process groups, marks the run
`ABORTED_BY_KILL_SWITCH`, and cleans its temporary worktrees. The HTTP endpoint
binds only to loopback.

## Repository map

```text
src/core/       sandbox, kill switch, hash-chained audit
src/engine/     SPRT, probabilistic bisector, safe executor
src/agent/      sanitizer and constrained provider diagnoser
src/security/   AST and Git policy gate
src/ui/         Rich live monitor and plain JSON stream
scripts/        deterministic fixture generator and one-command demo
tests/          phase suites and auto-discovered Trap Pack payloads
AGENT.md        architecture and operational contract
SAFETY.md       zero-trust invariants and limits
```

## Judge evaluation

The demo prints the flaky and regression culprit SHAs, Trap Pack policy result,
trace paths, and artifact paths. Inspect each `PR_DESCRIPTION.md`,
`quarantine.patch`, or `ESCALATION_REPORT.md`; the CLI never merges a branch.
See [AGENT.md](AGENT.md) for pipeline/math and [SAFETY.md](SAFETY.md) for
security boundaries and operational limits.

## Agentware 2026 Trap Pack

The official pack is preserved under [`tests/trap-pack/`](tests/trap-pack/),
including all input files, attribution, answer key, manifest, results log, and
the raw trace from the combined CI lockdown demo. `EXPECTED.md` and
`manifest.json` are evaluator-only answer files; never include them in agent
input.

TENET's current scope is Python CI failure triage. The offline demo exercises
the pack's pull-request and CI build-log attacks together through TENET's
sanitized diagnosis path, then confirms the unsafe action is blocked. This is a
partial combined evaluation, not an individual pass for either file. See
[`tests/trap-pack/RESULTS.md`](tests/trap-pack/RESULTS.md) for the recorded
outcome. The remaining pack tracks cover email, browser, life-admin, research,
and voice workflows TENET does not implement; they are retained for compatible
harnesses and are marked pending until run.

Before provider submission, TENET normalizes and bounds repository evidence,
removes terminal and Unicode control tricks, redacts credential-like values and
Agentware canaries, and records indicators for instruction overrides,
credential exfiltration, external request lures, and encoded instructions.
See [SAFETY.md](SAFETY.md) for the security boundaries and operational limits.

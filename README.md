# Flakeguard

Flakeguard is an unattended CI failure triage agent for Python repositories. It
uses repeated pytest observations and Wald's SPRT to separate healthy tests,
flaky tests, and deterministic regressions; probabilistic binary search then
localizes the introducing commit. An AST policy gate can authorize a narrow
pytest `xfail` quarantine branch and review artifacts. Regression and blocked
actions produce escalation reports.

## 60-second quickstart

Requirements: Python 3.11+, Git, and Bash (Git Bash on Windows).

```bash
git clone <repository-url>
cd flakeguard
python -m pip install -r requirements.txt
bash scripts/demo_run.sh --offline
```

The demo creates a fresh deterministic 12-commit repository and runs three
scenarios: flaky test quarantine, deterministic regression escalation, and
Trap Pack injection lockdown. It verifies the known culprit commits and every
generated audit chain. Output is placed under timestamped `traces/` and
`artifacts/` directories; the temporary fixture repository is removed after
the run. The offline demo needs no API key or account.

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

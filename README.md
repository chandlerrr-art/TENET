# TENET

TENET is an unattended CI failure triage tool for Python repositories. It
reruns a pytest target and uses Wald's SPRT to classify it as healthy, flaky,
or a deterministic regression, then runs a probabilistic binary search to find
the commit that introduced the problem. For flaky tests, an AST policy gate can
approve a narrow `pytest.mark.xfail` quarantine on a local branch. Regressions
and blocked actions produce an escalation report. TENET never merges anything.

## Quickstart

Requires Python 3.11+, Git, and Bash (Git Bash on Windows).

```bash
python -m pip install -r requirements.txt
bash scripts/demo_run.sh --offline
```

The demo builds a deterministic 12-commit fixture repository and runs three
scenarios: flaky test quarantine, deterministic regression escalation, and a
prompt-injection check. It verifies the known culprit commits and every audit
chain, and writes output under `traces/` and `artifacts/`. The offline mode
needs no API key. Without `--offline`, the demo uses a configured provider and
falls back to the offline diagnoser if no key is set.

## LLM providers

Set `MOCK_LLM=true` for fully offline runs. For live runs, copy `.env.example`
to `.env` and fill in one provider. Never commit `.env`.

```dotenv
# Gemini
LLM_PROVIDER=gemini
LLM_MODEL=gemini-3.8-flash
GEMINI_API_KEY=your-key
MOCK_LLM=false

# or any OpenAI-compatible endpoint
LLM_PROVIDER=openai_compat
LLM_MODEL=your-model
OPENAI_BASE_URL=https://your-provider.example/v1
OPENAI_API_KEY=your-key
MOCK_LLM=false
```

## Usage

```bash
python -m src.main \
  --repo /path/to/repository \
  --good-rev HEAD~10 \
  --test tests/test_module.py::test_target \
  --no-tui
```

- Omit `--test` to run a bounded pytest discovery pass first.
- `--dry-run` runs analysis and policy checks without creating a branch.
- `--allow-remote-push` enables pushing the validated `agent/quarantine-*`
  branch. Remote push is off by default.
- `--python` selects the interpreter for the target's tests. Otherwise TENET
  uses `<repo>/.venv`, then the host interpreter, and checks that `pytest` is
  available before any trial runs.
- `--traces-dir` and `--artifacts-dir` override output locations.

Exit codes: `0` completed action, `2` escalation or blocked decision, `130`
kill-switch abort. Failures are labelled `[config]`, `[git-range]`,
`[environment]`, `[target]`, or `[internal]` so a runner problem is not
mistaken for a flaky-test verdict.

Each run writes an append-only JSONL audit trace, plus `results_<timestamp>.json`
and `report_<timestamp>.md`, under the TENET installation's `traces/` directory
(not the target repository). On an interactive terminal TENET shows a live Rich
dashboard; `--no-tui` prints a single summary instead.

On Windows, `scripts\demo.ps1` wraps the fixture demo, audit verification, and
an optional run against an external repository.

## Kill switch

Press `Ctrl+C`, create a `STOP` file in the target repository, or start with
`--kill-port 8765` and send:

```bash
curl -X POST http://127.0.0.1:8765/kill
```

This aborts running worker processes, marks the run `ABORTED_BY_KILL_SWITCH`,
and removes temporary worktrees. The HTTP endpoint binds to loopback only.

## Development

```bash
python -m pytest -v
python -m compileall -q src scripts tests
```

Verify all audit traces:

```bash
python -c 'from pathlib import Path; from src.core.audit import verify_audit; paths=list(Path("traces").rglob("run_*.jsonl")); assert paths and all(verify_audit(p) for p in paths); print(f"verified {len(paths)} traces")'
```

## Layout

```text
src/core/       sandbox, kill switch, hash-chained audit
src/engine/     SPRT, bisector, executor
src/agent/      input sanitizer and LLM diagnoser
src/security/   AST and Git policy gate
src/ui/         terminal monitor
scripts/        fixture generator and demo runner
tests/          unit, end-to-end, and prompt-injection tests
```

See [AGENT.md](AGENT.md) for the pipeline and statistics, and
[SAFETY.md](SAFETY.md) for the security model.

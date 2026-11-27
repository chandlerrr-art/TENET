# TENET

TENET is a Python toolkit for investigating flaky tests and regressions in Git
repositories. It repeats pytest targets in disposable Git worktrees, uses a
sequential probability ratio test (SPRT) to classify failures, and can bisect
history to locate the first failing commit.

The diagnosis layer can analyze the test results and repository evidence using
an offline mock or a configured language-model provider. A policy gate checks
any proposed test quarantine and returns a narrowly scoped diff for review; it
does not apply the diff or modify Git history.

## What is implemented

- **Isolated test execution:** temporary detached worktrees, scrubbed child
  process environments, timeouts, and a kill switch for stopping worker
  processes.
- **Flake and regression classification:** bounded repeated pytest trials with
  configurable SPRT thresholds and explicit inconclusive results.
- **Commit localization:** first-parent binary search from a known-good revision,
  with merge commits rejected rather than potentially misattributed.
- **Constrained diagnosis:** optional Gemini, OpenAI-compatible, or offline
  mock providers; structured proposals, bounded evidence sanitization, and
  injection indicators.
- **Policy checks:** proposals can only produce a reviewable pytest `xfail`
  decorator diff for a validated test under `tests/`. The policy gate does not
  write files, execute model-proposed commands, or push changes.
- **Auditing:** append-only JSONL records with a SHA-256 hash chain.
- **Fixture repository:** a deterministic 12-commit history for testing flaky
  and deterministic regression localization.

## Setup

Use Python and Git, then install the project dependencies and pytest:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-phase3.txt
python -m pip install pytest
```

The live diagnosis providers are loaded only when selected. To use the offline
mock provider, set `MOCK_LLM=true`. For a live provider, copy `.env.example` to
`.env` and set the provider and its API key there. Do not commit `.env` or
credentials.

## Run the tests

```powershell
python -m pytest -q
```

The tests cover worktree isolation, environment scrubbing, audit-chain
verification, kill-switch behavior, SPRT classification, commit bisection,
evidence sanitization, provider validation, and policy-gate constraints.

## Source Control and GitHub

The workspace setting in `.vscode/settings.json` configures VS Code's Git
extension to push after a commit made through Source Control. The branch must
have a configured upstream and the push must be accepted by the remote. Commits
made outside VS Code's Git extension are not covered by this setting.

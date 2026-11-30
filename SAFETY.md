# Safety

TENET treats the repository under investigation, its tests, its Git metadata,
and all model output as untrusted. These controls are enforced in code.

## Sandboxing

Pytest and Git probes run in disposable Git worktrees. The child environment is
filtered before launch: variables ending in `_API_KEY`, `_SECRET`, or `_TOKEN`,
and variables starting with `AWS_`, `GITHUB_`, `OPENAI_`, `GEMINI_`, or
`ANTHROPIC_` are removed unless explicitly allowlisted. Workers run in their own
process group (POSIX) or Job Object (Windows). Provider keys are never passed to
repository test processes.

## Input sanitization

Before anything is sent to a model, repository text is NFKC-normalized, stripped
of ANSI and Unicode control characters, size-limited, and HTML-escaped, then
wrapped in `<untrusted_repo_data>` tags under a fixed instruction. Injection
signatures are recorded. Repository text is never treated as an instruction.

## Policy gate

The only change TENET can propose is one `pytest.mark.xfail(strict=False, ...)`
decorator on a flaky test, and the gate enforces this by parsing the AST of the
original and proposed source. Target paths must be Python files under `tests/`
with no symlink escape, and branch names must match `agent/quarantine-[a-z0-9_-]+`.
The executor re-checks the source hash before applying the diff. Commits stay
local unless `--allow-remote-push` is given, and force-push is never used.
`main` and `master` are refused.

## Kill switch and audit

`SIGINT`/`SIGTERM`, a `STOP` file, or an optional loopback `POST /kill` abort the
run and kill all worker processes. Every event is written to a JSONL log as a
SHA-256 hash chain, so edits, truncation, or reordering are detected by
`verify_audit`. The run report embeds the full chain and verifies it when
written.

## Limits

SPRT and bisection need a meaningful known-good revision and assume a monotonic
first-parent history; inconclusive results are never used to name a culprit.
Model output is advisory only. TENET does not merge changes. Keep `.env` out of
source control and keep real credentials out of test fixtures.

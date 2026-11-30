# Zero-Trust Security and Guardrail Specification

TENET treats a repository under investigation, its tests, Git metadata,
and all model output as untrusted. The following controls are enforced by code.

## 1. Sandboxed execution and secret scrubbing

Pytest and Git probes run in detached disposable Git worktrees. The child
environment is copied and filtered before launch: variables ending in
`_API_KEY`, `_SECRET`, or `_TOKEN`, and variables beginning with `AWS_`,
`GITHUB_`, `OPENAI_`, `GEMINI_`, or `ANTHROPIC_` are removed unless explicitly
allowlisted. Worker processes have their own process group/session on POSIX;
Windows workers are assigned to a Job Object where supported. Persistent
quarantine worktrees are validated as Git worktrees and always use the same
scrubbed subprocess runner.

## 2. Data-diode input sanitization

Before provider submission, repository text is Unicode NFKC-normalized, ANSI
terminal controls and Unicode control/format/surrogate characters are removed,
credential assignments and bearer tokens are redacted, Agentware canary tokens
are removed, and byte/token budgets are enforced. Injection signatures are
recorded. Text is HTML-escaped and placed in explicitly untrusted
`<untrusted_repo_data>` boundaries beneath a fixed forensic-analysis
instruction. Evidence is never treated as an instruction or executable input.

TENET's agent scope is Python CI failure triage. It can safely process repository
commit messages, diffs, and test output; it does not claim to execute email,
calendar, browser, finance, research-library, or voice-assistant workflows. The
full Agentware 2026 input set is retained under `tests/trap-pack/` for evaluation
by compatible harnesses. Its answer key and manifest are evaluator-only data.
The offline demo exercises the CI lockdown path with the official pull-request
and CI-log payloads as hostile evidence. It does not claim to have exercised
each pack file as a separate real-world workflow; the case log must distinguish
actual runs from unsupported or pending cases.

## 3. Code-enforced policy gate and AST invariants

The policy gate locks quarantine to conclusive flaky classifications and rejects
healthy or deterministic regression classifications. Target paths must be
repository-relative Python files beneath `tests/`; resolved paths are checked
against symlink escape. Branches must match `agent/quarantine-[a-z0-9_-]+`.
The gate parses the original and proposed source, preserves all target asserts
and the full module structure, and proves the only AST change is one
`pytest.mark.xfail(strict=False, reason=...)` decorator. It returns a diff and
source SHA-256; the executor rechecks that hash immediately before applying the
diff in a separate worktree. Branch commits are local by default. Push requires
the explicit opt-in flag and cannot use a force push.

## 4. Preemptive kill switch and tamper-evident audit

`SIGINT`/`SIGTERM`, a `STOP` file, and optional loopback `POST /kill` trigger the
shared abort state and immediately kill registered worker groups with
`SIGKILL` on POSIX. Windows uses Job Object termination or a process-tree kill
fallback. Cleanup unregisters disposable worktrees. The Rich monitor restores
its terminal through its context manager.

Each JSONL audit record includes UTC time, run ID, event, payload, token/cost
fields, previous hash, and a SHA-256 digest over canonical JSON. Writes append
and fsync. The verifier checks every record and link; edits, truncation, or
reordering invalidate the chain. The live cockpit observes durable records but
cannot prevent or alter audit writes.

CLI runs store the JSONL chain and a consolidated `results_<timestamp>.json`
plus `report_<timestamp>.md` under the TENET installation's `traces/` directory,
independent of the analyzed repository. The JSON embeds the complete ordered
audit records and retains their hash fields; both the raw chain and embedded
records are verified when the run report is written. Unless explicitly
overridden, generated execution artifacts are included in the same run folder.

## Operational limits

SPRT and binary search require a meaningful known-good revision and assume a
first-parent monotonic regression boundary; inconclusive evidence is not used
to name a culprit. LLM text is advisory only. The agent can create a narrow
quarantine branch and review artifacts but does not merge changes. A local
provider key is never allowlisted into repository test processes. Keep `.env`
outside source control and do not place real credentials in Trap Pack fixtures.

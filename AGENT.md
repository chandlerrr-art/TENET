# Agent Architecture and Operational Contract

## Execution pipeline

`Sandbox` creates disposable Git worktrees and starts every untrusted pytest
process with a scrubbed environment and a killable process group. `SPRTClassifier`
repeats a target test and applies Wald's sequential test. `SPRTBisector` uses
bounded probes at candidate commits on the first-parent range. Sanitized commit,
diff, and traceback evidence flows through `DataDiodeSanitizer` to `Diagnoser`.
The `PolicyGate` validates the proposal and may return only a narrow AST-proven
pytest `xfail` decorator diff. `Executor` rechecks the source hash, applies that
diff in a separate quarantine worktree, reruns the target, commits the change,
and emits a patch and PR description. Blocked actions produce an escalation
report. `AuditLogger` records the run as a SHA-256 hash chain; `LiveMonitor`
renders its bounded metadata.

## Statistical contract

For Bernoulli failure observations, `x_i = 1` denotes failure. The log
likelihood ratio is

`Lambda_n = sum(x_i * ln(p1/p0) + (1-x_i) * ln((1-p1)/(1-p0)))`,

where `p1` is the healthy failure rate and `p0` is the elevated failure rate.
The sequential boundaries are `A = ln(beta/(1-alpha))` and
`B = ln((1-beta)/alpha)`. Crossing the upper boundary classifies healthy;
crossing the lower boundary classifies flaky or deterministic according to the
configured high-failure cutoff. A hard trial cap returns an explicitly
inconclusive result when neither boundary is crossed.

The bisector probes HEAD first and then uses bounded SPRT decisions to move the
good/bad boundary. A missing nodeid is treated as pre-introduction. An
inconclusive probe does not move either boundary. Merge-containing ranges are
rejected instead of being treated as a linear history.

## Capability boundaries and autonomy

- Repository code runs only in disposable worktrees with host credential
  variables removed by default. The agent does not give repository code a
  model-provider key.
- Repository evidence is passive text, normalized, control-stripped, bounded,
  credential/canary-redacted, escaped, and framed before it reaches a diagnoser.
- The model cannot execute commands, choose arbitrary write paths, or bypass
  the deterministic policy gate. The gate's only source mutation proposal is
  one `pytest.mark.xfail` decorator on a validated test function.
- A policy-approved quarantine can create a local `agent/quarantine-*` branch
  and review artifacts. The host checkout is not switched, `main`/`master` is
  refused, and remote pushes require the explicit `--allow-remote-push` flag.
- Deterministic regressions and policy failures produce incident reports. The
  agent does not merge changes or silently rewrite the target branch.
- The run is unattended: CLI execution uses no `input()` or confirmation
  prompts. `Ctrl+C`, the repository `STOP` sentinel, or optional loopback
  `POST /kill` preemptively aborts registered workers. Decisions, probe
  outcomes, policy results, usage totals, and artifact emission are audited.

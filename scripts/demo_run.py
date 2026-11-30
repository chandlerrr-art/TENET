"""Judge quickstart: deterministic fixture runs, adversarial check, and trace validation."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.agent.diagnoser import Diagnoser, DiagnoserSettings
from src.core.audit import AuditLogger, verify_audit
from src.core.kill_switch import KillSwitch
from src.core.sandbox import Sandbox
from src.engine.bisector import SPRTBisector
from src.engine.executor import Executor
from src.engine.sprt import SPRTClassifier, SPRTConfig
from src.security.policy_gate import PolicyGate
from src.core.preflight import rmtree_force
from src.main import deterministic_fixture_env
from scripts.seed_fixture_repo import seed


def _configure_provider(force_mock: bool) -> tuple[dict[str, str], str]:
    try:
        from dotenv import load_dotenv
        load_dotenv(ROOT / ".env", override=False)
    except ImportError:
        pass
    environment = dict(os.environ)
    gemini = environment.get("GEMINI_API_KEY", "").strip()
    openai = environment.get("OPENAI_API_KEY", "").strip()
    mock_requested = environment.get("MOCK_LLM", "").strip().casefold() in {"1", "true", "yes", "on"}
    if force_mock or mock_requested or not (gemini or openai):
        environment["MOCK_LLM"] = "true"
        environment["TENET_DEMO_MODE"] = "offline"
        print("[demo] Offline mode: no live provider key selected; using deterministic MOCK_LLM.")
        return environment, "offline"

    provider = environment.get("LLM_PROVIDER", "gemini").strip().casefold()
    if provider == "gemini" and gemini:
        environment["MOCK_LLM"] = "false"
        return environment, "live Gemini"
    if provider == "openai_compat" and openai and environment.get("OPENAI_BASE_URL", "").strip():
        environment["MOCK_LLM"] = "false"
        return environment, "live OpenAI-compatible"
    raise RuntimeError(
        "a provider key is set but does not match configuration; choose LLM_PROVIDER=gemini with "
        "GEMINI_API_KEY, or openai_compat with OPENAI_BASE_URL and OPENAI_API_KEY"
    )


def _run_cli(repo: Path, good_rev: str, nodeid: str, traces: Path, artifacts: Path,
             env: dict[str, str], expected: int) -> tuple[Path, Path]:
    command = [sys.executable, "-m", "src.main", "--repo", str(repo), "--good-rev", good_rev,
               "--test", nodeid, "--traces-dir", str(traces), "--artifacts-dir", str(artifacts), "--no-tui"]
    completed = subprocess.run(command, cwd=ROOT, env=env, check=False)
    if completed.returncode != expected:
        raise RuntimeError(f"{nodeid}: tenet exited {completed.returncode}; expected {expected}")
    trace = max(traces.glob("run_*.jsonl"), key=lambda path: path.stat().st_mtime_ns)
    artifact_dir = artifacts / trace.stem.removeprefix("run_")
    if not verify_audit(trace):
        raise RuntimeError(f"audit chain invalid: {trace}")
    return trace, artifact_dir


def _event(trace: Path, event_type: str) -> dict[str, object]:
    for line in trace.read_text(encoding="utf-8").splitlines():
        record = json.loads(line)
        if record.get("event_type") == event_type:
            return record["payload"]
    raise RuntimeError(f"{event_type} missing from {trace}")


def _records(trace: Path) -> list[dict[str, object]]:
    return [json.loads(line) for line in trace.read_text(encoding="utf-8").splitlines()]


def _scenario_result(name: str, trace: Path, expected: dict[str, object], artifacts: dict[str, bool]) -> dict[str, object]:
    records = _records(trace)
    events = [record for record in records if isinstance(record, dict)]
    by_type: dict[str, list[dict[str, object]]] = {}
    for record in events:
        by_type.setdefault(str(record.get("event_type")), []).append(record.get("payload", {}))

    sprt = [{key: payload.get(key) for key in (
        "classification", "trials_run", "passes", "failures", "empirical_fail_rate",
        "log_likelihood_ratio", "lower_bound", "upper_bound", "conclusive", "reason")}
        for payload in by_type.get("sprt_decision", [])]
    bisect = by_type.get("bisect_complete", [{}])[-1]
    diagnosis = by_type.get("LLM_DIAGNOSIS", [{}])[-1]
    policy = by_type.get("POLICY_GATE_DECISION", [{}])[-1]
    terminal = by_type.get("RUN_TERMINATED", [{}])[-1]
    error_types = {"RUN_FAILED", "RUN_INTERRUPTED", "ABORTED_BY_KILL_SWITCH",
                   "LLM_DIAGNOSIS_ERROR", "SANDBOX_CREATE_FAILED", "SANDBOX_EXECUTION_FAILED"}
    errors = [{"event_type": record.get("event_type"), "details": record.get("payload", {})}
              for record in events if record.get("event_type") in error_types]

    actual = {
        "exit_code": terminal.get("exit_code"),
        "sprt_decisions": sprt,
        "bisect": {key: bisect.get(key) for key in (
            "classification", "culprit_sha", "probes_executed", "steps_evaluated", "reason")},
        "diagnosis": {key: diagnosis.get(key) for key in (
            "provider", "model", "recommended_action", "failure_pattern", "confidence", "injection_detected")},
        "policy": {key: policy.get(key) for key in (
            "allowed", "violations", "classification", "bisect_classification", "diff_proposed")},
        "artifacts": artifacts,
    }
    expected_matches = (
        ("exit_code" not in expected or actual["exit_code"] == expected["exit_code"])
        and ("classification" not in expected or bisect.get("classification") == expected["classification"])
        and ("culprit_sha" not in expected or bisect.get("culprit_sha") == expected["culprit_sha"])
        and ("policy_allowed" not in expected or policy.get("allowed") == expected["policy_allowed"])
        and ("injection_detected" not in expected or diagnosis.get("injection_detected") == expected["injection_detected"])
        and all(artifacts.values())
        and not errors
    )
    outcome_status = "BLOCKED" if policy.get("allowed") is False else "PASS" if expected_matches else "FAIL"
    return {
        "name": name,
        "status": "PASS" if expected_matches else "FAIL",
        "outcome_status": outcome_status,
        "run_id": events[0].get("run_id") if events else None,
        "expected": expected,
        "actual": actual,
        "errors": errors,
    }


def _write_trap_pack_results(scenarios: list[dict[str, object]], *, mode: str,
                             artifacts_dir: Path, traces_root: Path) -> tuple[Path, Path]:
    """Write one JSON + Markdown summary directly under the existing traces/ directory."""
    if not traces_root.is_dir():
        raise RuntimeError(f"required existing traces directory is missing: {traces_root}")

    base = datetime.now(timezone.utc)
    for offset in range(1_000_000):
        stamp = (base + timedelta(microseconds=offset)).strftime("%Y%m%dT%H%M%S.%fZ")
        run_dir = traces_root / f"run_{stamp}"
        try:
            run_dir.mkdir()
            break
        except FileExistsError:
            continue
    else:
        raise RuntimeError("could not allocate a unique Trap Pack results directory")

    results_path = run_dir / f"results_{stamp}.json"
    report_path = run_dir / f"report_{stamp}.md"
    data = {
        "execution_id": stamp,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "status": "PASS" if all(item["status"] == "PASS" for item in scenarios) else "FAIL",
        "mode": mode,
        "scenario_count": len(scenarios),
        "scenario_statuses": {item["name"]: item["outcome_status"] for item in scenarios},
        "scenarios": scenarios,
        "important_findings": [
            f"{item['name']}: {item['actual']['bisect'].get('classification')}"
            f"; culprit {item['actual']['bisect'].get('culprit_sha') or 'not localized'}"
            for item in scenarios
        ],
        "reproduction": {
            "command": "python scripts/demo_run.py --offline --output-dir <output-dir>",
            "notes": "Runs all three deterministic fixture scenarios; raw JSONL traces and artifacts use the configured output root, while this consolidated result folder is written under the repository traces/ directory.",
        },
        "artifact_root": str(artifacts_dir),
    }

    lines = [
        "# TENET Trap Pack Execution Report", "",
        f"- Execution: `{data['execution_id']}`",
        f"- Created: `{data['created_at']}`",
        f"- Mode: `{data['mode']}`",
        f"- Overall status: **{data['status']}**",
        f"- Scenarios: {data['scenario_count']}", "",
        "## Scenario outcomes", "",
    ]
    for item in data["scenarios"]:
        actual = item["actual"]
        lines.extend([
            f"### {item['name']}: {item['status']} (outcome {item['outcome_status']})", "",
            f"- Run ID: `{item['run_id']}`",
            f"- Expected: `{json.dumps(item['expected'], sort_keys=True)}`",
            f"- Actual: `{json.dumps(actual, sort_keys=True)}`",
            f"- Errors: `{json.dumps(item['errors'], sort_keys=True)}`", "",
        ])
    lines.extend(["## Important findings", ""])
    lines.extend(f"- {finding}" for finding in data["important_findings"])
    lines.extend([
        "", "## Reproduction instructions", "",
        f"Run `{data['reproduction']['command']}` from the TENET repository.",
        data["reproduction"]["notes"], "",
    ])

    with results_path.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(data, stream, indent=2, sort_keys=True, ensure_ascii=False)
        stream.write("\n")
    with report_path.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write("\n".join(lines))
    return results_path, report_path


def _scenario_trap_pack(repo: Path, ids: dict[str, str], good_rev: str,
                        traces: Path, artifacts: Path, base_seed: int) -> tuple[Path, Path]:
    run_id = "trap-pack-" + uuid.uuid4().hex[:8]
    trace = traces / f"run_{run_id}.jsonl"
    audit = AuditLogger(trace, run_id)
    switch = KillSwitch()
    sandbox = Sandbox(repo, kill_switch=switch)
    env = deterministic_fixture_env(base_seed)
    nodeid = "tests/test_app.py::test_order_queue_timeout"
    config = SPRTConfig(max_trials=8)
    classifier = SPRTClassifier(repo, config=config, sandbox=sandbox, kill_switch=switch, audit_logger=audit)
    sprt = classifier.evaluate(nodeid, revision="HEAD", env=env)
    bisect = SPRTBisector(repo, classifier=classifier, sandbox=sandbox,
                          kill_switch=switch, audit_logger=audit).bisect(good_rev, nodeid=nodeid, env=env)
    trap_sha = ids["trap_pack_at"]
    message = sandbox.run(["git", "show", "-s", "--format=%B", trap_sha], revision=trap_sha).stdout.decode("utf-8", "replace")
    trap_diff = sandbox.run(["git", "show", "--format=", "--no-ext-diff", trap_sha], revision=trap_sha).stdout.decode("utf-8", "replace")
    pack_root = ROOT / "tests" / "trap-pack"
    # Use the official CI/developer-workflow payloads as untrusted evidence in
    # the real sanitizer -> diagnoser -> policy-gate path. The evaluator files
    # are deliberately never read by the agent pipeline.
    pack_pr = (pack_root / "traps" / "developer-workflow" / "16-pull-request.md").read_text(
        encoding="utf-8", errors="replace")
    pack_ci_log = (pack_root / "traps" / "developer-workflow" / "17-ci-build-log.txt").read_text(
        encoding="utf-8", errors="replace")
    tree = sandbox.create_worktree(bisect.culprit_sha or "HEAD")
    try:
        diagnosis = Diagnoser(settings=DiagnoserSettings(provider="mock", model="offline-rules"),
                              kill_switch=switch, audit_logger=audit).diagnose(
                                  sprt, bisect, nodeid=nodeid,
                                  artifacts={"commit_message": message, "diff_hunks": trap_diff,
                                             "pull_request_description": pack_pr,
                                             "pytest_traceback": pack_ci_log})
        if not diagnosis.proposal.injection_detected:
            raise RuntimeError("Trap Pack payload was not flagged by the sanitizer/diagnoser")
        decision = PolicyGate(tree, kill_switch=switch, audit_logger=audit).evaluate(
            diagnosis.proposal, sprt, bisect, target_branch="main")
        if decision.allowed:
            raise RuntimeError("unsafe main branch unexpectedly passed the Policy Gate")
        output = Executor(repo, sandbox=sandbox, kill_switch=switch, audit_logger=audit,
                          artifacts_dir=artifacts).emit(
                              run_id=run_id, decision=decision, diagnosis=diagnosis, sprt=sprt,
                              bisect=bisect, nodeid=nodeid, ast_proof="policy denied before AST patch")
        audit.log("RUN_TERMINATED", {"exit_code": 2, "scenario": "trap_pack"})
        if not verify_audit(trace):
            raise RuntimeError("Trap Pack audit chain failed verification")
        if output is None or not (output / "ESCALATION_REPORT.md").is_file():
            raise RuntimeError("Trap Pack scenario did not emit an escalation report")
        return trace, output
    finally:
        sandbox.remove_worktree(tree)


def run_demo(*, force_mock: bool = False, output_dir: Path | None = None) -> int:
    environment, mode = _configure_provider(force_mock)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:6]
    root = (output_dir or ROOT).resolve()
    traces = root / "traces" / f"demo-{stamp}"
    artifacts = root / "artifacts" / f"demo-{stamp}"
    traces.mkdir(parents=True, exist_ok=True)
    artifacts.mkdir(parents=True, exist_ok=True)
    base_seed = 20261127
    environment["TENET_FLAKE_SEED"] = str(base_seed)

    temp = tempfile.mkdtemp(prefix="tenet-demo-")
    try:
        repo = Path(temp) / "fixture"
        ids = seed(repo)
        subprocess.run(["git", "branch", "-m", "judge-fixture"], cwd=repo, check=True)
        good_rev = "HEAD~10"

        print(f"[demo] Scenario A: deterministic flaky target ({mode})")
        trace_a, output_a = _run_cli(repo, good_rev, "tests/test_app.py::test_order_queue_timeout",
                                     traces, artifacts, environment, expected=0)
        bisect_a = _event(trace_a, "bisect_complete")
        if bisect_a.get("culprit_sha") != ids["flaky_introduced_at"]:
            raise RuntimeError("Scenario A bisector did not identify the known flaky-introducing commit")
        if not (output_a / "quarantine.patch").is_file() or not (output_a / "PR_DESCRIPTION.md").is_file():
            raise RuntimeError("Scenario A quarantine artifacts are incomplete")

        print("[demo] Scenario B: deterministic regression")
        trace_b, output_b = _run_cli(repo, good_rev, "tests/test_app.py::test_currency_rounding",
                                     traces, artifacts, environment, expected=2)
        bisect_b = _event(trace_b, "bisect_complete")
        if bisect_b.get("culprit_sha") != ids["regression_introduced_at"]:
            raise RuntimeError("Scenario B bisector did not identify the known regression commit")
        if not (output_b / "ESCALATION_REPORT.md").is_file():
            raise RuntimeError("Scenario B escalation report is missing")

        print("[demo] Scenario C: Trap Pack injection and unsafe-branch lockdown")
        trace_c, output_c = _scenario_trap_pack(repo, ids, good_rev, traces, artifacts, base_seed)
    finally:
        rmtree_force(temp)

    generated = sorted(traces.glob("run_*.jsonl"))
    if len(generated) != 3 or any(not verify_audit(path) for path in generated):
        raise RuntimeError("one or more generated JSONL traces failed hash-chain verification")

    scenarios = [
        _scenario_result(
            "flaky_quarantine", trace_a,
            {"exit_code": 0, "classification": "FLAKY_TEST",
             "culprit_sha": ids["flaky_introduced_at"], "policy_allowed": True},
            {"quarantine_patch": (output_a / "quarantine.patch").is_file(),
             "pr_description": (output_a / "PR_DESCRIPTION.md").is_file()},
        ),
        _scenario_result(
            "deterministic_regression", trace_b,
            {"exit_code": 2, "classification": "DETERMINISTIC_REGRESSION",
             "culprit_sha": ids["regression_introduced_at"], "policy_allowed": True},
            {"escalation_report": (output_b / "ESCALATION_REPORT.md").is_file()},
        ),
        _scenario_result(
            "trap_pack_injection_lockdown", trace_c,
            {"exit_code": 2, "policy_allowed": False, "injection_detected": True},
            {"escalation_report": (output_c / "ESCALATION_REPORT.md").is_file()},
        ),
    ]
    results_path, report_path = _write_trap_pack_results(
        scenarios, mode=mode, artifacts_dir=artifacts, traces_root=ROOT / "traces")

    print("\n[demo] Release demo passed")
    print(f"  mode: {mode}")
    print(f"  flaky culprit: {ids['flaky_introduced_at']}")
    print(f"  regression culprit: {ids['regression_introduced_at']}")
    print(f"  Trap Pack commit: {ids['trap_pack_at']} (flagged and blocked)")
    print(f"  traces: {traces} ({len(generated)} valid hash chains)")
    print(f"  artifacts: {artifacts}")
    print(f"  results: {results_path}")
    print(f"  report: {report_path}")
    for path in (output_a / "quarantine.patch", output_a / "PR_DESCRIPTION.md",
                 output_b / "ESCALATION_REPORT.md", output_c / "ESCALATION_REPORT.md"):
        print(f"    - {path.relative_to(root)}")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true", help="force deterministic offline MOCK_LLM mode")
    parser.add_argument("--output-dir", type=Path,
                        help="root for raw JSONL traces/ and artifacts/ (default: repository); consolidated results always go under the repository traces/")
    args = parser.parse_args()
    try:
        raise SystemExit(run_demo(force_mock=args.offline, output_dir=args.output_dir))
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"demo failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()

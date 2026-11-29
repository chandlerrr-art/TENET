"""Phase 4 orchestration and cockpit smoke verification."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.core.audit import verify_audit, verify_audit_records
from src.core.audit import AuditLogger
from src.core.sandbox import Sandbox
from src.main import build_parser, run
from src.ui.monitor import LiveMonitor
from src.core.kill_switch import KillSwitch
from src.agent.diagnoser import ActionProposal, DiagnosisReport
from src.engine.bisector import BisectResult
from src.engine.executor import Executor
from src.engine.sprt import SPRTResult
from src.security.policy_gate import PolicyDecision, PolicyGate


def _repo(path: Path, *, fail_target: bool = False) -> None:
    path.mkdir()
    subprocess.run(["git", "init", "-q", "-b", "fixture"], cwd=path, check=True)
    (path / "tests").mkdir()
    assertion = "assert False, 'reproduced failure'" if fail_target else "assert True"
    (path / "tests" / "test_ok.py").write_text(f"import pytest\n\ndef test_ok():\n    {assertion}\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=path, check=True)
    subprocess.run(["git", "-c", "user.name=fixture", "-c", "user.email=f@example.invalid",
                    "commit", "-qm", "baseline"], cwd=path, check=True)


def test_phase4_healthy_cli_writes_valid_audit_and_streams(tmp_path: Path, monkeypatch) -> None:
    import src.main as main_module

    repo = tmp_path / "repo"
    _repo(repo)
    monkeypatch.setenv("MOCK_LLM", "true")
    args = build_parser().parse_args(["--repo", str(repo), "--test", "tests/test_ok.py::test_ok",
                                      "--traces-dir", str(tmp_path / "traces"),
                                      "--artifacts-dir", str(tmp_path / "artifacts"), "--no-tui"])
    assert run(args) == 0
    traces = list((tmp_path / "traces").glob("*.jsonl"))
    assert len(traces) == 1 and verify_audit(traces[0])
    records = [json.loads(line) for line in traces[0].read_text(encoding="utf-8").splitlines()]
    events = [record["event_type"] for record in records]
    assert "RUN_COMPLETED_HEALTHY" in events
    assert {"RUN_STARTED", "TEST_TARGET_SELECTED", "SANDBOX_CREATED",
            "SANDBOX_EXECUTION_STARTED", "SANDBOX_EXECUTION_COMPLETED", "sprt_start",
            "sprt_trial", "sprt_decision", "RUN_TERMINATED"} <= set(events)
    assert all(record["run_id"] == records[0]["run_id"] for record in records)
    assert [record["monotonic_ns"] for record in records] == sorted(record["monotonic_ns"] for record in records)
    assert all("failure_snippets" not in record["payload"] for record in records)
    assert len(list((tmp_path / "traces").glob("run_*.jsonl"))) == 1
    result_dir = next(path for path in (main_module.TENET_ROOT / "traces").glob("run_*") if path.is_dir())
    result_path = next(result_dir.glob("results_*.json"))
    report_path = next(result_dir.glob("report_*.md"))
    result = json.loads(result_path.read_text(encoding="utf-8"))
    assert result["run_id"] == records[0]["run_id"]
    assert result["events"] == records
    assert result["audit"]["hash_chain_valid"] and verify_audit_records(result["events"])
    assert result["audit"]["embedded_hash_chain_valid"]
    assert result["status"] == "completed"
    assert result_path.stem.removeprefix("results_") == report_path.stem.removeprefix("report_")
    assert result["audit"]["event_count"] == len(records)
    report = report_path.read_text(encoding="utf-8")
    assert "# TENET Execution Report" in report
    assert "## Scenario outcomes" in report


def test_monitor_plain_fallback_tracks_pipeline_and_sanitized_event(tmp_path: Path) -> None:
    import io
    stream = io.StringIO()
    monitor = LiveMonitor(run_id="run1", repository="repo", nodeid="tests/test_x.py::test_x",
                          provider="mock", model="offline", kill_switch=KillSwitch(), no_tui=True, stream=stream)
    with monitor:
        monitor.stage("SPRT", "RUNNING")
        monitor.event({"timestamp": "now", "event_type": "SPRT_DECISION", "entry_hash": "a" * 64,
                       "payload": {"untrusted": "text"}})
        assert stream.getvalue() == ""
    assert monitor.stages["SPRT"] == "RUNNING"
    assert "untrusted" not in stream.getvalue()
    monitor.finish(status="completed", exit_code=0, trace_path="trace.jsonl",
                   results_path="results.json", report_path="report.md")
    assert "SPRT" in stream.getvalue() and "trace.jsonl" in stream.getvalue()


def test_policy_approved_quarantine_emits_patch_and_commits_isolated_branch(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _repo(repo, fail_target=True)
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
    switch = KillSwitch()
    audit = AuditLogger(tmp_path / "trace.jsonl", "executor-test")
    sandbox = Sandbox(repo, kill_switch=switch)
    tree = sandbox.create_worktree(sha)
    try:
        sprt = SPRTResult("FLAKY_TEST", 6, 4, 2, 1/3, 3.0, 2.9, -2.9, True, "mixed outcomes", True)
        bisect = BisectResult(sha, None, "baseline", "fixture", "tests/test_ok.py | 2 +", (), 2, "FLAKY_TEST")
        proposal = ActionProposal(root_cause_summary="Timing race observed.", failure_pattern="TIMING_RACE",
                                  confidence=0.9, recommended_action="QUARANTINE_FLAKY_TEST",
                                  target_test_file="tests/test_ok.py", target_function_name="test_ok",
                                  quarantine_reason="Intermittent timing race.", injection_detected=False)
        diagnosis = DiagnosisReport(proposal=proposal, provider="mock", model="offline-rules", prompt_tokens=10,
                                    completion_tokens=10, estimated_cost_usd=0, pricing_configured=False,
                                    usage_approximated=True, attempts=1, injection_indicators=[])
        decision = PolicyGate(tree, kill_switch=switch, audit_logger=audit).evaluate(
            proposal, sprt, bisect, target_branch="agent/quarantine-e2e")
        assert decision.allowed
        before = subprocess.check_output(["git", "branch", "--show-current"], cwd=repo, text=True).strip()
        output = Executor(repo, sandbox=sandbox, kill_switch=switch, audit_logger=audit,
                          artifacts_dir=tmp_path / "artifacts").emit(
                              run_id="e2e", decision=decision, diagnosis=diagnosis, sprt=sprt, bisect=bisect,
                              nodeid="tests/test_ok.py::test_ok", ast_proof="AST verified")
        assert output is not None
        assert (output / "quarantine.patch").is_file() and (output / "PR_DESCRIPTION.md").is_file()
        assert "xfail" in (output / "quarantine.patch").read_text(encoding="utf-8")
        assert subprocess.check_output(["git", "branch", "--show-current"], cwd=repo, text=True).strip() == before
        assert subprocess.check_output(["git", "branch", "--list", "agent/quarantine-e2e"], cwd=repo, text=True).strip()
    finally:
        sandbox.remove_worktree(tree)


def test_regression_escalates_without_creating_branch(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _repo(repo)
    switch, audit = KillSwitch(), AuditLogger(tmp_path / "trace.jsonl", "escalation-test")
    sandbox = Sandbox(repo, kill_switch=switch)
    sprt = SPRTResult("DETERMINISTIC_REGRESSION", 4, 0, 4, 1.0, -10.0, 2.9, -2.9,
                      True, "all trials failed", True)
    bisect = BisectResult("c" * 40, "b" * 40, "regression", "fixture", "app.py | 1 +", (), 3,
                          "DETERMINISTIC_REGRESSION", ("AssertionError",))
    proposal = ActionProposal(root_cause_summary="Deterministic logic regression.", failure_pattern="LOGIC_REGRESSION",
                              confidence=0.95, recommended_action="ESCALATE_REGRESSION",
                              target_test_file="tests/test_ok.py", target_function_name="test_ok",
                              quarantine_reason="Escalate for review.", injection_detected=True)
    diagnosis = DiagnosisReport(proposal=proposal, provider="mock", model="offline-rules", prompt_tokens=1,
                                completion_tokens=1, estimated_cost_usd=0, pricing_configured=False,
                                usage_approximated=True, attempts=1, injection_indicators=["instruction_override"])
    executor = Executor(repo, sandbox=sandbox, kill_switch=switch, audit_logger=audit,
                        artifacts_dir=tmp_path / "artifacts")
    output = executor.emit(run_id="regression", decision=PolicyDecision(
        allowed=True, violations=[], target_branch=None, unified_diff=None), diagnosis=diagnosis,
        sprt=sprt, bisect=bisect, nodeid="tests/test_ok.py::test_ok", ast_proof="not applicable")
    assert output is not None and (output / "ESCALATION_REPORT.md").is_file()
    assert "instruction_override" not in (output / "ESCALATION_REPORT.md").read_text(encoding="utf-8")
    assert not subprocess.check_output(["git", "branch", "--list", "agent/quarantine-*"], cwd=repo, text=True).strip()


def test_kill_switch_interrupts_orchestrator_and_closes_trace(tmp_path: Path, monkeypatch) -> None:
    import src.main as main_module

    repo = tmp_path / "repo"
    _repo(repo, fail_target=True)
    monkeypatch.setenv("MOCK_LLM", "true")
    def abort_bisect(self, *_args, **_kwargs):
        self.kill_switch.trigger("test interruption")
        return BisectResult(None, None, None, None, "", (), 1, "ABORTED_BY_KILL_SWITCH")
    monkeypatch.setattr(main_module.SPRTBisector, "bisect", abort_bisect)
    args = build_parser().parse_args(["--repo", str(repo), "--test", "tests/test_ok.py::test_ok",
                                      "--traces-dir", str(tmp_path / "traces"),
                                      "--artifacts-dir", str(tmp_path / "artifacts"), "--no-tui"])
    assert run(args) == 130
    trace = next((tmp_path / "traces").glob("*.jsonl"))
    records = [json.loads(line) for line in trace.read_text(encoding="utf-8").splitlines()]
    assert verify_audit(trace)
    assert "ABORTED_BY_KILL_SWITCH" in [record["event_type"] for record in records]
    assert records[-1]["event_type"] == "RUN_TERMINATED"
    import src.main as main_module
    result_dir = next(path for path in (main_module.TENET_ROOT / "traces").glob("run_*") if path.is_dir())
    result = json.loads(next(result_dir.glob("results_*.json")).read_text(encoding="utf-8"))
    assert result["status"] == "aborted" and result["exit_code"] == 130
    assert result["audit"]["embedded_hash_chain_valid"]
    assert not (tmp_path / "artifacts").exists()

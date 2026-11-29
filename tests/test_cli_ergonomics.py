import io
import json
import re
import subprocess
from pathlib import Path

import pytest

from src.main import build_parser, check_protected_branch
from src.main import _discover, run
from src.core.audit import verify_audit
from src.core.kill_switch import KillSwitch
from src.core.sandbox import Sandbox
from src.engine.sprt import SPRTClassifier, SPRTConfig
from src.ui.monitor import LiveMonitor


def make_repo(path: Path, branch: str) -> Path:
    path.mkdir()
    subprocess.run(["git", "init", "-b", branch, str(path)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                    "commit", "--allow-empty", "-m", "initial"], check=True, capture_output=True)
    return path


@pytest.mark.parametrize("branch", ["main", "master"])
def test_preflight_rejects_protected_branch(tmp_path: Path, branch: str) -> None:
    repo = make_repo(tmp_path / branch, branch)
    with pytest.raises(RuntimeError, match="git checkout -b ci/runner"):
        check_protected_branch(repo)


def test_preflight_rejects_detached_protected_tip_and_supports_override(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "repo", "main")
    subprocess.run(["git", "-C", str(repo), "checkout", "--detach"], check=True, capture_output=True)
    with pytest.raises(RuntimeError, match="protected branch 'main'"):
        check_protected_branch(repo)
    check_protected_branch(repo, allow=True)


def test_nodeid_alias_error_points_to_test(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        build_parser().parse_args(["--repo", ".", "--nodeid", "tests/x.py::test_x"])
    assert "use --test instead of --nodeid" in capsys.readouterr().err


def _drive_monitor(monitor: LiveMonitor, classification: str, *, allowed: bool | None,
                   interrupted: bool = False) -> tuple[str, int]:
    monitor.stage("SANDBOX", "DONE")
    monitor.stage("SPRT", "RUNNING")
    monitor.event({"timestamp": "now", "event_type": "sprt_trial", "entry_hash": "a" * 64,
                   "payload": {"trial": 4, "passes": 2, "failures": 2, "llr": -3.2,
                               "lower_bound": -2.9, "upper_bound": 2.9}})
    monitor.event({"timestamp": "now", "event_type": "sprt_decision", "entry_hash": "b" * 64,
                   "payload": {"classification": classification, "trials_run": 4, "passes": 2,
                               "failures": 2, "log_likelihood_ratio": -3.2}})
    monitor.stage("SPRT", "DONE")
    if classification == "HEALTHY":
        for stage in ("BISECT", "SANITIZE & DIAGNOSE", "POLICY GATE", "ARTIFACT EMIT"):
            monitor.stage(stage, "BLOCKED")
        return "completed", 0

    monitor.stage("BISECT", "RUNNING")
    monitor.event({"timestamp": "now", "event_type": "bisect_probe", "entry_hash": "c" * 64,
                   "payload": {"commit_sha": "1234567890abcdef", "decision": classification}})
    monitor.event({"timestamp": "now", "event_type": "bisect_complete", "entry_hash": "d" * 64,
                   "payload": {"classification": classification, "culprit_sha": "1234567890abcdef",
                               "probes_executed": 1, "reason": "fixture result"}})
    monitor.stage("BISECT", "DONE")
    if interrupted:
        monitor.stage("SANITIZE & DIAGNOSE", "ABORTED")
        monitor.event({"timestamp": "now", "event_type": "ABORTED_BY_KILL_SWITCH",
                       "entry_hash": "e" * 64, "payload": {"reason": "fixture interruption"}})
        return "interrupted", 130

    monitor.stage("SANITIZE & DIAGNOSE", "DONE")
    monitor.event({"timestamp": "now", "event_type": "LLM_DIAGNOSIS", "entry_hash": "f" * 64,
                   "payload": {"recommended_action": "QUARANTINE_FLAKY_TEST",
                               "failure_pattern": "TIMING_RACE", "confidence": 0.9}})
    monitor.stage("POLICY GATE", "DONE" if allowed else "BLOCKED")
    monitor.event({"timestamp": "now", "event_type": "POLICY_GATE_DECISION", "entry_hash": "1" * 64,
                   "payload": {"allowed": allowed, "violations": [] if allowed else ["fixture block"]}})
    if allowed and classification != "DETERMINISTIC_REGRESSION":
        monitor.stage("ARTIFACT EMIT", "DONE")
        return "completed", 0
    return "blocked", 2


@pytest.mark.parametrize(("classification", "allowed", "interrupted", "expected_status"), [
    ("HEALTHY", None, False, "COMPLETED"),
    ("FLAKY_TEST", True, False, "COMPLETED"),
    ("DETERMINISTIC_REGRESSION", True, False, "BLOCKED"),
    ("FLAKY_TEST", False, False, "BLOCKED"),
    ("FLAKY_TEST", None, True, "INTERRUPTED"),
])
def test_no_tui_renders_one_rich_summary_for_all_outcomes(
        classification: str, allowed: bool | None, interrupted: bool, expected_status: str) -> None:
    stream = io.StringIO()
    monitor = LiveMonitor(run_id="run-123", repository="repo", nodeid="tests/test_x.py::test_x",
                          provider="mock", model="offline", kill_switch=KillSwitch(),
                          no_tui=True, stream=stream)
    with monitor:
        status, code = _drive_monitor(monitor, classification, allowed=allowed, interrupted=interrupted)
        assert stream.getvalue() == ""  # no repeated snapshots in static mode
    monitor.finish(status=status, exit_code=code, trace_path="trace.jsonl",
                   results_path="results.json", report_path="report.md")
    output = stream.getvalue()
    assert "TENET" in output and "Execution stages" in output
    assert classification in output and expected_status in output
    assert "trace.jsonl" in output and "results.json" in output and "report.md" in output
    assert ("1234567890abcdef" in output) if classification != "HEALTHY" else ("SKIPPED" in output)
    assert "untrusted" not in output


def test_interactive_live_dashboard_updates_and_shows_final_paths(monkeypatch) -> None:
    class TTYStringIO(io.StringIO):
        def isatty(self) -> bool:
            return True

    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setenv("TERM", "xterm-256color")
    stream = TTYStringIO()
    monitor = LiveMonitor(run_id="interactive-1", repository="repo", nodeid="tests/test_x.py::test_x",
                          provider="mock", model="offline", kill_switch=KillSwitch(), stream=stream)
    with monitor:
        assert monitor.interactive
        monitor.stage("SPRT", "RUNNING")
        monitor.event({"timestamp": "now", "event_type": "sprt_trial", "entry_hash": "a" * 64,
                       "payload": {"trial": 1, "passes": 1, "failures": 0, "llr": 0.3}})
        monitor.event({"timestamp": "now", "event_type": "sprt_decision", "entry_hash": "b" * 64,
                       "payload": {"classification": "HEALTHY", "trials_run": 1, "passes": 1,
                                   "failures": 0, "log_likelihood_ratio": 0.3}})
    monitor.finish(status="completed", exit_code=0, trace_path="trace.jsonl",
                   results_path="results.json", report_path="report.md")
    output = re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]", "", stream.getvalue())
    assert "TENET" in output and "Repository" in output and "test_x.py::test_x" in output
    assert "1 trials" in output and "HEALTHY" in output
    assert "trace.jsonl" in output and "results.json" in output and "report.md" in output


def test_ci_tty_uses_static_rich_summary(monkeypatch) -> None:
    class TTYStringIO(io.StringIO):
        def isatty(self) -> bool:
            return True

    monkeypatch.setenv("CI", "true")
    monkeypatch.setenv("TERM", "xterm-256color")
    stream = TTYStringIO()
    monitor = LiveMonitor(run_id="ci-1", repository="repo", nodeid="tests/test_x.py::test_x",
                          provider="mock", model="offline", kill_switch=KillSwitch(), stream=stream)
    with monitor:
        assert not monitor.interactive
        monitor.stage("SPRT", "DONE")
        assert stream.getvalue() == ""
    monitor.finish(status="completed", exit_code=0, trace_path="trace.jsonl",
                   results_path="results.json", report_path="report.md")
    output = stream.getvalue()
    assert "TENET" in output and "SPRT" in output and "trace.jsonl" in output


def test_python_option_parses_as_path(tmp_path: Path) -> None:
    runner = tmp_path / "python.exe"
    runner.touch()
    args = build_parser().parse_args(["--repo", str(tmp_path), "--python", str(runner)])
    assert args.python == runner


def test_run_records_missing_python_failure(tmp_path: Path, capsys) -> None:
    import src.main as main_module

    repo = tmp_path / "repo"
    repo.mkdir()
    args = build_parser().parse_args(["--repo", str(repo), "--python", str(tmp_path / "missing-python")])
    assert run(args) == 1
    assert "test runner Python executable does not exist or is not a file" in " ".join(capsys.readouterr().err.split())
    assert not (repo / ".tenet" / "traces").exists()
    result_dir = next(path for path in (main_module.TENET_ROOT / "traces").glob("run_*") if path.is_dir())
    result = json.loads(next(result_dir.glob("results_*.json")).read_text(encoding="utf-8"))
    assert result["status"] == "failed"
    assert any(event["event_type"] == "RUN_FAILED" for event in result["events"])
    trace = Path(result["audit"]["jsonl_path"])
    assert verify_audit(trace) and result["audit"]["embedded_hash_chain_valid"]


def test_discovery_and_sprt_use_custom_python(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    custom_python = tmp_path / "repo-python"
    custom_python.touch()
    sandbox = Sandbox(tmp_path, python_executable=custom_python)
    observed: list[list[str]] = []

    def discovery_run(command, **_kwargs):
        observed.append(list(command))
        return subprocess.CompletedProcess(command, 0, b"tests/test_x.py::test_x FAILED\n", b"")

    monkeypatch.setattr(sandbox, "run", discovery_run)
    assert _discover(sandbox, tmp_path, custom_python) == "tests/test_x.py::test_x"

    def probe_run(command, **_kwargs):
        observed.append(list(command))
        return subprocess.CompletedProcess(command, 0, b"", b"")

    monkeypatch.setattr(sandbox, "run", probe_run)
    classifier = SPRTClassifier(tmp_path, sandbox=sandbox, config=SPRTConfig(max_trials=1, min_trials=1))
    classifier.evaluate("tests/test_x.py::test_x")
    assert len(observed) == 2
    assert all(command[0] == str(custom_python.resolve()) and command[1:3] == ["-m", "pytest"]
               for command in observed)

import io
import json
import subprocess
from pathlib import Path

import pytest

from src.main import build_parser, check_protected_branch
from src.main import _discover, run
from src.core.audit import verify_audit
from src.core.sandbox import Sandbox
from src.engine.sprt import SPRTClassifier, SPRTConfig
from src.ui.monitor import LiveMonitor
from rich.console import Console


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


def test_no_tui_streams_json_and_empty_telemetry_is_clean() -> None:
    stream = io.StringIO()
    monitor = LiveMonitor(run_id="r1", repository="repo", nodeid="auto-discover", provider="mock",
                          model="offline", kill_switch=type("Switch", (), {"status": "ARMED", "aborted": False})(),
                          no_tui=True, stream=stream)
    monitor.refresh()
    rows = [json.loads(line) for line in stream.getvalue().splitlines()]
    assert len(rows) == 1
    assert rows[0]["telemetry"] == {}
    assert rows[0]["latest_event"] is None
    rendered = io.StringIO()
    Console(file=rendered, width=120).print(monitor._render())
    assert "No telemetry yet" in rendered.getvalue()


def test_render_header_layout_has_seven_rows() -> None:
    monitor = LiveMonitor(run_id="r1", repository="repo", nodeid="test", provider="mock", model="offline",
                          kill_switch=type("Switch", (), {"status": "ARMED", "aborted": False})(), no_tui=True)
    layout = monitor._render()
    assert layout.children[0].size == 7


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
    assert "test runner Python executable does not exist or is not a file" in capsys.readouterr().err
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

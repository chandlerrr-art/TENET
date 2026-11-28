import io
import json
import subprocess
from pathlib import Path

import pytest

from src.main import build_parser, check_protected_branch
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

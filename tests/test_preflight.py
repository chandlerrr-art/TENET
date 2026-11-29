"""Regression checks for external-repo hardening: interpreter, git range, output isolation, audit."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from src.core import preflight
from src.core.audit import verify_audit
from src.main import build_parser, classify_failure, run


def _git(path: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(path), "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
                   check=True, capture_output=True)


def make_repo(path: Path, commits: int = 3, branch: str = "ci/work") -> Path:
    path.mkdir(parents=True)
    subprocess.run(["git", "init", "-q", "-b", branch, str(path)], check=True)
    (path / "tests").mkdir()
    (path / "tests" / "test_ok.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    for index in range(commits):
        (path / f"f{index}.txt").write_text(str(index), encoding="utf-8")
        _git(path, "add", ".")
        _git(path, "commit", "-q", "-m", f"c{index}")
    return path


def fake_venv_python(repo: Path) -> Path:
    rel = Path(".venv") / ("Scripts" if os.name == "nt" else "bin") / ("python.exe" if os.name == "nt" else "python")
    target = repo / rel
    target.parent.mkdir(parents=True)
    target.write_text("", encoding="utf-8")
    return target


# ------------------------------------------------------------------ interpreter resolution
def test_target_venv_is_preferred_over_host_and_not_symlink_resolved(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "repo")
    venv_python = fake_venv_python(repo)
    chosen, source = preflight.resolve_target_python(repo)
    assert source == "target-venv" and chosen == venv_python


def test_explicit_python_wins_over_venv(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "repo")
    fake_venv_python(repo)
    explicit = tmp_path / "other-python"
    chosen, source = preflight.resolve_target_python(repo, explicit)
    assert source == "--python" and chosen == explicit


def test_falls_back_to_host_without_venv(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "repo")
    assert preflight.resolve_target_python(repo) == (Path(sys.executable), "host")


def test_python_without_pytest_is_an_environment_error(tmp_path: Path) -> None:
    script = tmp_path / "fake-python"
    script.write_text("#!/bin/sh\necho 'ModuleNotFoundError: pytest' >&2\nexit 1\n", encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    if os.name == "nt":
        pytest.skip("shell-script fake interpreter is POSIX only")
    with pytest.raises(preflight.PreflightError) as info:
        preflight.check_python_has_pytest(script)
    assert info.value.category == preflight.ENVIRONMENT and "--python" in str(info.value)


# ------------------------------------------------------------------ repo / revision validation
def test_rejects_non_git_directory(tmp_path: Path) -> None:
    plain = tmp_path / "plain"
    plain.mkdir()
    with pytest.raises(preflight.PreflightError) as info:
        preflight.validate_repository(plain)
    assert info.value.category == preflight.CONFIG


@pytest.mark.parametrize("rev", ["does-not-exist", "HEAD~99", "--upload-pack=x", ""])
def test_invalid_good_rev_is_a_git_range_error(tmp_path: Path, rev: str) -> None:
    repo = make_repo(tmp_path / "repo")
    with pytest.raises(preflight.PreflightError) as info:
        preflight.validate_good_rev(repo, rev)
    assert info.value.category == preflight.GIT_RANGE


def test_good_rev_equal_to_head_is_rejected_and_valid_ancestor_resolves(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "repo")
    with pytest.raises(preflight.PreflightError, match="HEAD itself"):
        preflight.validate_good_rev(repo, "HEAD")
    sha = preflight.validate_good_rev(repo, "HEAD~1")
    assert len(sha) == 40


# ------------------------------------------------------------------ CLI end to end
def test_bad_good_rev_fails_before_any_test_runs_and_audit_is_valid(tmp_path: Path, monkeypatch, capsys) -> None:
    repo = make_repo(tmp_path / "repo")
    monkeypatch.setenv("MOCK_LLM", "true")
    traces = tmp_path / "traces"
    args = build_parser().parse_args(["--repo", str(repo), "--good-rev", "nope", "--test", "tests/test_ok.py::test_ok",
                                      "--traces-dir", str(traces), "--artifacts-dir", str(tmp_path / "a"), "--no-tui"])
    assert run(args) == 1
    err = capsys.readouterr().err
    assert "[git-range]" in err
    trace = next(traces.glob("run_*.jsonl"))
    events = [json.loads(line)["event_type"] for line in trace.read_text(encoding="utf-8").splitlines()]
    assert "RUN_FAILED" in events and "PREFLIGHT_OK" not in events
    assert not any(event.lower().startswith("sprt") for event in events), "no test may run on a bad --good-rev"
    assert verify_audit(trace)


def test_default_outputs_never_land_inside_target_repo(tmp_path: Path, monkeypatch) -> None:
    import src.main as main_module

    repo = make_repo(tmp_path / "repo")
    state = tmp_path / "state"
    monkeypatch.setenv("LOCALAPPDATA", str(state))
    monkeypatch.setenv("XDG_STATE_HOME", str(state))
    monkeypatch.setenv("MOCK_LLM", "true")
    args = build_parser().parse_args(["--repo", str(repo), "--test", "tests/test_ok.py::test_ok", "--no-tui"])
    assert run(args) == 0
    status = subprocess.run(["git", "-C", str(repo), "status", "--porcelain", "--untracked-files=all"],
                            capture_output=True, text=True, check=True).stdout
    assert status.strip() == "", f"target repo was dirtied:\n{status}"
    traces = list((main_module.TENET_ROOT / "traces").glob("run_*.jsonl"))
    assert traces and all(verify_audit(path) for path in traces)
    assert not (state / "tenet" / "runs").exists()
    run_dirs = list((main_module.TENET_ROOT / "traces").glob("run_20*"))
    assert len(run_dirs) == 1
    assert {path.name for path in run_dirs[0].iterdir()} == {
        next(run_dirs[0].glob("results_*.json")).name,
        next(run_dirs[0].glob("report_*.md")).name,
    }


def test_audit_records_which_python_ran(tmp_path: Path, monkeypatch) -> None:
    repo = make_repo(tmp_path / "repo")
    monkeypatch.setenv("MOCK_LLM", "true")
    traces = tmp_path / "traces"
    args = build_parser().parse_args(["--repo", str(repo), "--test", "tests/test_ok.py::test_ok", "--dry-run",
                                      "--traces-dir", str(traces), "--artifacts-dir", str(tmp_path / "a"), "--no-tui"])
    assert run(args) == 0
    trace = next(traces.glob("run_*.jsonl"))
    started = next(json.loads(line) for line in trace.read_text(encoding="utf-8").splitlines()
                   if json.loads(line)["event_type"] == "RUN_STARTED")
    assert started["payload"]["python"] == str(Path(sys.executable)) and started["payload"]["python_source"] == "host"
    assert verify_audit(trace)


def test_dry_run_with_custom_dirs_returns_zero_and_emits_nothing_in_repo(tmp_path: Path, monkeypatch) -> None:
    repo = make_repo(tmp_path / "repo")
    monkeypatch.setenv("MOCK_LLM", "true")
    args = build_parser().parse_args(["--repo", str(repo), "--test", "tests/test_ok.py::test_ok", "--dry-run",
                                      "--traces-dir", str(tmp_path / "t"), "--artifacts-dir", str(tmp_path / "a"),
                                      "--no-tui"])
    assert run(args) == 0
    assert not (repo / ".tenet").exists() and not (repo / "traces").exists()


# ------------------------------------------------------------------ helpers
def test_classify_failure_categories() -> None:
    from src.engine.bisector import BisectError
    from src.engine.sprt import ProbeError, TargetNotFound
    assert classify_failure(BisectError("x")) == preflight.GIT_RANGE
    assert classify_failure(ProbeError("x")) == preflight.ENVIRONMENT
    assert classify_failure(TargetNotFound("x")) == preflight.TARGET
    assert classify_failure(ValueError("x")) == preflight.CONFIG
    assert classify_failure(KeyError("x")) == preflight.INTERNAL


def test_rmtree_force_deletes_read_only_git_objects(tmp_path: Path) -> None:
    tree = tmp_path / "fixture" / ".git" / "objects" / "pack"
    tree.mkdir(parents=True)
    pack = tree / "pack-1.idx"
    pack.write_text("x", encoding="utf-8")
    pack.chmod(stat.S_IREAD)
    tree.chmod(stat.S_IREAD | stat.S_IEXEC)
    try:
        preflight.rmtree_force(tmp_path / "fixture")
    finally:
        if (tmp_path / "fixture").exists():
            tree.chmod(0o700)
    assert not (tmp_path / "fixture").exists()


def test_default_output_root_is_tenet_installation_root(tmp_path: Path) -> None:
    repo = tmp_path / "007"
    repo.mkdir()
    root = preflight.default_output_root(repo)
    assert not preflight.is_inside(root, repo)
    assert root == Path(preflight.__file__).resolve().parents[2]
    assert root != repo


def test_protected_branch_is_a_config_problem_not_internal(tmp_path: Path, monkeypatch, capsys) -> None:
    repo = make_repo(tmp_path / "repo", branch="main")
    monkeypatch.setenv("MOCK_LLM", "true")
    args = build_parser().parse_args(["--repo", str(repo), "--test", "tests/test_ok.py::test_ok",
                                      "--traces-dir", str(tmp_path / "t"), "--artifacts-dir", str(tmp_path / "a"),
                                      "--no-tui"])
    assert run(args) == 1
    err = capsys.readouterr().err
    assert "[config]" in err and "protected branch" in err and "[internal]" not in err


# ------------------------------------------------------------------ auto-discovery against REAL pytest
def _repo_with_tests(tmp_path: Path, body: str) -> Path:
    repo = make_repo(tmp_path / "repo")
    (repo / "tests" / "test_a.py").write_text(body, encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "tests")
    return repo


def test_discover_finds_failure_in_real_pytest_output(tmp_path: Path) -> None:
    from src.core.sandbox import Sandbox
    from src.main import _discover
    repo = _repo_with_tests(tmp_path, "def test_good():\n    assert True\n\ndef test_bad():\n    assert False\n")
    assert _discover(Sandbox(repo), repo) == "tests/test_a.py::test_bad"


def test_discover_handles_parametrized_ids_with_spaces(tmp_path: Path) -> None:
    from src.core.sandbox import Sandbox
    from src.main import _discover
    repo = _repo_with_tests(
        tmp_path, "import pytest\n@pytest.mark.parametrize('x', ['a b'])\ndef test_p(x):\n    assert False\n")
    assert _discover(Sandbox(repo), repo) == "tests/test_a.py::test_p[a b]"


def test_discover_reports_collection_error_as_environment(tmp_path: Path) -> None:
    from src.core.sandbox import Sandbox
    from src.main import _discover
    repo = _repo_with_tests(tmp_path, "import module_that_does_not_exist\n\ndef test_x():\n    pass\n")
    with pytest.raises(preflight.PreflightError) as info:
        _discover(Sandbox(repo), repo)
    assert info.value.category == preflight.ENVIRONMENT
    assert "module_that_does_not_exist" in str(info.value), "must show pytest's actual error, not hide it"


def test_discover_says_nothing_to_triage_when_everything_passes(tmp_path: Path) -> None:
    from src.core.sandbox import Sandbox
    from src.main import _discover
    repo = _repo_with_tests(tmp_path, "def test_ok():\n    assert True\n")
    with pytest.raises(RuntimeError, match="nothing to triage"):
        _discover(Sandbox(repo), repo)


@pytest.mark.parametrize("text,expected", [
    ("FAILED tests/a.py::test_x - assert False\n", "tests/a.py::test_x"),
    ("ERROR tests/a.py::test_x - fixture error\n", "tests/a.py::test_x"),
    ("tests/a.py::test_x FAILED\n", "tests/a.py::test_x"),
    ("ERROR tests/a.py - ImportError\n", None),
    ("", None),
])
def test_parse_failing_nodeid(text: str, expected) -> None:
    from src.main import parse_failing_nodeid
    assert parse_failing_nodeid(text) == expected

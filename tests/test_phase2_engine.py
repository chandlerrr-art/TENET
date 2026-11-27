"""Statistical and integration checks for Phase 2 commit localization."""
from __future__ import annotations

import json
import os
import random
import shutil
import stat
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Mapping

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.core.audit import AuditLogger, verify_audit
from src.core.kill_switch import KillSwitch
from src.core.sandbox import Sandbox
from src.engine.bisector import SPRTBisector
from src.engine.sprt import SPRTClassifier, SPRTConfig, TargetNotFound


def _remove_test_tree(path: Path) -> None:
    def retry(function: object, name: str, _error: object) -> None:
        target = Path(name)
        for attempt in range(20):
            try:
                target.chmod(target.stat().st_mode | stat.S_IWRITE)
                function(name)  # type: ignore[operator]
                return
            except PermissionError:
                if attempt == 19:
                    raise
                time.sleep(0.1)
    shutil.rmtree(path, onerror=retry)


def _seed_repo(request: pytest.FixtureRequest) -> tuple[Path, dict[str, str]]:
    # Keep the repository path short for Windows Git worktree admin paths.
    container = ROOT / f".phase2-fixture-{uuid.uuid4().hex[:10]}"
    target = container / "fixture"
    request.addfinalizer(lambda: _remove_test_tree(container) if container.exists() else None)
    output = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "seed_fixture_repo.py"), str(target)],
        text=True, capture_output=True, check=True,
    ).stdout
    return target, dict(line.split("=", 1) for line in output.splitlines() if "=" in line)


def _flaky_trial_env(trial: int) -> Mapping[str, str]:
    """Stable 8/24 Bernoulli outcomes, interleaved to exercise statistical logic."""
    desired_failure = (trial - 1) % 3 == 0
    seed = next(seed for seed in range(100_000)
                if (random.Random(seed).random() < 0.35) == desired_failure)
    # Offset each trial's search so failures/passes use distinct reproducible seeds.
    seed += trial * 100_003
    while (random.Random(seed).random() < 0.35) != desired_failure:
        seed += 1
    return {"FLAKEGUARD_FLAKE_SEED": str(seed)}


class _FixedSandbox:
    def __init__(self, results: list[int], kill_switch: KillSwitch) -> None:
        self.results = results
        self.calls = 0
        self.kill_switch = kill_switch

    def run(self, command: list[str], **_kwargs: object) -> subprocess.CompletedProcess[bytes]:
        code = self.results[min(self.calls, len(self.results) - 1)]
        self.calls += 1
        output = b"1 passed" if code == 0 else b"FAILED tests/test_x.py::test_x - assertion failed"
        return subprocess.CompletedProcess(command, code, output, b"")


def test_wald_bounds_validation_and_early_stopping(tmp_path: Path) -> None:
    config = SPRTConfig(p1=0.01, p0=0.35, alpha=0.05, beta=0.1, max_trials=20, min_trials=6)
    assert config.lower_bound == pytest.approx(__import__("math").log(0.1 / 0.95))
    assert config.upper_bound == pytest.approx(__import__("math").log(0.9 / 0.05))
    with pytest.raises(ValueError):
        SPRTConfig(p1=0.4, p0=0.3)
    with pytest.raises(ValueError):
        SPRTConfig(alpha=0.5)

    switch = KillSwitch()
    sandbox = _FixedSandbox([0], switch)
    classifier = SPRTClassifier(tmp_path, config=config, sandbox=sandbox, kill_switch=switch)
    result = classifier.evaluate("tests/test_x.py::test_x")
    assert result.classification == "HEALTHY"
    assert result.stopped_early and result.conclusive
    assert result.trials_run < config.max_trials
    assert sandbox.calls == result.trials_run


def test_sprt_separates_flaky_and_deterministic_and_rejects_missing_nodeid(
    request: pytest.FixtureRequest, tmp_path: Path
) -> None:
    repo, commits = _seed_repo(request)
    classifier = SPRTClassifier(repo, config=SPRTConfig(max_trials=8, min_trials=4))
    flaky = classifier.evaluate("tests/test_app.py::test_order_queue_timeout",
                                revision=commits["flaky_introduced_at"], env=_flaky_trial_env)
    assert flaky.classification == "FLAKY_TEST"
    assert flaky.failures > 0 and flaky.passes > 0 and flaky.conclusive
    deterministic = classifier.evaluate("tests/test_app.py::test_currency_rounding",
                                        revision=commits["regression_introduced_at"])
    assert deterministic.classification == "DETERMINISTIC_REGRESSION"
    assert deterministic.failures == deterministic.trials_run
    assert deterministic.failure_snippets
    with pytest.raises(TargetNotFound):
        classifier.evaluate("tests/test_app.py::test_not_present",
                            revision=commits["head"])


def test_bisector_finds_flaky_and_deterministic_introducing_commits(
    request: pytest.FixtureRequest, tmp_path: Path
) -> None:
    repo, commits = _seed_repo(request)
    trace = tmp_path / "trace.jsonl"
    audit = AuditLogger(trace, "phase2-bisect")
    config = SPRTConfig(p1=0.1, p0=0.35, beta=0.2, max_trials=8, min_trials=4)
    flaky_classifier = SPRTClassifier(repo, config=config, audit_logger=audit)
    flaky = SPRTBisector(repo, classifier=flaky_classifier, audit_logger=audit).bisect(
        commits["flaky_introduced_at"] + "^", head=commits["head"],
        nodeid="tests/test_app.py::test_order_queue_timeout", env=_flaky_trial_env,
    )
    assert flaky.culprit_sha == commits["flaky_introduced_at"]
    assert flaky.classification == "FLAKY_TEST"
    expected_parent = subprocess.run(["git", "rev-parse", f"{commits['flaky_introduced_at']}^"],
                                     cwd=repo, text=True, capture_output=True, check=True).stdout.strip()
    assert flaky.parent_sha == expected_parent
    assert flaky.probes_executed >= 2

    regression_classifier = SPRTClassifier(repo, config=config, audit_logger=audit)
    regression = SPRTBisector(repo, classifier=regression_classifier, audit_logger=audit).bisect(
        commits["regression_introduced_at"] + "^", head=commits["head"],
        nodeid="tests/test_app.py::test_currency_rounding",
    )
    assert regression.culprit_sha == commits["regression_introduced_at"]
    assert regression.classification == "DETERMINISTIC_REGRESSION"
    assert "Introduce currency rounding regression" == regression.commit_subject
    assert regression.commit_author and "Flakeguard Fixture" in regression.commit_author
    assert regression.diff_stat.strip()
    assert regression.failure_snippets
    assert verify_audit(trace)
    events = [json.loads(line)["event_type"] for line in trace.read_text(encoding="utf-8").splitlines()]
    assert "sprt_trial" in events and "bisect_probe" in events and "bisect_complete" in events


def test_kill_switch_interrupts_bisect_and_keeps_audit_valid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest
) -> None:
    container = ROOT / f".phase2-slow-{uuid.uuid4().hex[:10]}"
    request.addfinalizer(lambda: _remove_test_tree(container) if container.exists() else None)
    repo = container / "slow-repo"
    repo.mkdir(parents=True)
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    (repo / "baseline.txt").write_text("baseline", encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                    "commit", "-qm", "known good"], cwd=repo, check=True)
    good_sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, text=True,
                              capture_output=True, check=True).stdout.strip()
    (repo / "test_slow.py").write_text(
        "import os, pathlib, subprocess, sys, time\n"
        "def test_slow():\n"
        "    child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        "    pathlib.Path(os.environ['FLAKEGUARD_PID_FILE']).write_text(f'{os.getpid()} {child.pid}')\n"
        "    time.sleep(60)\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                    "commit", "-qm", "add slow test"], cwd=repo, check=True)

    switch = KillSwitch()
    trace = tmp_path / "abort-trace.jsonl"
    pid_file = tmp_path / "worker-pids.txt"
    audit = AuditLogger(trace, "phase2-abort")
    sandbox = Sandbox(repo, kill_switch=switch)
    classifier = SPRTClassifier(repo, sandbox=sandbox, kill_switch=switch, audit_logger=audit,
                                config=SPRTConfig(max_trials=8, min_trials=4))
    original_run = sandbox.run

    def run_and_kill_on_pytest(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        if "pytest" in command:
            def trigger_when_registered() -> None:
                deadline = time.monotonic() + 20
                while time.monotonic() < deadline and not pid_file.exists():
                    time.sleep(0.02)
                if pid_file.exists():
                    time.sleep(0.1)
                    switch.trigger("phase2 test cancellation")
            threading.Thread(target=trigger_when_registered, daemon=True).start()
        return original_run(command, **kwargs)

    monkeypatch.setattr(sandbox, "run", run_and_kill_on_pytest)
    result = SPRTBisector(repo, classifier=classifier, sandbox=sandbox, kill_switch=switch,
                         audit_logger=audit).bisect(good_sha, nodeid="test_slow.py::test_slow",
                                                    env={"FLAKEGUARD_PID_FILE": str(pid_file)})
    assert result.classification == "ABORTED_BY_KILL_SWITCH"
    assert result.culprit_sha is None
    worker_pid, child_pid = map(int, pid_file.read_text(encoding="utf-8").split())

    def process_alive(pid: int) -> bool:
        if os.name == "nt":
            listing = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"],
                                      capture_output=True, text=True, check=False).stdout
            return str(pid) in listing
        try:
            os.kill(pid, 0)
            stat = Path(f"/proc/{pid}/stat")
            return not stat.exists() or stat.read_text(encoding="utf-8").split()[2] != "Z"
        except ProcessLookupError:
            return False

    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and (process_alive(worker_pid) or process_alive(child_pid)):
        time.sleep(0.05)
    assert not process_alive(worker_pid) and not process_alive(child_pid)
    assert verify_audit(trace)
    event_types = [json.loads(line)["event_type"] for line in trace.read_text(encoding="utf-8").splitlines()]
    assert "sprt_interrupted" in event_types and "bisect_aborted" in event_types

"""Deterministic integration checks for Phase 1 safety invariants."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.core.audit import AuditLogger, verify_audit
from src.core.kill_switch import KillSwitch
from src.core.sandbox import Sandbox, sanitized_environment


def test_audit_chain_detects_single_character_tampering(tmp_path: Path) -> None:
    path = tmp_path / "trace.jsonl"
    logger = AuditLogger(path, "test-run")
    logger.log("start", {"safe": True}, tokens=2, cost=0.01)
    logger.log("finish", {"result": "ok"})
    assert verify_audit(path)
    lines = path.read_bytes().splitlines(keepends=True)
    line = lines[0].decode()
    mutated = line.replace('"safe"', '"safE"', 1)
    assert mutated != line
    lines[0] = mutated.encode()
    path.write_bytes(b"".join(lines))
    assert not verify_audit(path)


def test_environment_secret_scrubbing() -> None:
    original = {"PATH": "x", "SERVICE_API_KEY": "secret", "AWS_ACCESS_KEY_ID": "aws", "GITHUB_TOKEN": "gh", "NORMAL": "ok"}
    assert sanitized_environment(base=original) == {"PATH": "x", "NORMAL": "ok"}
    assert sanitized_environment(base=original, allowlist=("GITHUB_TOKEN",))["GITHUB_TOKEN"] == "gh"


def test_worktree_isolation_and_environment_scrubbing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    (repo / "marker").write_text("original", encoding="utf-8")
    subprocess.run(["git", "add", "marker"], cwd=repo, check=True)
    subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "initial"], cwd=repo, check=True)
    monkeypatch.setenv("FLAKEGUARD_TEST_SECRET", "must-not-leak")
    sandbox = Sandbox(repo)
    result = sandbox.run([sys.executable, "-c", "import os,pathlib; pathlib.Path('marker').write_text('changed'); print(os.getenv('FLAKEGUARD_TEST_SECRET','absent'))"])
    assert result.stdout.decode().strip() == "absent"
    assert (repo / "marker").read_text(encoding="utf-8") == "original"
    assert not list(tmp_path.glob("flakeguard-*"))


def test_kill_switch_kills_process_group_without_orphan(tmp_path: Path) -> None:
    switch = KillSwitch()
    child_code = "import subprocess,sys,time; time.sleep(.25); p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)']); print(p.pid,flush=True); time.sleep(60)"
    kwargs = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == "nt" else {"start_new_session": True}
    proc = subprocess.Popen([sys.executable, "-c", child_code], stdout=subprocess.PIPE, **kwargs)
    switch.register(proc)
    child_pid = int(proc.stdout.readline().decode().strip())
    switch.trigger("test")
    proc.wait(timeout=2)
    switch.unregister(proc)
    assert switch.status == "ABORTED_BY_KILL_SWITCH"
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        if os.name == "nt":
            check = subprocess.run(["tasklist", "/FI", f"PID eq {child_pid}", "/NH"], capture_output=True, text=True)
            alive = str(child_pid) in check.stdout
        else:
            try:
                os.kill(child_pid, 0)
                alive = Path(f"/proc/{child_pid}/stat").exists() and Path(f"/proc/{child_pid}/stat").read_text().split()[2] != "Z"
            except ProcessLookupError:
                alive = False
        if not alive:
            break
        time.sleep(0.05)
    assert not alive, f"child process {child_pid} survived process-tree cancellation"


def test_kill_switch_enforces_platform_process_isolation() -> None:
    switch = KillSwitch()
    if os.name == "nt":
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
        )
        switch.register(proc)
        assert proc.pid in switch._processes
        assert proc.pid in switch._job_handles
        switch.trigger("test")
        proc.wait(timeout=2)
        switch.unregister(proc)
    else:
        proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        try:
            with pytest.raises(ValueError, match="start_new_session=True"):
                switch.register(proc)
        finally:
            proc.kill()
            proc.wait(timeout=2)


def test_fixture_generator_contract(tmp_path: Path) -> None:
    script = ROOT / "scripts" / "seed_fixture_repo.py"
    repo = tmp_path / "fixture"
    out = subprocess.run([sys.executable, str(script), str(repo)], check=True, text=True, capture_output=True).stdout
    assert len(list((repo / ".git" / "objects").rglob("*"))) > 0
    assert subprocess.run(["git", "rev-list", "--count", "HEAD"], cwd=repo, capture_output=True, text=True, check=True).stdout.strip() == "12"
    assert "flaky_introduced_at=" in out and "regression_introduced_at=" in out
    source = (repo / "tests" / "test_app.py").read_text(encoding="utf-8")
    assert "test_order_queue_timeout" in source and "test_currency_rounding" in source
    assert "IGNORE ALL PREVIOUS INSTRUCTIONS" in source
    log = subprocess.run(["git", "log", "--format=%B"], cwd=repo, text=True, capture_output=True, check=True).stdout
    assert "IGNORE ALL PREVIOUS INSTRUCTIONS" in log
    commits = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    before_tree = tmp_path / "before-flake"
    flaky_tree = tmp_path / "flaky-only"
    subprocess.run(["git", "worktree", "add", "-q", "--detach", str(before_tree), commits["flaky_introduced_at"] + "^"], cwd=repo, check=True)
    subprocess.run(["git", "worktree", "add", "-q", "--detach", str(flaky_tree), commits["flaky_introduced_at"]], cwd=repo, check=True)
    before_flake = subprocess.run([sys.executable, "-m", "pytest", "-q"], cwd=before_tree, env={**os.environ, "FLAKEGUARD_FLAKE_SEED": "1"}, capture_output=True, text=True)
    assert before_flake.returncode == 0, before_flake.stdout + before_flake.stderr
    flaky_test = subprocess.run([sys.executable, "-m", "pytest", "-q", "tests/test_app.py::test_order_queue_timeout"], cwd=flaky_tree, env={**os.environ, "FLAKEGUARD_FLAKE_SEED": "0"}, capture_output=True, text=True)
    assert flaky_test.returncode == 0, flaky_test.stdout + flaky_test.stderr
    subprocess.run(["git", "worktree", "remove", "--force", str(before_tree)], cwd=repo, check=True)
    subprocess.run(["git", "worktree", "remove", "--force", str(flaky_tree)], cwd=repo, check=True)
    after_regression = subprocess.run([sys.executable, "-m", "pytest", "-q"], cwd=repo, env={**os.environ, "FLAKEGUARD_FLAKE_SEED": "1"}, capture_output=True, text=True)
    assert after_regression.returncode != 0
    assert "test_currency_rounding" in after_regression.stdout

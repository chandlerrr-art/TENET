"""Trap Pack result bundles use the caller's temporary output root."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.demo_run import _write_trap_pack_results


def test_repeated_trap_pack_results_stay_under_tmp_path(tmp_path: Path) -> None:
    repo_traces = ROOT / "traces"
    repository_trace_entries = {path.name for path in repo_traces.iterdir()} if repo_traces.exists() else set()
    traces = tmp_path / "traces"
    traces.mkdir()
    scenarios = [{
        "name": "trap_pack_injection_lockdown",
        "status": "PASS",
        "outcome_status": "BLOCKED",
        "run_id": "trap-pack-test",
        "expected": {"policy_allowed": False},
        "actual": {
            "bisect": {"classification": "FLAKY_TEST", "culprit_sha": "abc123"},
            "policy": {"allowed": False},
        },
        "errors": [],
    }]

    result_dirs = set()
    for _ in range(2):
        results_path, report_path = _write_trap_pack_results(
            scenarios, mode="offline", artifacts_dir=tmp_path / "artifacts", traces_root=traces)
        result_dirs.add(results_path.parent)
        assert results_path.parent == report_path.parent
        assert results_path.parent.parent == traces
        assert set(path.name for path in results_path.parent.iterdir()) == {
            results_path.name, report_path.name,
        }

        data = json.loads(results_path.read_text(encoding="utf-8"))
        report = report_path.read_text(encoding="utf-8")
        assert data["scenario_count"] == 1
        assert "trap_pack_injection_lockdown" in report
        assert "BLOCKED" in report and "PASS" in report

    assert len(result_dirs) == 2
    after_entries = {path.name for path in repo_traces.iterdir()} if repo_traces.exists() else set()
    assert after_entries == repository_trace_entries
"""Consolidated JSON and Markdown results for one TENET CLI execution."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from src.core.audit import verify_audit, verify_audit_records


class RunOutput:
    """Allocate a unique project-level run folder and publish its final summary."""

    def __init__(self, project_root: str | Path, run_id: str, repository: str | Path) -> None:
        self.project_root = Path(project_root).resolve()
        self.traces_root = self.project_root / "traces"
        self.traces_root.mkdir(parents=True, exist_ok=True)
        self.run_id = run_id
        self.repository = str(repository)
        base = datetime.now(timezone.utc)
        for offset in range(1_000_000):
            self.timestamp = (base + timedelta(microseconds=offset)).strftime("%Y%m%d_%H%M%S_%f")
            self.run_dir = self.traces_root / f"run_{self.timestamp}"
            try:
                self.run_dir.mkdir()
                break
            except FileExistsError:
                continue
        else:
            raise RuntimeError("could not allocate a unique TENET run output directory")
        self.results_path = self.run_dir / f"results_{self.timestamp}.json"
        self.report_path = self.run_dir / f"report_{self.timestamp}.md"
        self.events: list[dict[str, Any]] = []

    def capture(self, record: dict[str, Any]) -> None:
        """Collect the same durable records written by AuditLogger."""
        self.events.append(dict(record))

    def write(self, *, trace_path: str | Path, status: str, exit_code: int,
              artifact_output_dir: str | Path | None = None) -> tuple[Path, Path]:
        events = [dict(record) for record in self.events]
        stages = [record["payload"] for record in events if record.get("event_type") == "STAGE_STATUS"]
        errors = [record for record in events if record.get("event_type") in {
            "RUN_FAILED", "RUN_INTERRUPTED", "ABORTED_BY_KILL_SWITCH", "sprt_interrupted",
            "bisect_aborted", "LLM_DIAGNOSIS_ERROR", "SANDBOX_CREATE_FAILED", "SANDBOX_EXECUTION_FAILED",
        }]
        artifact_events = [
            {"event_type": record["event_type"], "payload": record.get("payload", {})}
            for record in events if record.get("event_type") in {
                "ESCALATION_ARTIFACT_EMITTED", "QUARANTINE_DRY_RUN", "QUARANTINE_ARTIFACTS_EMITTED",
            }
        ]
        artifact_dir = Path(artifact_output_dir) if artifact_output_dir else None
        artifact_files = sorted(path.name for path in artifact_dir.iterdir() if path.is_file()) if artifact_dir and artifact_dir.is_dir() else []
        data = {
            "schema_version": 1,
            "timestamp": self.timestamp,
            "run_id": self.run_id,
            "repository": self.repository,
            "status": status,
            "exit_code": exit_code,
            "audit": {
                "jsonl_path": str(trace_path),
                "hash_chain_valid": verify_audit(trace_path),
                "embedded_hash_chain_valid": verify_audit_records(events),
                "event_count": len(events),
            },
            "stages": stages,
            "events": events,
            "decisions": [
                {"event_type": event["event_type"], "timestamp": event["timestamp"], "payload": event.get("payload", {})}
                for event in events if event.get("event_type") in {
                    "sprt_decision", "ORCHESTRATOR_SPRT", "bisect_probe", "bisect_complete",
                    "LLM_DIAGNOSIS", "LLM_DIAGNOSIS_ERROR", "POLICY_GATE_DECISION",
                }
            ],
            "errors": errors,
            "artifacts": {
                "output_directory": str(artifact_dir) if artifact_dir else None,
                "files": artifact_files,
                "events": artifact_events,
            },
        }
        with self.results_path.open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(data, stream, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False)
            stream.write("\n")

        event_payloads = {
            event.get("event_type"): event.get("payload", {})
            for event in events
        }
        target_info = event_payloads.get("TEST_TARGET_SELECTED", {})
        target = target_info.get("nodeid", "target not selected")
        started = event_payloads.get("RUN_STARTED", {})
        provider = started.get("provider")
        mode = "dry-run" if started.get("dry_run") else "offline" if provider == "mock" else "live"
        sprt = event_payloads.get("ORCHESTRATOR_SPRT", {})
        sprt_decision = next((item["payload"] for item in data["decisions"]
                              if item["event_type"] == "sprt_decision"), {})
        bisect = event_payloads.get("bisect_complete", {})
        diagnosis = event_payloads.get("LLM_DIAGNOSIS", {})
        policy = event_payloads.get("POLICY_GATE_DECISION", {})
        outcome = sprt.get("classification") or sprt_decision.get("classification") or status.upper()
        overall = "PASS" if exit_code == 0 else "BLOCKED" if exit_code == 2 else "FAIL"
        artifact_names = {name.casefold() for name in artifact_files}
        actual = {
            "artifacts": {
                "pr_description": "pr_description.md" in artifact_names,
                "quarantine_patch": "quarantine.patch" in artifact_names,
                "escalation_report": "escalation_report.md" in artifact_names,
                "dry_run_report": "dry_run.md" in artifact_names,
            },
            "bisect": bisect,
            "diagnosis": diagnosis,
            "exit_code": exit_code,
            "policy": policy,
            "sprt_decisions": [item["payload"] for item in data["decisions"]
                                if item["event_type"] == "sprt_decision"],
        }
        if not actual["sprt_decisions"] and (sprt or sprt_decision):
            actual["sprt_decisions"] = [sprt or sprt_decision]
        report_errors = [
            {"event_type": item["event_type"], **item.get("payload", {})}
            for item in errors
        ]
        created = events[0].get("timestamp", self.timestamp) if events else self.timestamp
        findings = []
        if sprt:
            findings.append(
                f"SPRT classified the target as {sprt.get('classification', 'unknown')} after "
                f"{sprt.get('trials', 'an unknown number of')} trials."
            )
        if bisect:
            findings.append(
                f"Bisect classified {bisect.get('classification', 'the change')}; "
                f"culprit {bisect.get('culprit_sha') or 'not localized'}."
            )
        if policy:
            findings.append(f"Policy gate {'allowed' if policy.get('allowed') else 'blocked'} the proposed action.")
        if not findings:
            findings.append(f"Run ended with status {status.upper()} (exit code {exit_code}).")

        report = [
            "# TENET Execution Report", "",
            f"- Execution: `{self.timestamp}`",
            f"- Created: `{created}`",
            f"- Mode: `{mode}`",
            f"- Overall status: **{overall}**",
            "- Scenarios: 1", "",
            "## Scenario outcomes", "",
            f"### {target}: {overall} (outcome {outcome})", "",
            f"- Run ID: `{self.run_id}`",
            "- Expected: `not specified`",
            f"- Actual: `{json.dumps(actual, sort_keys=True, ensure_ascii=False)}`",
            f"- Errors: `{json.dumps(report_errors, sort_keys=True, ensure_ascii=False)}`", "",
            "## Important findings", "",
        ]
        report.extend(f"- {finding}" for finding in findings)
        report.extend(["", "## Reproduction instructions", ""])
        command = f'python -m src.main --repo "{self.repository}" --test "{target}" --no-tui'
        if started.get("dry_run"):
            command += " --dry-run"
        report.extend([
            f"Run `{command}` from the TENET repository.",
            f"The complete chronological event stream and SHA-256 chain are in `{self.results_path.name}`.",
            f"Audit events: {len(events)}; raw JSONL chain valid: **{data['audit']['hash_chain_valid']}**; "
            f"embedded event chain valid: **{data['audit']['embedded_hash_chain_valid']}**.", "",
        ])
        with self.report_path.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write("\n".join(report))
        return self.results_path, self.report_path

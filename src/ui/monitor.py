"""Rich terminal presentation for sanitized TENET run state."""
from __future__ import annotations

import os
import sys
import time
from collections import deque
from pathlib import Path
from typing import Any


class LiveMonitor:
    """Render runtime state without coupling presentation to audit or triage logic."""

    STAGES = ("SANDBOX", "SPRT", "BISECT", "SANITIZE & DIAGNOSE", "POLICY GATE", "ARTIFACT EMIT")
    _STATUS_STYLE = {
        "PENDING": "dim",
        "RUNNING": "bold cyan",
        "DONE": "bold green",
        "BLOCKED": "bold red",
        "ABORTED": "bold yellow",
        "FAILED": "bold red",
        "SKIPPED": "dim yellow",
    }

    def __init__(self, *, run_id: str, repository: str, nodeid: str, provider: str,
                 model: str, kill_switch: Any, no_tui: bool = False, stream: Any = None,
                 kill_port: int = 0) -> None:
        self.run_id, self.repository, self.nodeid = run_id, repository, nodeid
        self.provider, self.model, self.kill_switch = provider, model, kill_switch
        self.no_tui, self.stream = no_tui, stream if stream is not None else sys.stdout
        self.kill_port = kill_port
        self.started = time.monotonic()
        self.stages = {stage: "PENDING" for stage in self.STAGES}
        self.telemetry: dict[str, Any] = {}
        self.events: deque[dict[str, Any]] = deque(maxlen=8)
        self.tokens, self.cost = 0, 0.0
        self.sprt: dict[str, Any] = {}
        self.bisect: dict[str, Any] = {"probes": 0, "candidate": None, "decision": None}
        self.diagnosis: dict[str, Any] = {}
        self.policy: dict[str, Any] = {}
        self.final_status: str | None = None
        self.exit_code: int | None = None
        self.output_paths: dict[str, str] = {}
        self._live = None
        self.console = None
        self.interactive = False

    def __enter__(self) -> "LiveMonitor":
        try:
            from rich.console import Console

            self.interactive = (
                not self.no_tui
                and bool(getattr(self.stream, "isatty", lambda: False)())
                and os.getenv("CI", "").lower() not in {"1", "true", "yes"}
                and os.getenv("TERM", "").lower() != "dumb"
            )
            self.console = Console(file=self.stream, force_terminal=self.interactive)
            if self.interactive:
                from rich.live import Live

                self._live = Live(self._render(), console=self.console, refresh_per_second=6,
                                  transient=False, vertical_overflow="ellipsis")
                self._live.start()
        except ImportError:
            self.interactive = False
            self.console = None
        return self

    def __exit__(self, *_exc: object) -> None:
        if self._live:
            self._live.stop()
            self._live = None

    def stage(self, name: str, status: str) -> None:
        if name in self.stages:
            self.stages[name] = status
            self.refresh()

    def update(self, **values: Any) -> None:
        if "tokens" in values:
            self.tokens += int(values["tokens"] or 0)
        if "cost_usd" in values:
            self.cost += float(values["cost_usd"] or 0.0)
        self.telemetry.update(values)
        self.refresh()

    def event(self, record: dict[str, Any]) -> None:
        """Consume safe decision metadata; never render arbitrary test or model text."""
        event_type = str(record.get("event_type", ""))
        payload = record.get("payload", {})
        payload = payload if isinstance(payload, dict) else {}
        self.events.append({"timestamp": record.get("timestamp", ""), "type": event_type,
                            "hash": str(record.get("entry_hash", ""))[:12]})

        if event_type == "sprt_trial":
            self.sprt.update({key: payload.get(key) for key in
                              ("trial", "passes", "failures", "llr", "lower_bound", "upper_bound")})
            self.sprt["trials"] = payload.get("trial", self.sprt.get("trials", 0))
        elif event_type == "sprt_decision":
            self.sprt.update({key: payload.get(key) for key in
                              ("trials_run", "passes", "failures", "log_likelihood_ratio", "classification", "reason")})
        elif event_type == "ORCHESTRATOR_SPRT":
            self.sprt.update({key: payload.get(key) for key in ("trials", "passes", "failures", "llr", "classification")})
        elif event_type == "bisect_probe":
            self.bisect["probes"] += 1
            self.bisect["candidate"] = payload.get("commit_sha")
            self.bisect["decision"] = payload.get("decision")
        elif event_type == "bisect_complete":
            self.bisect.update({"probes": payload.get("probes_executed", self.bisect["probes"]),
                                "candidate": payload.get("culprit_sha"),
                                "decision": payload.get("classification"),
                                "reason": payload.get("reason")})
        elif event_type == "LLM_DIAGNOSIS":
            self.diagnosis.update({key: payload.get(key) for key in
                                   ("recommended_action", "failure_pattern", "confidence", "provider", "model")})
            self.tokens += int(record.get("tokens", 0) or 0)
            self.cost += float(record.get("cost", 0) or 0.0)
        elif event_type == "LLM_DIAGNOSIS_ERROR":
            self.diagnosis["outcome"] = "ERROR"
        elif event_type == "POLICY_GATE_DECISION":
            self.policy.update({key: payload.get(key) for key in ("allowed", "violations", "classification")})
        elif event_type == "RUN_TERMINATED":
            self.final_status = payload.get("status")
            self.exit_code = payload.get("exit_code")
        self.refresh()

    def refresh(self) -> None:
        """Refresh only an active interactive Live view; static modes render once at finish."""
        if self._live:
            self._live.update(self._render(), refresh=True)

    def finish(self, *, status: str, exit_code: int, trace_path: str | Path,
               results_path: str | Path, report_path: str | Path,
               artifacts_path: str | Path | None = None) -> None:
        """Print one final dashboard/summary after output files have been written."""
        self.final_status, self.exit_code = status, exit_code
        self.output_paths = {"Raw audit trace": str(trace_path), "Consolidated results": str(results_path),
                             "Markdown report": str(report_path)}
        if artifacts_path and Path(artifacts_path).is_dir():
            files = [path for path in Path(artifacts_path).iterdir() if path.is_file()]
            generated_artifacts = [path for path in files if not
                                   (path.name.startswith(("results_", "report_")))]
            if generated_artifacts:
                self.output_paths["Artifacts"] = str(artifacts_path)
        self._settle_pending_stages()
        if self.console is None:
            self._print_plain_summary()
        elif self.interactive:
            self.console.print(self._final_panel())
        else:
            from rich.console import Group

            self.console.print(Group(self._render(), self._final_panel()))

    @classmethod
    def print_final_summary(cls, *, run_id: str, repository: str, status: str, exit_code: int,
                            trace_path: str | Path, results_path: str | Path,
                            report_path: str | Path, stream: Any = None) -> None:
        """Fallback summary for runs that fail before a LiveMonitor can be created."""
        try:
            from rich.console import Console
            from rich.panel import Panel
            from rich.table import Table

            console = Console(file=stream if stream is not None else sys.stdout)
            table = Table.grid(padding=(0, 1))
            table.add_column(style="bold")
            table.add_column(overflow="fold")
            table.add_row("Run ID", run_id)
            table.add_row("Repository", repository)
            table.add_row("Status", f"{status.upper()} (exit code {exit_code})")
            table.add_row("Raw audit trace", str(trace_path))
            table.add_row("Results", str(results_path))
            table.add_row("Report", str(report_path))
            console.print(Panel(table, title="TENET run complete", border_style="green" if exit_code == 0 else "yellow"))
        except ImportError:
            print(f"TENET run {run_id}: {status.upper()} (exit code {exit_code})")
            print(f"Raw audit trace: {trace_path}\nResults: {results_path}\nReport: {report_path}",
                  file=stream if stream is not None else sys.stdout)

    @staticmethod
    def print_message(message: str, *, style: str = "", stream: Any = None) -> None:
        """Print one Rich-styled message, with a readable fallback if Rich is unavailable."""
        target = stream if stream is not None else sys.stderr
        try:
            from rich.console import Console
            from rich.text import Text

            Console(file=target).print(Text(message, style=style))
        except ImportError:
            print(message, file=target)

    def _settle_pending_stages(self) -> None:
        """Give unentered stages a clear final UI state without changing audited states."""
        if self.exit_code == 130:
            for name, state in self.stages.items():
                if state == "RUNNING":
                    self.stages[name] = "ABORTED"
                elif state == "PENDING":
                    self.stages[name] = "SKIPPED"
        elif self.exit_code not in (0, 2):
            for name, state in self.stages.items():
                if state == "RUNNING":
                    self.stages[name] = "FAILED"
                elif state == "PENDING":
                    self.stages[name] = "SKIPPED"
        elif self.exit_code == 2:
            for name, state in self.stages.items():
                if state == "PENDING":
                    self.stages[name] = "SKIPPED"

    def _display_stage(self, stage: str, state: str) -> str:
        if (state == "BLOCKED" and self.sprt.get("classification") == "HEALTHY"
                and stage in {"BISECT", "SANITIZE & DIAGNOSE", "POLICY GATE", "ARTIFACT EMIT"}):
            return "SKIPPED"
        return state

    def _render(self) -> Any:
        try:
            from rich import box
            from rich.console import Group
            from rich.panel import Panel
            from rich.table import Table
            from rich.text import Text

            elapsed = time.monotonic() - self.started
            header = Table.grid(expand=True, padding=(0, 1))
            header.add_column(style="bold cyan", no_wrap=True)
            header.add_column(ratio=1, overflow="fold")
            header.add_column(style="bold cyan", no_wrap=True)
            header.add_column(ratio=1, overflow="fold")
            header.add_row("Repository", self.repository, "Test target", self.nodeid)
            header.add_row("Run ID", self.run_id, "Elapsed", f"{elapsed:.1f}s")
            header.add_row("Provider", f"{self.provider}/{self.model}", "Kill switch",
                            "TRIPPED" if self.kill_switch.aborted else "ARMED")

            stages = Table(box=box.SIMPLE_HEAVY, expand=True, show_header=True, header_style="bold")
            stages.add_column("Execution stage")
            stages.add_column("Status", justify="right")
            for name, value in self.stages.items():
                displayed = self._display_stage(name, value)
                style = self._STATUS_STYLE.get(displayed, "white")
                icon = {"PENDING": "-", "RUNNING": ">", "DONE": "+", "BLOCKED": "!",
                        "ABORTED": "!", "FAILED": "x", "SKIPPED": "~"}.get(displayed, "-")
                stages.add_row(name, Text(f"{icon} {displayed}", style=style))

            activity = Table(box=box.SIMPLE, expand=True, show_header=True, header_style="bold")
            activity.add_column("Signal", style="cyan", no_wrap=True)
            activity.add_column("Current value", overflow="fold")
            trials = self.sprt.get("trials_run", self.sprt.get("trials", 0))
            passes, failures = self.sprt.get("passes", 0), self.sprt.get("failures", 0)
            llr = self.sprt.get("log_likelihood_ratio", self.sprt.get("llr"))
            classification = self.sprt.get("classification", "pending")
            activity.add_row("SPRT", f"{trials} trials ({passes} pass / {failures} fail); "
                             f"LLR {llr if llr is not None else '-'}; {classification}")
            candidate = self.bisect.get("candidate") or "-"
            activity.add_row("Bisect", f"{self.bisect.get('probes', 0)} probes; candidate {candidate}; "
                             f"{self.bisect.get('decision') or 'pending'}")
            diagnosis = self.diagnosis
            if diagnosis.get("outcome") == "ERROR":
                diagnosis_text = "diagnosis error"
            elif diagnosis:
                diagnosis_text = (f"{diagnosis.get('recommended_action')} / "
                                  f"{diagnosis.get('failure_pattern')} ({diagnosis.get('confidence')})")
            else:
                diagnosis_text = "pending"
            activity.add_row("Diagnosis", diagnosis_text)
            policy_value = self.policy.get("allowed")
            policy_text = "pending" if policy_value is None else "ALLOWED" if policy_value else "BLOCKED"
            if self.policy.get("violations"):
                policy_text += f" ({len(self.policy['violations'])} reason(s))"
            activity.add_row("Policy gate", policy_text)
            activity.add_row("Usage", f"{self.tokens} tokens; ${self.cost:.6f}")

            recent = Table(box=box.SIMPLE, expand=True, show_header=False, padding=(0, 1))
            recent.add_column(style="dim", width=25, no_wrap=True)
            recent.add_column()
            recent.add_column(style="dim", width=12, no_wrap=True)
            for event in self.events:
                recent.add_row(str(event.get("timestamp", ""))[-12:], str(event.get("type", "")),
                               str(event.get("hash", "")))
            if not self.events:
                recent.add_row("", "Waiting for execution events", "")

            kill_hint = f"Stop: {self.kill_port} (HTTP kill enabled)" if self.kill_port else "Ctrl+C or STOP file to interrupt"
            return Group(
                Panel(header, title="[bold cyan]TENET | CI Failure Triage[/bold cyan]", border_style="cyan"),
                Panel(stages, title="Execution stages", border_style="blue"),
                Panel(activity, title=f"Live decisions  |  {elapsed:.1f}s elapsed", border_style="magenta"),
                Panel(recent, title=f"Recent audit events  |  {kill_hint}", border_style="dim"),
            )
        except ImportError:
            return f"TENET {self.run_id} | {self.repository} | {self.nodeid} | {self.stages}"

    def _final_panel(self) -> Any:
        from rich.panel import Panel
        from rich.table import Table

        table = Table.grid(padding=(0, 1))
        table.add_column(style="bold")
        table.add_column(overflow="fold")
        table.add_row("Run ID", self.run_id)
        table.add_row("Final status", f"{(self.final_status or 'unknown').upper()} (exit code {self.exit_code})")
        for label, value in self.output_paths.items():
            table.add_row(label, value)
        style = "green" if self.exit_code == 0 else "yellow" if self.exit_code == 2 else "red"
        return Panel(table, title="TENET run summary", border_style=style)

    def _print_plain_summary(self) -> None:
        print(f"TENET run {self.run_id}: {(self.final_status or 'unknown').upper()} "
              f"(exit code {self.exit_code})", file=self.stream)
        for label, value in self.output_paths.items():
            print(f"{label}: {value}", file=self.stream)

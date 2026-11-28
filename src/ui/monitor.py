"""Live Rich cockpit with a plain streaming fallback for CI."""
from __future__ import annotations

import json
import sys
import time
from collections import deque
from typing import Any


class LiveMonitor:
    """Render sanitized runtime state without making monitoring a safety dependency."""
    STAGES = ("SANDBOX", "SPRT", "BISECT", "SANITIZE & DIAGNOSE", "POLICY GATE", "ARTIFACT EMIT")

    def __init__(self, *, run_id: str, repository: str, nodeid: str, provider: str,
                 model: str, kill_switch: Any, no_tui: bool = False, stream: Any = None,
                 kill_port: int = 0) -> None:
        self.run_id, self.repository, self.nodeid = run_id, repository, nodeid
        self.provider, self.model, self.kill_switch = provider, model, kill_switch
        self.no_tui, self.stream = no_tui, stream or sys.stdout
        self.kill_port = kill_port
        self.started = time.monotonic()
        self.stages = {stage: "PENDING" for stage in self.STAGES}
        self.telemetry: dict[str, Any] = {}
        self.events: deque[dict[str, Any]] = deque(maxlen=10)
        self.tokens, self.cost = 0, 0.0
        self._live = None
        self.console = None

    def __enter__(self) -> "LiveMonitor":
        if not self.no_tui and getattr(self.stream, "isatty", lambda: False)():
            try:
                from rich.console import Console
                from rich.live import Live
                self.console = Console(file=self.stream)
                self._live = Live(self._render(), console=self.console, refresh_per_second=4, transient=False)
                self._live.start()
            except ImportError:
                self.no_tui = True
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
        # Only bounded audit metadata is displayed; payload text may contain hostile input.
        self.events.append({"timestamp": record.get("timestamp", ""), "type": record.get("event_type", ""),
                            "hash": str(record.get("entry_hash", ""))[:12]})
        if record.get("event_type") == "LLM_DIAGNOSIS":
            self.tokens += int(record.get("tokens", 0) or 0)
            self.cost += float(record.get("cost", 0) or 0)
        self.refresh()

    def refresh(self) -> None:
        if self.no_tui:
            data = {"run_id": self.run_id, "elapsed_s": round(time.monotonic() - self.started, 2),
                    "stages": self.stages, "telemetry": self.telemetry,
                    "kill_switch": self.kill_switch.status, "tokens": self.tokens, "cost_usd": self.cost,
                    "latest_event": self.events[-1] if self.events else None}
            print(json.dumps(data, ensure_ascii=True), file=self.stream, flush=True)
        elif self._live:
            self._live.update(self._render(), refresh=True)

    def _render(self) -> Any:
        try:
            from rich.layout import Layout
            from rich.panel import Panel
            from rich.table import Table
            layout = Layout()
            table = Table(title="Flakeguard pipeline")
            table.add_column("Stage"); table.add_column("Status")
            status = {state: f"[{state}]" for state in ("PENDING", "RUNNING", "DONE", "BLOCKED", "ABORTED")}
            for stage, state in self.stages.items(): table.add_row(stage, status.get(state, state))
            feed = "\n".join(f"{e['timestamp']} {e['type']} sha256:{e['hash']}" for e in self.events) or "No events yet"
            kill_hint = (f"POST http://127.0.0.1:{self.kill_port}/kill" if self.kill_port else
                         "HTTP kill endpoint disabled")
            kill_badge = ("[bold red]TRIPPED[/bold red]" if self.kill_switch.aborted else
                          "[bold green]ARMED[/bold green]")
            telemetry = ", ".join(f"{key}={value}" for key, value in self.telemetry.items()) or "No telemetry yet"
            header = (f"Run {self.run_id} | {self.repository} | {self.nodeid}\n"
                      f"LLM {self.provider}/{self.model} | {time.monotonic()-self.started:.1f}s | "
                      f"Kill switch: {kill_badge} | tokens {self.tokens} | ${self.cost:.6f}\n"
                      f"{telemetry}\nCtrl+C or touch STOP to abort; {kill_hint}")
            layout.split_column(Layout(Panel(header, title="Flakeguard"), size=7),
                                Layout(Panel(table), ratio=2), Layout(Panel(feed, title="Recent audit events"), ratio=1))
            return layout
        except ImportError:
            return f"Flakeguard {self.run_id}: {self.stages}"

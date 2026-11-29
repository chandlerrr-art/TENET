"""Append-only, hash-chained JSONL audit records."""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def verify_audit(path: str | Path) -> bool:
    """Verify every record, its required fields, and the complete hash chain."""
    try:
        with Path(path).open("rb") as stream:
            records = []
            for raw in stream:
                if not raw.endswith(b"\n"):
                    return False
                records.append(json.loads(raw))
        return verify_audit_records(records)
    except (OSError, UnicodeError, json.JSONDecodeError, TypeError, ValueError):
        return False


def verify_audit_records(records: Iterable[Mapping[str, Any]]) -> bool:
    """Verify in-memory/embedded audit records using the same chain contract."""
    previous = "0" * 64
    try:
        for original in records:
            if not isinstance(original, Mapping):
                return False
            record = dict(original)
            if record.get("prev_hash") != previous:
                return False
            digest = record.pop("entry_hash", None)
            if not isinstance(digest, str) or len(digest) != 64:
                return False
            if hashlib.sha256(_canonical(record)).hexdigest() != digest:
                return False
            for field in ("timestamp", "event_type", "run_id", "payload", "monotonic_ns", "tokens", "cost"):
                if field not in record:
                    return False
            previous = digest
        return True
    except (TypeError, ValueError):
        return False


class AuditLogger:
    """Serialize and append durable events; each record commits to its predecessor."""
    def __init__(self, path: str | Path | None = None, run_id: str | None = None) -> None:
        self.path = Path(path) if path is not None else default_trace_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.run_id = run_id or str(uuid.uuid4())
        self._lock = threading.RLock()
        self._start_ns = time.monotonic_ns()
        self._prev_hash = self._read_tail()
        self._listeners: list[Callable[[dict[str, Any]], None]] = []

    def add_listener(self, callback: Callable[[dict[str, Any]], None]) -> None:
        """Observe durable records for UI telemetry; listeners cannot affect audit writes."""
        with self._lock:
            self._listeners.append(callback)

    def _read_tail(self) -> str:
        if not self.path.exists() or self.path.stat().st_size == 0:
            return "0" * 64
        # Refuse to extend a broken log; appending would conceal its damaged state.
        if not verify_audit(self.path):
            raise ValueError(f"Existing audit chain is invalid: {self.path}")
        with self.path.open("rb") as stream:
            lines = stream.readlines()
        return json.loads(lines[-1])["entry_hash"] if lines else "0" * 64

    def log(self, event_type: str, payload: dict[str, Any] | None = None, *, tokens: int = 0, cost: float = 0.0) -> dict[str, Any]:
        if not event_type or not isinstance(event_type, str):
            raise ValueError("event_type must be a non-empty string")
        if tokens < 0 or cost < 0:
            raise ValueError("tokens and cost must be non-negative")
        with self._lock:
            record: dict[str, Any] = {
                "timestamp": datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z"),
                "monotonic_ns": time.monotonic_ns() - self._start_ns,
                "event_type": event_type,
                "run_id": self.run_id,
                "payload": payload or {},
                "tokens": tokens,
                "cost": cost,
                "prev_hash": self._prev_hash,
            }
            digest = hashlib.sha256(_canonical(record)).hexdigest()
            line = _canonical({**record, "entry_hash": digest}) + b"\n"
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                # A single O_APPEND write avoids interleaved records between writers.
                written = os.write(fd, line)
                if written != len(line):
                    raise OSError("short append while writing audit record")
                os.fsync(fd)
            finally:
                os.close(fd)
            self._prev_hash = digest
            complete = {**record, "entry_hash": digest}
            for callback in tuple(self._listeners):
                try:
                    callback(complete)
                except Exception:
                    # A broken cockpit must never stop durable audit recording.
                    continue
            return complete


def default_trace_path(directory: str | Path = "traces") -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    return Path(directory) / f"run_{stamp}.jsonl"

"""Hard process-tree cancellation from signals, sentinel files, or HTTP."""
from __future__ import annotations

import os
import signal
import subprocess
import threading
import time
import ctypes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable


class KillSwitch:
    """Owns abort state and kills registered subprocess process groups immediately."""
    def __init__(self, stop_file: str | Path | None = None, on_abort: Callable[[], None] | None = None) -> None:
        self.stop_file = Path(stop_file) if stop_file is not None else None
        self.on_abort = on_abort
        self._event = threading.Event()
        self._watcher_stop = threading.Event()
        self._lock = threading.RLock()
        self._processes: dict[int, subprocess.Popen[bytes]] = {}
        self._job_handles: dict[int, int] = {}
        self._reason: str | None = None
        self._watcher: threading.Thread | None = None
        self._old_handlers: dict[int, object] = {}

    @property
    def aborted(self) -> bool:
        return self._event.is_set()

    @property
    def status(self) -> str:
        return "ABORTED_BY_KILL_SWITCH" if self.aborted else "RUNNING"

    @property
    def reason(self) -> str | None:
        return self._reason

    def register(self, process: subprocess.Popen[bytes]) -> None:
        with self._lock:
            if os.name != "nt" and process.poll() is None:
                # killpg(pid, ...) is safe only when the worker created its own
                # session/process group. Reject unsafe registrations instead of
                # silently falling back to killing just the direct child.
                try:
                    process_group = os.getpgid(process.pid)
                except ProcessLookupError:
                    process_group = process.pid
                if process_group != process.pid:
                    raise ValueError(
                        "registered workers must be process-group leaders; "
                        "spawn them with start_new_session=True"
                    )
            if self.aborted:
                self._kill(process)
                raise RuntimeError("run aborted by kill switch")
            if os.name == "nt":
                self._attach_windows_job(process)
            self._processes[process.pid] = process

    def _attach_windows_job(self, process: subprocess.Popen[bytes]) -> None:
        """Place the child in a Job Object so descendants are killed without taskkill."""
        if os.name != "nt":
            return
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.CreateJobObjectW.restype = ctypes.c_void_p
        job = kernel.CreateJobObjectW(None, None)
        if not job:
            raise OSError(ctypes.get_last_error(), "CreateJobObjectW failed")
        if not kernel.AssignProcessToJobObject(ctypes.c_void_p(job), ctypes.c_void_p(process._handle)):
            error = ctypes.get_last_error()
            kernel.CloseHandle(ctypes.c_void_p(job))
            # Nested-job restrictions vary by host; retain taskkill fallback.
            if error not in (5, 87):
                raise OSError(error, "AssignProcessToJobObject failed")
            return
        self._job_handles[process.pid] = int(job)

    def unregister(self, process: subprocess.Popen[bytes]) -> None:
        with self._lock:
            self._processes.pop(process.pid, None)
            handle = self._job_handles.pop(process.pid, None)
            if handle:
                ctypes.WinDLL("kernel32", use_last_error=True).CloseHandle(ctypes.c_void_p(handle))

    def _kill(self, process: subprocess.Popen[bytes]) -> None:
        if process.poll() is not None:
            return
        try:
            if os.name == "nt":
                handle = self._job_handles.get(process.pid)
                if handle:
                    if not ctypes.WinDLL("kernel32", use_last_error=True).TerminateJobObject(ctypes.c_void_p(handle), 1):
                        raise OSError(ctypes.get_last_error(), "TerminateJobObject failed")
                else:
                    subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5, check=False)
                    if process.poll() is None:
                        process.kill()
            else:
                os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError, subprocess.TimeoutExpired):
            try:
                process.kill()
            except OSError:
                pass

    def trigger(self, reason: str = "manual") -> None:
        with self._lock:
            if self._event.is_set():
                return
            self._reason = reason
            self._event.set()
            processes = list(self._processes.values())
            for process in processes:
                self._kill(process)
        if self.on_abort:
            self.on_abort()

    def install_signal_handlers(self) -> None:
        """Install on the main thread; preserve prior handlers for restore()."""
        if threading.current_thread() is not threading.main_thread():
            raise RuntimeError("signal handlers must be installed from the main thread")
        for sig in (signal.SIGINT, signal.SIGTERM):
            self._old_handlers[sig] = signal.getsignal(sig)
            signal.signal(sig, lambda signum, _frame: self.trigger(signal.Signals(signum).name))

    def restore_signal_handlers(self) -> None:
        if threading.current_thread() is threading.main_thread():
            for sig, handler in self._old_handlers.items():
                signal.signal(sig, handler)
        self._old_handlers.clear()

    def start_sentinel_watcher(self, interval: float = 0.1) -> None:
        if interval <= 0:
            raise ValueError("interval must be positive")
        if self.stop_file is None:
            raise ValueError("stop_file is not configured")
        def watch() -> None:
            while not self._watcher_stop.wait(interval):
                if self.stop_file and self.stop_file.exists():
                    self.trigger("STOP sentinel")
        self._watcher = threading.Thread(target=watch, name="flakeguard-stop-watch", daemon=True)
        self._watcher.start()

    def stop_sentinel_watcher(self) -> None:
        if self._watcher:
            self._watcher_stop.set()
            self._watcher.join(timeout=1)

    def serve_http(self, host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
        """Start a loopback-only HTTP kill endpoint; caller owns server shutdown."""
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise ValueError("kill endpoint must bind to loopback")
        owner = self
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                if self.path != "/kill":
                    self.send_error(404); return
                owner.trigger("HTTP POST /kill")
                self.send_response(202); self.end_headers()
            def log_message(self, *_args: object) -> None:
                return
        server = ThreadingHTTPServer((host, port), Handler)
        threading.Thread(target=server.serve_forever, name="flakeguard-kill-http", daemon=True).start()
        return server

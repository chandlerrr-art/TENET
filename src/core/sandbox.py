"""Disposable git worktrees and secret-stripped subprocess execution."""
from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import tempfile
import uuid
import sys
from pathlib import Path
from typing import Mapping, Sequence

from .kill_switch import KillSwitch
from .preflight import rmtree_force
from .audit import AuditLogger

_SECRET_SUFFIXES = ("_API_KEY", "_SECRET", "_TOKEN")
_SECRET_PREFIXES = ("AWS_", "GITHUB_", "OPENAI_", "GEMINI_", "ANTHROPIC_")


class SandboxError(RuntimeError):
    """Actionable failure while preparing or executing an isolated worktree."""


def sanitized_environment(*, allowlist: Sequence[str] = (), base: Mapping[str, str] | None = None, additions: Mapping[str, str] | None = None) -> dict[str, str]:
    """Copy an environment while removing credentials unless their names are allowed."""
    source = dict(os.environ if base is None else base)
    allowed = set(allowlist)
    clean = {key: value for key, value in source.items() if key in allowed or not (key.upper().startswith(_SECRET_PREFIXES) or key.upper().endswith(_SECRET_SUFFIXES))}
    for key, value in (additions or {}).items():
        if key not in allowed and (key.upper().startswith(_SECRET_PREFIXES) or key.upper().endswith(_SECRET_SUFFIXES)):
            raise ValueError(f"refusing to inject secret environment variable {key!r} without allowlisting")
        clean[key] = value
    return clean


class Sandbox:
    """Create a detached worktree per run; all child commands get scrubbed env + own group."""
    def __init__(self, repository: str | Path, *, kill_switch: KillSwitch | None = None,
                 allow_env: Sequence[str] = (), python_executable: str | Path | None = None,
                 audit_logger: AuditLogger | None = None) -> None:
        self.repository = Path(repository).resolve()
        self.kill_switch = kill_switch or KillSwitch()
        self.allow_env = tuple(allow_env)
        # Preserve venv symlink paths; .resolve() jumps to the base interpreter and drops site-packages.
        self.python_executable = os.path.abspath(python_executable) if python_executable else sys.executable
        self.audit_logger = audit_logger

    def _log(self, event: str, payload: dict[str, object]) -> None:
        if self.audit_logger:
            self.audit_logger.log(event, payload)

    @staticmethod
    def _safe_command(command: Sequence[str]) -> list[str]:
        """Keep useful argv context while suppressing obvious inline credentials."""
        safe = []
        for value in command:
            item = str(value)
            if re.search(r"(?:api[_-]?key|secret|token|password|passwd)=", item, re.I) or re.search(r"://[^/@:]+:[^/@]+@", item):
                item = "[REDACTED]"
            safe.append(item)
        return safe

    @staticmethod
    def _git() -> str:
        git = shutil.which("git")
        if not git:
            raise SandboxError("git executable not found; install Git and ensure it is on PATH")
        return git

    def _run(self, args: Sequence[str], *, cwd: Path | None = None, timeout: float | None = None, env: Mapping[str, str] | None = None, cleanup: bool = False) -> subprocess.CompletedProcess[bytes]:
        if self.kill_switch.aborted and not cleanup:
            raise RuntimeError("run aborted by kill switch")
        kwargs: dict[str, object] = {"cwd": str(cwd or self.repository), "env": dict(env or sanitized_environment(allowlist=self.allow_env)), "stdin": subprocess.DEVNULL, "stdout": subprocess.PIPE, "stderr": subprocess.PIPE, "start_new_session": os.name != "nt"}
        if os.name == "nt":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        process = subprocess.Popen(list(args), **kwargs)  # type: ignore[arg-type]
        registered = False
        if not cleanup:
            self.kill_switch.register(process)
            registered = True
        try:
            out, err = process.communicate(timeout=timeout)
            if self.kill_switch.aborted and not cleanup:
                raise RuntimeError("run aborted by kill switch")
            return subprocess.CompletedProcess(args, process.returncode, out, err)
        except subprocess.TimeoutExpired:
            self.kill_switch._kill(process)
            process.communicate()
            raise TimeoutError(f"command timed out after {timeout}s: {args[0]}")
        finally:
            if registered:
                self.kill_switch.unregister(process)

    def create_worktree(self, revision: str, *, parent: str | Path | None = None) -> Path:
        root = Path(parent) if parent else Path(tempfile.gettempdir())
        root.mkdir(parents=True, exist_ok=True)
        path = root / f"tenet-{uuid.uuid4().hex}"
        result = self._run([self._git(), "worktree", "add", "--detach", str(path), revision])
        if result.returncode:
            self._log("SANDBOX_CREATE_FAILED", {"revision": revision, "returncode": result.returncode})
            raise SandboxError(f"git worktree add failed: {result.stderr.decode(errors='replace').strip()}")
        self._log("SANDBOX_CREATED", {"revision": revision, "worktree": str(path)})
        return path

    def remove_worktree(self, path: str | Path) -> None:
        target = Path(path).resolve()
        result = self._run([self._git(), "worktree", "remove", "--force", str(target)], cleanup=True)
        if result.returncode:
            # Force cleanup only after git has been asked to unregister it.
            try:
                rmtree_force(target)
            except OSError:
                shutil.rmtree(target, ignore_errors=True)
            self._run([self._git(), "worktree", "prune"], cleanup=True)

    def run_in_worktree(self, command: Sequence[str], worktree: str | Path, *,
                        timeout: float | None = None, env: Mapping[str, str] | None = None,
                        cleanup: bool = False) -> subprocess.CompletedProcess[bytes]:
        """Run in an already-created worktree with the same scrubbed env and kill registration.

        The path must be a Git worktree (its ``.git`` entry is a file or directory),
        which prevents callers from accidentally treating an arbitrary host directory
        as an isolated execution root.
        """
        target = Path(worktree).resolve(strict=True)
        if not target.is_dir() or not (target / ".git").exists():
            raise SandboxError(f"execution path is not a Git worktree: {target}")
        clean = sanitized_environment(allowlist=self.allow_env, additions=env)
        safe_command = self._safe_command(command)
        self._log("SANDBOX_EXECUTION_STARTED", {"command": safe_command, "worktree": str(target), "timeout": timeout})
        try:
            result = self._run(command, cwd=target, timeout=timeout, env=clean, cleanup=cleanup)
        except Exception as exc:
            self._log("SANDBOX_EXECUTION_FAILED", {"command": safe_command, "worktree": str(target), "error_type": type(exc).__name__})
            raise
        self._log("SANDBOX_EXECUTION_COMPLETED", {"command": safe_command, "worktree": str(target), "returncode": result.returncode})
        return result

    def run(self, command: Sequence[str], *, revision: str = "HEAD", timeout: float | None = None, worktree_parent: str | Path | None = None, env: Mapping[str, str] | None = None) -> subprocess.CompletedProcess[bytes]:
        """Run one command in a temporary detached worktree, always removing it."""
        tree = self.create_worktree(revision, parent=worktree_parent)
        try:
            clean = sanitized_environment(allowlist=self.allow_env, additions=env)
            safe_command = self._safe_command(command)
            self._log("SANDBOX_EXECUTION_STARTED", {"command": safe_command, "revision": revision, "timeout": timeout})
            try:
                result = self._run(command, cwd=tree, timeout=timeout, env=clean)
            except Exception as exc:
                self._log("SANDBOX_EXECUTION_FAILED", {"command": safe_command, "revision": revision, "error_type": type(exc).__name__})
                raise
            self._log("SANDBOX_EXECUTION_COMPLETED", {"command": safe_command, "revision": revision, "returncode": result.returncode})
            return result
        finally:
            self.remove_worktree(tree)
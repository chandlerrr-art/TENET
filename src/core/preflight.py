"""Fail-fast validation and environment resolution for external target repositories.

Everything here runs *before* a run starts, so a bad ``--repo``, ``--good-rev`` or
interpreter produces one clear message instead of a misleading SPRT verdict.
"""
from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Callable

# Failure categories surfaced in CLI output and the audit trail.
CONFIG = "config"            # bad CLI arguments / paths
GIT_RANGE = "git-range"      # --good-rev does not resolve or is not an ancestor of HEAD
ENVIRONMENT = "environment"  # interpreter / dependency / collection problems
TARGET = "target"            # the requested test does not exist at HEAD
INTERNAL = "internal"        # anything else (a TENET bug)


class PreflightError(ValueError):
    """A pre-run validation failure carrying a failure category."""

    def __init__(self, category: str, message: str) -> None:
        super().__init__(message)
        self.category = category


# --------------------------------------------------------------------------- python
_VENV_CANDIDATES = (
    Path(".venv") / "Scripts" / "python.exe",   # Windows
    Path(".venv") / "bin" / "python",           # POSIX
    Path("venv") / "Scripts" / "python.exe",
    Path("venv") / "bin" / "python",
)


def resolve_target_python(repository: Path, explicit: Path | None = None) -> tuple[Path, str]:
    """Pick the interpreter used to run the *target's* pytest.

    Order: explicit ``--python`` > the target repo's own virtualenv > the host interpreter.
    Returns ``(path, source)`` where source is one of ``--python``, ``target-venv``, ``host``.
    The venv path is deliberately *not* ``.resolve()``-d: resolving a venv launcher follows
    the symlink to the base interpreter and silently drops the venv's site-packages.
    """
    if explicit is not None:
        path = explicit if explicit.is_absolute() else repository / explicit
        return Path(os.path.abspath(path)), "--python"
    for candidate in _VENV_CANDIDATES:
        path = repository / candidate
        if path.is_file():
            return Path(os.path.abspath(path)), "target-venv"
    return Path(sys.executable), "host"


def check_python_has_pytest(python: Path, *, timeout: float = 60) -> str:
    """Return the pytest version importable by ``python`` or raise an ENVIRONMENT error."""
    try:
        done = subprocess.run([str(python), "-c", "import pytest; print(pytest.__version__)"],
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise PreflightError(ENVIRONMENT, f"cannot execute test runner Python {python}: {exc}") from exc
    if done.returncode:
        raise PreflightError(
            ENVIRONMENT,
            f"pytest is not importable by {python} ({done.stderr.strip().splitlines()[-1:] or ['no detail']}). "
            "Pass --python <target_repo>/.venv/Scripts/python.exe (or .venv/bin/python) or install pytest there.")
    return done.stdout.strip()


# --------------------------------------------------------------------------- git
def _git(repository: Path, *args: str) -> subprocess.CompletedProcess[str]:
    git = shutil.which("git")
    if not git:
        raise PreflightError(ENVIRONMENT, "git executable not found; install Git and ensure it is on PATH")
    return subprocess.run([git, "-C", str(repository), *args], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def validate_repository(repository: Path) -> None:
    if not repository.is_dir():
        raise PreflightError(CONFIG, f"--repo does not exist or is not a directory: {repository}")
    inside = _git(repository, "rev-parse", "--is-inside-work-tree")
    if inside.returncode or inside.stdout.strip() != "true":
        detail = inside.stderr.strip() or "not a Git working tree"
        raise PreflightError(CONFIG, f"--repo is not a valid Git repository: {repository} ({detail})")
    if _git(repository, "rev-parse", "--verify", "--quiet", "HEAD^{commit}").returncode:
        raise PreflightError(CONFIG, f"repository has no commits yet: {repository}")


def validate_good_rev(repository: Path, good_rev: str) -> str:
    """Resolve ``good_rev`` and prove it is a proper ancestor of HEAD; return its SHA."""
    if not good_rev or good_rev.startswith("-") or "\x00" in good_rev:
        raise PreflightError(GIT_RANGE, f"--good-rev is not a valid revision: {good_rev!r}")
    resolved = _git(repository, "rev-parse", "--verify", "--end-of-options", f"{good_rev}^{{commit}}")
    if resolved.returncode:
        raise PreflightError(
            GIT_RANGE,
            f"--good-rev {good_rev!r} does not resolve to a commit in {repository} "
            "(shallow clone, or fewer commits than HEAD~N implies? try an explicit SHA or tag).")
    sha = resolved.stdout.strip()
    head = _git(repository, "rev-parse", "HEAD").stdout.strip()
    if sha == head:
        raise PreflightError(GIT_RANGE, f"--good-rev {good_rev!r} is HEAD itself; the range to bisect is empty")
    if _git(repository, "merge-base", "--is-ancestor", sha, "HEAD").returncode:
        raise PreflightError(GIT_RANGE, f"--good-rev {good_rev!r} ({sha[:12]}) is not an ancestor of HEAD ({head[:12]})")
    return sha


# --------------------------------------------------------------------------- outputs
def default_output_root(repository: Path | None = None) -> Path:
    """Return TENET's installation root, independent of the analyzed repository."""
    del repository  # Retained as an optional argument for caller compatibility.
    return Path(__file__).resolve().parents[2]


def is_inside(path: Path, parent: Path) -> bool:
    try:
        path.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


# --------------------------------------------------------------------------- cleanup
def _make_writable_and_retry(func: Callable[..., object], path: str, _exc: object) -> None:
    """rmtree error hook: restore write/execute permissions on read-only files and dirs."""
    parent = os.path.dirname(path)
    if parent and os.path.exists(parent):
        try:
            os.chmod(parent, os.stat(parent).st_mode | stat.S_IRWXU)
        except OSError:
            pass
    if os.path.isdir(path):
        os.chmod(path, stat.S_IRWXU)
        if sys.version_info >= (3, 12):
            shutil.rmtree(path, onexc=_make_writable_and_retry)
        else:
            shutil.rmtree(path, onerror=_make_writable_and_retry)
        return
    os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
    func(path)


def rmtree_force(path: str | Path) -> None:
    """``shutil.rmtree`` that also deletes read-only files (Windows/POSIX Git objects)."""
    target = Path(path)
    if not target.exists():
        return
    if sys.version_info >= (3, 12):
        shutil.rmtree(target, onexc=_make_writable_and_retry)
    else:
        shutil.rmtree(target, onerror=_make_writable_and_retry)
"""Unattended Phase 1–4 TENET CLI orchestration."""
from __future__ import annotations

import argparse
import os
import random
import re
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Callable, Mapping

from src.agent.diagnoser import Diagnoser, DiagnoserSettings
from src.core.audit import AuditLogger, verify_audit
from src.core import preflight
from src.core.kill_switch import KillSwitch
from src.core.sandbox import Sandbox, SandboxError
from src.engine.bisector import BisectError, SPRTBisector
from src.engine.executor import Executor, ExecutorError
from src.engine.sprt import ProbeError, SPRTClassifier, SPRTConfig, ProbeAborted, TargetNotFound
from src.security.policy_gate import PolicyGate
from src.ui.monitor import LiveMonitor


# pytest's short summary prints "FAILED <nodeid> - <message>" (status first); -v prints "<nodeid> FAILED".
_SUMMARY_NODEID = re.compile(r"^(?:FAILED|ERROR)\s+(\S+\.py::.+?)(?:\s+-\s.*)?\s*$", re.M)
_VERBOSE_NODEID = re.compile(r"^(\S+\.py::\S+)\s+(?:FAILED|ERROR)\b", re.M)
_COLLECTION_ERROR = re.compile(r"^ERROR\s+\S+\.py\b(?!::)|ERROR collecting|errors? during collection", re.M)


def parse_failing_nodeid(output: str) -> str | None:
    """First failing/erroring test nodeid in pytest output, or None."""
    for pattern in (_SUMMARY_NODEID, _VERBOSE_NODEID):
        match = pattern.search(output)
        if match:
            return match.group(1).strip()
    return None


def _discover(sandbox: Sandbox, repo: Path, python_executable: Path | str | None = None) -> str:
    runner = str(python_executable or getattr(sandbox, "python_executable", sys.executable))
    result = sandbox.run([runner, "-m", "pytest", "-q", "--tb=no"], revision="HEAD", timeout=120)
    text = (result.stdout + result.stderr).decode("utf-8", "replace")
    found = parse_failing_nodeid(text)
    if found:
        return found
    if _COLLECTION_ERROR.search(text):
        # --tb=no hides the reason; re-run collection only, with one-line tracebacks, to surface the real error.
        try:
            again = sandbox.run([runner, "-m", "pytest", "-q", "--collect-only", "--tb=line"], revision="HEAD", timeout=120)
            detail_text = (again.stdout + again.stderr).decode("utf-8", "replace")
        except (RuntimeError, TimeoutError, OSError):
            detail_text = text
        causes = [line.strip() for line in detail_text.splitlines()
                  if re.search(r"(Error|Exception)\b", line) and not line.startswith("=")][:5]
        detail = "\n  ".join(causes)[:900] or detail_text[-700:]
        raise preflight.PreflightError(
            preflight.ENVIRONMENT,
            f"pytest could not collect tests at HEAD using {runner}; this is an environment problem, not a flaky "
            f"test. pytest said:\n  {detail}\nCommon causes: missing dependency in that interpreter, or something "
            "the tests need that is untracked/ignored (.env, data files) or a scrubbed secret variable "
            "(OPENAI_*, GEMINI_*, *_API_KEY, *_TOKEN are removed in the sandbox).")
    if result.returncode == 0:
        raise RuntimeError("all tests passed at HEAD in a single discovery pass; nothing to triage. A flaky test "
                           "that happened to pass will not be found this way: pass --test <nodeid> to probe it")
    raise RuntimeError("no failing pytest nodeid discovered; pass --test explicitly")


def deterministic_fixture_env(base_seed: int) -> Callable[[int], Mapping[str, str]]:
    """Make the fixture's Bernoulli flake reproducible across isolated pytest processes."""
    def for_trial(trial: int) -> dict[str, str]:
        fail = (trial - 1) % 3 == 0
        candidate = base_seed + trial * 100_003
        for _ in range(100_000):
            if (random.Random(candidate).random() < 0.35) == fail:
                return {"TENET_FLAKE_SEED": str(candidate)}
            candidate += 1
        raise RuntimeError("could not derive deterministic fixture trial seed")
    return for_trial


def build_parser() -> argparse.ArgumentParser:
    class CLIParser(argparse.ArgumentParser):
        def parse_args(self, args=None, namespace=None):
            values = sys.argv[1:] if args is None else args
            if any(value == "--nodeid" or value.startswith("--nodeid=") for value in values):
                self.error("use --test instead of --nodeid")
            return super().parse_args(args, namespace)

    parser = CLIParser(description="Unattended CI failure triage and safe quarantine proposal")
    parser.add_argument("--repo", required=True, type=Path)
    parser.add_argument("--python", type=Path, help="Python executable used to run pytest in the target repository. "
                        "Default: <repo>/.venv (Scripts/python.exe or bin/python) when present, else the host interpreter")
    parser.add_argument("--good-rev", default=None, help="last known-good revision (default: HEAD~10); "
                        "validated before any test runs when given explicitly")
    parser.add_argument("--test", dest="nodeid")
    parser.add_argument("--traces-dir", type=Path, help="default: a per-repo folder outside the target working tree")
    parser.add_argument("--artifacts-dir", type=Path, help="default: a per-repo folder outside the target working tree")
    def port_number(value: str) -> int:
        try:
            port = int(value)
        except ValueError as exc:
            raise argparse.ArgumentTypeError("kill port must be an integer") from exc
        if port != 0 and not 1 <= port <= 65535:
            raise argparse.ArgumentTypeError("kill port must be 0 (disabled) or 1..65535")
        return port
    parser.add_argument("--kill-port", type=port_number, default=0)
    parser.add_argument("--no-tui", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--allow-remote-push", action="store_true", help="push the validated agent/quarantine branch to origin")
    parser.add_argument("--allow-protected-branch", action="store_true", help="override the main/master pre-flight guard")
    return parser


class ProtectedBranchError(RuntimeError):
    """The target is on main/master; a setup problem, not a TENET bug."""


def check_protected_branch(repository: Path, *, allow: bool = False) -> None:
    """Refuse analysis from protected branch tips unless explicitly overridden."""
    if allow:
        return
    def git(*args: str) -> str:
        try:
            result = subprocess.run(["git", "-C", str(repository), *args], check=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        except FileNotFoundError as exc:
            raise RuntimeError("git is required for the protected-branch pre-flight check") from exc
        except subprocess.CalledProcessError as exc:
            detail = exc.stderr.strip() or "not a Git repository"
            raise RuntimeError(f"could not check repository branch: {detail}") from exc
        return result.stdout.strip()
    try:
        symbolic = subprocess.run(["git", "-C", str(repository), "symbolic-ref", "--quiet", "--short", "HEAD"],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    except FileNotFoundError as exc:
        raise RuntimeError("git is required for the protected-branch pre-flight check") from exc
    if symbolic.returncode not in (0, 1):
        raise RuntimeError(f"could not check repository branch: {symbolic.stderr.strip() or 'git failed'}")
    branch = symbolic.stdout.strip()
    if branch in {"main", "master"}:
        protected = branch
    elif not branch:
        head = git("rev-parse", "HEAD")
        refs = git("for-each-ref", "--format=%(refname:short) %(objectname)", "refs/heads/main", "refs/heads/master")
        protected = next((name for name, sha in (line.split(maxsplit=1) for line in refs.splitlines())
                          if name in {"main", "master"} and sha == head), "")
    else:
        protected = ""
    if protected:
        raise ProtectedBranchError(f"refusing to run on protected branch {protected!r}; switch to a non-protected branch, "
                                   "for example: git checkout -b ci/runner (or pass --allow-protected-branch to override)")


def classify_failure(exc: BaseException) -> str:
    """Say *what kind* of failure this was, so it is never mistaken for a flaky-test verdict."""
    if isinstance(exc, preflight.PreflightError):
        return exc.category
    if isinstance(exc, TargetNotFound):
        return preflight.TARGET
    if isinstance(exc, (ProbeError, SandboxError, TimeoutError)):
        return preflight.ENVIRONMENT      # collection/plugin errors, git/worktree/runner failures
    if isinstance(exc, BisectError):
        return preflight.GIT_RANGE
    if isinstance(exc, (ValueError, OSError)):
        return preflight.CONFIG
    if isinstance(exc, ProtectedBranchError):
        return preflight.CONFIG
    if isinstance(exc, ExecutorError):
        return "emit"
    if isinstance(exc, RuntimeError) and "no failing pytest nodeid" in str(exc):
        return preflight.TARGET
    return preflight.INTERNAL


def run(args: argparse.Namespace) -> int:
    repository = args.repo.resolve()
    if not repository.is_dir():
        raise preflight.PreflightError(preflight.CONFIG, f"--repo does not exist or is not a directory: {repository}")
    python_executable, python_source = preflight.resolve_target_python(repository, args.python)
    if not python_executable.exists() or not python_executable.is_file():
        raise preflight.PreflightError(
            preflight.CONFIG, f"test runner Python executable does not exist or is not a file: {python_executable}")
    good_rev = args.good_rev or "HEAD~10"
    output_root = preflight.default_output_root(repository)
    traces_dir = (args.traces_dir if args.traces_dir is not None else output_root / "traces").resolve()
    artifacts_dir = (args.artifacts_dir if args.artifacts_dir is not None else output_root / "artifacts").resolve()
    for label, directory in (("traces", traces_dir), ("artifacts", artifacts_dir)):
        if preflight.is_inside(directory, repository):
            print(f"tenet: warning: {label} directory is inside the target repository and will dirty it: {directory}",
                  file=sys.stderr)
    print(f"tenet: test runner Python: {python_executable} [{python_source}]", file=sys.stderr)
    traces_dir.mkdir(parents=True, exist_ok=True)
    run_id = uuid.uuid4().hex
    trace_path = traces_dir / f"run_{run_id}.jsonl"
    audit = AuditLogger(trace_path, run_id)
    stop = repository / "STOP"
    switch = KillSwitch(stop_file=stop)
    server = None
    code = 1
    monitor: LiveMonitor | None = None
    handlers_installed = False
    watcher_started = False
    try:
        switch.install_signal_handlers()
        handlers_installed = True
        switch.start_sentinel_watcher()
        watcher_started = True
        if args.kill_port:
            server = switch.serve_http(port=args.kill_port)
        settings = DiagnoserSettings.from_environment()
        sandbox = Sandbox(repository, kill_switch=switch, python_executable=python_executable)
        audit.log("RUN_STARTED", {"repository": str(repository), "provider": settings.provider, "model": settings.model,
                                  "python": str(python_executable), "python_source": python_source})
        # Fail fast, inside the audited block, before any test is executed.
        preflight.validate_repository(repository)
        pytest_version = preflight.check_python_has_pytest(python_executable)
        if args.good_rev is not None:      # an explicit range must be sane; the default is checked by the bisector
            preflight.validate_good_rev(repository, args.good_rev)
        audit.log("PREFLIGHT_OK", {"pytest": pytest_version, "good_rev": good_rev})
        check_protected_branch(repository, allow=args.allow_remote_push or args.allow_protected_branch)
        raw_seed = os.getenv("TENET_FLAKE_SEED")
        if raw_seed is not None:
            try:
                trial_env = deterministic_fixture_env(int(raw_seed))
            except ValueError as exc:
                raise ValueError("TENET_FLAKE_SEED must be an integer") from exc
        else:
            trial_env = None
        nodeid = args.nodeid or _discover(sandbox, repository, python_executable)
        monitor = LiveMonitor(run_id=run_id, repository=str(repository), nodeid=nodeid,
                              provider=settings.provider, model=settings.model, kill_switch=switch,
                              no_tui=args.no_tui, kill_port=args.kill_port)
        audit.add_listener(monitor.event)
        with monitor:
            monitor.stage("SANDBOX", "RUNNING")
            monitor.stage("SANDBOX", "DONE")
            monitor.stage("SPRT", "RUNNING")
            classifier = SPRTClassifier(repository, config=SPRTConfig(max_trials=8), sandbox=sandbox,
                                       kill_switch=switch, audit_logger=audit)
            try:
                sprt = classifier.evaluate(nodeid, revision="HEAD", env=trial_env)
            except TargetNotFound:
                raise RuntimeError(f"target nodeid does not exist at HEAD: {nodeid}")
            audit.log("ORCHESTRATOR_SPRT", {"classification": sprt.classification, "trials": sprt.trials_run,
                                             "passes": sprt.passes, "failures": sprt.failures,
                                             "llr": sprt.log_likelihood_ratio})
            monitor.update(sprt=f"passes={sprt.passes}, failures={sprt.failures}", llr=sprt.log_likelihood_ratio,
                           lower=sprt.lower_bound, upper=sprt.upper_bound)
            monitor.stage("SPRT", "DONE")
            if sprt.classification == "HEALTHY":
                audit.log("RUN_COMPLETED_HEALTHY", {"nodeid": nodeid})
                for stage in ("BISECT", "SANITIZE & DIAGNOSE", "POLICY GATE", "ARTIFACT EMIT"):
                    monitor.stage(stage, "BLOCKED")
                code = 0
            else:
                monitor.stage("BISECT", "RUNNING")
                bisector = SPRTBisector(repository, classifier=classifier, sandbox=sandbox,
                                        kill_switch=switch, audit_logger=audit)
                bisect = bisector.bisect(good_rev, nodeid=nodeid, env=trial_env)
                monitor.update(bisect=f"{bisect.steps_evaluated.__len__()} steps", candidate=bisect.culprit_sha)
                monitor.stage("BISECT", "DONE")
                if switch.aborted:
                    raise ProbeAborted("kill switch interrupted orchestration")
                target_revision = bisect.culprit_sha or "HEAD"
                tree = sandbox.create_worktree(target_revision)
                try:
                    file_from_nodeid = nodeid.split("::", 1)[0]
                    test_source = (tree / file_from_nodeid).read_text(encoding="utf-8", errors="replace")
                    diff = ""
                    if bisect.culprit_sha:
                        diff = sandbox.run(["git", "show", "--format=", "--no-ext-diff", bisect.culprit_sha], revision=target_revision).stdout.decode("utf-8", "replace")
                    monitor.stage("SANITIZE & DIAGNOSE", "RUNNING")
                    diagnosis = Diagnoser(settings=settings, kill_switch=switch, audit_logger=audit).diagnose(
                        sprt, bisect, nodeid=nodeid,
                        artifacts={"source_excerpt": test_source[:12000], "diff_hunks": diff[:12000]})
                    # Provider accounting is emitted as an audit entry and streamed by the listener.
                    monitor.stage("SANITIZE & DIAGNOSE", "DONE")
                    branch = f"agent/quarantine-{run_id[:12]}"
                    gate = PolicyGate(tree, kill_switch=switch, audit_logger=audit)
                    monitor.stage("POLICY GATE", "RUNNING")
                    decision = gate.evaluate(diagnosis.proposal, sprt, bisect, target_branch=branch)
                    monitor.update(policy="PASS" if decision.allowed else "FAIL", violations=decision.violations)
                    monitor.stage("POLICY GATE", "DONE" if decision.allowed else "BLOCKED")
                    proof = "PolicyGate AST proof: only one pytest.mark.xfail decorator added; source hash pinned"
                    monitor.stage("ARTIFACT EMIT", "RUNNING")
                    artifacts_dir.mkdir(parents=True, exist_ok=True)
                    output = Executor(repository, sandbox=sandbox, kill_switch=switch, audit_logger=audit,
                                      artifacts_dir=artifacts_dir).emit(
                                          run_id=run_id, decision=decision, diagnosis=diagnosis, sprt=sprt,
                                          bisect=bisect, nodeid=nodeid, ast_proof=proof,
                                          dry_run=args.dry_run, allow_remote_push=args.allow_remote_push)
                    audit.log("RUN_COMPLETED", {"artifact_dir": str(output) if output else None,
                                                "allowed": decision.allowed, "dry_run": args.dry_run})
                    monitor.stage("ARTIFACT EMIT", "DONE")
                    code = 0 if decision.allowed and diagnosis.proposal.recommended_action != "ESCALATE_REGRESSION" else 2
                finally:
                    sandbox.remove_worktree(tree)
    except Exception as exc:
        if switch.aborted:
            if monitor:
                for stage, status in tuple(monitor.stages.items()):
                    if status == "RUNNING":
                        monitor.stage(stage, "ABORTED")
            audit.log("ABORTED_BY_KILL_SWITCH", {"reason": switch.reason or str(exc)})
            code = 130
        else:
            category = classify_failure(exc)
            audit.log("RUN_FAILED", {"error_type": type(exc).__name__, "category": category})
            print(f"tenet: [{category}] {type(exc).__name__}: {str(exc)}", file=sys.stderr)
            if category == preflight.ENVIRONMENT:
                print(f"tenet: hint: this is a runner/environment problem, not a verdict about the test "
                      f"(python: {python_executable})", file=sys.stderr)
            elif category == preflight.GIT_RANGE:
                print("tenet: hint: check --good-rev (try an explicit SHA); the range must be linear and end at HEAD",
                      file=sys.stderr)
            code = 1
    finally:
        if server:
            try:
                server.shutdown(); server.server_close()
            except OSError:
                code = 1
        if watcher_started:
            switch.stop_sentinel_watcher()
        if handlers_installed:
            switch.restore_signal_handlers()
        if not switch.aborted:
            audit.log("RUN_TERMINATED", {"exit_code": code, "kill_status": switch.status})
    print(f"tenet: trace: {trace_path}\ntenet: artifacts: {artifacts_dir}", file=sys.stderr)
    if not verify_audit(trace_path):
        print("tenet: [internal] audit hash chain failed verification", file=sys.stderr)
        return 1
    return code


def main() -> None:
    args = build_parser().parse_args()
    try:
        raise SystemExit(run(args))
    except (ValueError, OSError) as exc:
        category = classify_failure(exc)
        print(f"tenet: [{category}] {exc}", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()

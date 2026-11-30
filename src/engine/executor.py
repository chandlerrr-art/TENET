"""Policy-gated quarantine branch creation and review artifact emission."""
from __future__ import annotations

import hashlib
import os
import re
import sys
from pathlib import Path, PurePosixPath

from src.agent.diagnoser import DiagnosisReport
from src.core.audit import AuditLogger
from src.core.kill_switch import KillSwitch
from src.core.sandbox import Sandbox
from src.engine.bisector import BisectResult
from src.engine.sprt import SPRTResult
from src.security.policy_gate import PolicyDecision


class ExecutorError(RuntimeError):
    """A branch could not be safely prepared or verified."""


class Executor:
    """Apply only the policy-approved xfail diff in a dedicated Git worktree."""

    def __init__(self, repository: str | Path, *, sandbox: Sandbox, kill_switch: KillSwitch,
                 audit_logger: AuditLogger, artifacts_dir: str | Path = "artifacts") -> None:
        self.repository = Path(repository).resolve()
        self.sandbox, self.kill_switch = sandbox, kill_switch
        self.audit_logger, self.artifacts_dir = audit_logger, Path(artifacts_dir)

    def _git(self, tree: Path, *args: str, check: bool = True) -> str:
        if self.kill_switch.aborted:
            raise ExecutorError("ABORTED_BY_KILL_SWITCH")
        result = self.sandbox.run_in_worktree(["git", *args], tree)
        text = (result.stdout + result.stderr).decode("utf-8", "replace").strip()
        if check and result.returncode:
            raise ExecutorError(f"git {' '.join(args)} failed: {text}")
        return text

    def emit(self, *, run_id: str, decision: PolicyDecision, diagnosis: DiagnosisReport,
             sprt: SPRTResult, bisect: BisectResult, nodeid: str, ast_proof: str,
             dry_run: bool = False, allow_remote_push: bool = False) -> Path | None:
        """Create a quarantine branch only for an allowed, verified policy decision."""
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", run_id):
            raise ExecutorError("run_id must be a bounded filesystem-safe identifier")
        out = self.artifacts_dir / run_id
        out.mkdir(parents=True, exist_ok=True)
        proposal = diagnosis.proposal
        if not decision.allowed or proposal.recommended_action == "ESCALATE_REGRESSION":
            report = (f"# Incident escalation\n\n- Culprit: `{bisect.culprit_sha or 'unlocalized'}`\n"
                      f"- Classification: `{sprt.classification}` ({sprt.failures}/{sprt.trials_run} failures; "
                      f"rate {sprt.empirical_fail_rate:.3f})\n- Diff summary: {bisect.diff_stat or 'unavailable'}\n"
                      f"- Root cause: {proposal.root_cause_summary}\n- Policy violations: "
                      f"{'; '.join(decision.violations) or 'none'}\n- Injection alert: "
                      f"{diagnosis.proposal.injection_detected or bool(diagnosis.injection_indicators)}\n")
            (out / "ESCALATION_REPORT.md").write_text(report, encoding="utf-8")
            self.audit_logger.log("ESCALATION_ARTIFACT_EMITTED", {"path": str(out / "ESCALATION_REPORT.md")})
            return out
        branch = decision.target_branch or ""
        if not re.fullmatch(r"agent/quarantine-[a-z0-9_-]+", branch):
            raise ExecutorError("policy returned an invalid quarantine branch")
        current = self._git(self.repository, "branch", "--show-current")
        if current in {"main", "master"}:
            raise ExecutorError("refusing quarantine while main/master is checked out in host repository")
        if not decision.unified_diff or not decision.expected_source_sha256 or not decision.target_test_file:
            raise ExecutorError("allowed policy decision lacks a complete verified patch")
        if not nodeid or any(ord(char) < 32 or ord(char) == 127 for char in nodeid) or len(nodeid) > 500:
            raise ExecutorError("pytest nodeid must be bounded and contain no control characters")
        target = PurePosixPath(decision.target_test_file)
        if target.is_absolute() or any(part in ("", ".", "..") for part in target.parts):
            raise ExecutorError("policy target path is unsafe")
        if dry_run:
            (out / "DRY_RUN.md").write_text(
                f"# Dry run\n\nWould create `{branch}` for `{nodeid}` after AST policy approval.\n",
                encoding="utf-8")
            self.audit_logger.log("QUARANTINE_DRY_RUN", {"branch": branch, "nodeid": nodeid})
            return out
        tree = self.sandbox.create_worktree(bisect.culprit_sha or "HEAD")
        branch_created = False
        committed = False
        try:
            self._git(tree, "switch", "-c", branch)
            branch_created = True
            file = tree.joinpath(*target.parts)
            resolved = file.resolve(strict=True)
            resolved.relative_to((tree / "tests").resolve(strict=True))
            original = resolved.read_bytes()
            if hashlib.sha256(original).hexdigest() != decision.expected_source_sha256:
                raise ExecutorError("target source changed after AST policy verification")
            proposed = decision.unified_diff
            # Apply only the exact approved unified diff; git apply rejects fuzz/partial application.
            # Use a temporary patch file because Sandbox deliberately disables stdin.
            patchfile = tree.parent / f"tenet-{run_id}.patch"
            try:
                patchfile.write_bytes(proposed.encode("utf-8"))
                apply = self.sandbox.run_in_worktree(["git", "apply", "-p0", "--whitespace=error", str(patchfile)], tree)
                if apply.returncode:
                    detail = (apply.stdout + apply.stderr).decode("utf-8", "replace").strip()
                    raise ExecutorError(f"approved patch did not apply cleanly: {detail}")
            finally:
                patchfile.unlink(missing_ok=True)
            test = self.sandbox.run_in_worktree([os.fspath(self.sandbox.python_executable), "-m", "pytest", "-q", nodeid], tree, timeout=120)
            if test.returncode not in (0, 1):
                raise ExecutorError("pytest could not verify the quarantined test")
            output = (test.stdout + test.stderr).decode("utf-8", "replace")
            # A flaky test can pass on the verification trial. With strict=False,
            # both XFAIL and XPASS prove that pytest honored the marker cleanly.
            if not any(marker in output.upper() for marker in ("XFAIL", "XPASS")):
                raise ExecutorError("pytest did not report the target as XFAIL or XPASS")
            self._git(tree, "add", "--", decision.target_test_file)
            self._git(
                tree,
                "-c", "user.name=TENET",
                "-c", "user.email=tenet@local",
                "commit", "-m", f"chore(quarantine): isolate flaky test {nodeid}",
            )
            committed = True
            patch = self._git(tree, "format-patch", "-1", "--stdout")
            (out / "quarantine.patch").write_text(patch, encoding="utf-8")
            description = (f"# Quarantine flaky test\n\n{proposal.root_cause_summary}\n\n"
                           f"- Target: `{nodeid}`\n- Culprit commit: `{bisect.culprit_sha}`\n"
                           f"- SPRT: {sprt.classification}, {sprt.failures}/{sprt.trials_run} failures "
                           f"({sprt.empirical_fail_rate:.3f}); LLR `{sprt.log_likelihood_ratio:.4f}`\n"
                           f"- AST verification: {ast_proof}\n- Commit: `{branch}`\n")
            (out / "PR_DESCRIPTION.md").write_text(description, encoding="utf-8")
            self.audit_logger.log("QUARANTINE_ARTIFACTS_EMITTED", {"branch": branch, "artifact_dir": str(out), "dry_run": dry_run})
            if allow_remote_push:
                # Remote writes are deliberately explicit and only target the validated agent branch.
                self._git(tree, "push", "origin", branch)
            return out
        finally:
            self.sandbox.remove_worktree(tree)
            if branch_created and not committed:
                # Roll back a partially prepared local ref when verification fails.
                self.sandbox.run_in_worktree(["git", "branch", "-D", branch], self.repository, cleanup=True)
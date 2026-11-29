"""Binary localization whose commit decisions come from bounded SPRT probes."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, Mapping

from src.core.audit import AuditLogger
from src.core.kill_switch import KillSwitch
from src.core.sandbox import Sandbox
from src.engine.sprt import (
    ProbeAborted,
    ProbeError,
    SPRTClassifier,
    SPRTResult,
    TargetNotFound,
)


@dataclass(frozen=True, slots=True)
class BisectStep:
    commit_sha: str
    classification: str
    decision: str
    reason: str
    trials_run: int
    conclusive: bool


@dataclass(frozen=True, slots=True)
class BisectResult:
    culprit_sha: str | None
    parent_sha: str | None
    commit_subject: str | None
    commit_author: str | None
    diff_stat: str
    steps_evaluated: tuple[BisectStep, ...]
    probes_executed: int
    classification: str
    failure_snippets: tuple[str, ...] = ()
    reason: str = ""


class BisectError(RuntimeError):
    """Git history could not be safely resolved or bisected."""


class SPRTBisector:
    """Find the first failing commit on a linear first-parent range.

    The supplied good revision is a trusted known-good boundary. HEAD is probed
    first to establish a bad boundary. Missing nodeids count as GOOD (the test
    may not exist before its introducing commit); invalid pytest runs and
    inconclusive SPRT results stop the search without naming a culprit. Merge
    commits are rejected because a linear binary search could misattribute a
    side-branch change to the merge; graph-aware partitioning is required for
    those histories.
    """

    def __init__(
        self,
        repository: str | Path,
        *,
        classifier: SPRTClassifier | None = None,
        sandbox: Sandbox | None = None,
        kill_switch: KillSwitch | None = None,
        audit_logger: AuditLogger | None = None,
    ) -> None:
        self.repository = Path(repository).resolve()
        self.kill_switch = kill_switch or (sandbox.kill_switch if sandbox else
                                            classifier.kill_switch if classifier else KillSwitch())
        self.sandbox = sandbox or Sandbox(self.repository, kill_switch=self.kill_switch)
        if self.sandbox.kill_switch is not self.kill_switch:
            raise ValueError("sandbox and bisector must share the same KillSwitch")
        self.audit_logger = audit_logger
        self.classifier = classifier or SPRTClassifier(
            self.repository, sandbox=self.sandbox, kill_switch=self.kill_switch,
            audit_logger=audit_logger,
        )
        if self.classifier.sandbox is not self.sandbox:
            if sandbox is None:
                self.sandbox = self.classifier.sandbox
            else:
                raise ValueError("classifier and bisector must share the same Sandbox")
        if self.classifier.repository != self.repository or self.sandbox.repository != self.repository:
            raise ValueError("classifier, sandbox, and bisector must target the same repository")

    def _log(self, event: str, payload: dict[str, object]) -> None:
        if self.audit_logger:
            self.audit_logger.log(event, payload)

    def _git(self, *args: str, revision: str = "HEAD", allow_failure: bool = False) -> str:
        if self.kill_switch.aborted:
            raise ProbeAborted("ABORTED_BY_KILL_SWITCH")
        try:
            completed = self.sandbox.run(["git", *args], revision=revision)
        except RuntimeError as exc:
            if self.kill_switch.aborted:
                raise ProbeAborted("ABORTED_BY_KILL_SWITCH") from exc
            raise BisectError(f"could not run git {' '.join(args)}: {exc}") from exc
        output = (completed.stdout + b"\n" + completed.stderr).decode("utf-8", errors="replace").strip()
        if completed.returncode and not allow_failure:
            raise BisectError(f"git {' '.join(args)} failed ({completed.returncode}): {output}")
        return output

    def _resolve(self, revision: str) -> str:
        if not revision or "\x00" in revision:
            raise ValueError("revision must be a non-empty Git revision")
        return self._git("rev-parse", "--verify", "--end-of-options", f"{revision}^{{commit}}")

    def bisect(self, good_sha: str, *, head: str = "HEAD", nodeid: str,
               env: Mapping[str, str] | Callable[[int], Mapping[str, str]] | None = None) -> BisectResult:
        """Return the first-parent boundary commit; never infer from one test run."""
        steps: list[BisectStep] = []
        probed: dict[str, tuple[str, SPRTResult | None, str]] = {}
        self._log("bisect_start", {"good_sha": good_sha, "head": head, "nodeid": nodeid})

        def finish(result: BisectResult) -> BisectResult:
            payload = asdict(result)
            payload.pop("failure_snippets", None)
            payload.pop("commit_author", None)
            payload.pop("commit_subject", None)
            payload.pop("diff_stat", None)
            self._log("bisect_complete", payload)
            return result

        try:
            good = self._resolve(good_sha)
            latest = self._resolve(head)
            try:
                ancestry = self.sandbox.run(["git", "merge-base", "--is-ancestor", good, latest], revision=latest)
            except RuntimeError as exc:
                if self.kill_switch.aborted:
                    raise ProbeAborted("ABORTED_BY_KILL_SWITCH") from exc
                raise BisectError(f"could not verify commit ancestry: {exc}") from exc
            if ancestry.returncode != 0:
                raise BisectError(f"good revision {good} is not an ancestor of {latest}")
            merge_commits = self._git("rev-list", "--min-parents=2", f"{good}..{latest}", revision=latest)
            if merge_commits:
                raise BisectError(
                    "commit range contains merge commits; refusing linear bisect to avoid misattributing "
                    f"a side-branch change (merges: {', '.join(merge_commits.splitlines()[:5])})"
                )
            commits_text = self._git("rev-list", "--first-parent", "--reverse", f"{good}..{latest}", revision=latest)
            commits = [line for line in commits_text.splitlines() if line]
            if not commits:
                return finish(BisectResult(None, good, None, None, "", (), 0, "NO_COMMITS",
                                           reason="good revision already equals HEAD"))

            def probe(commit: str) -> tuple[str, SPRTResult | None, str]:
                if commit in probed:
                    return probed[commit]
                try:
                    result = self.classifier.evaluate(nodeid, revision=commit, env=env)
                    # A sequential HEALTHY decision is the good side of the
                    # regression boundary. Preserve its statistical label in
                    # the step while normalizing the boundary movement token.
                    decision = "GOOD" if result.classification == "HEALTHY" else result.classification
                    reason = result.reason
                    if not result.conclusive:
                        decision = "INCONCLUSIVE"
                    step = BisectStep(commit, result.classification, decision, reason,
                                      result.trials_run, result.conclusive)
                    steps.append(step)
                    record = (decision, result, reason)
                except TargetNotFound:
                    reason = "nodeid absent at revision; treated as pre-introduction GOOD"
                    steps.append(BisectStep(commit, "TARGET_ABSENT", "GOOD", reason, 0, True))
                    record = ("GOOD", None, reason)
                except ProbeError as exc:
                    reason = f"probe invalid ({type(exc).__name__}); boundary not moved"
                    steps.append(BisectStep(commit, "PROBE_ERROR", "INCONCLUSIVE", reason, 0, False))
                    record = ("INCONCLUSIVE", None, reason)
                probed[commit] = record
                self._log("bisect_probe", {"commit_sha": commit, "decision": record[0],
                                            "reason": record[2],
                                            "sprt": ({key: value for key, value in asdict(record[1]).items()
                                                      if key != "failure_snippets"} if record[1] else None)})
                return record

            # Establish that HEAD is bad. This prevents reporting a culprit
            # merely because some interior commit happened to fail once.
            head_decision, head_result, head_reason = probe(latest)
            if head_decision == "INCONCLUSIVE":
                return finish(self._result(None, None, None, "", "", steps, len(probed), "INCONCLUSIVE",
                                           (), head_reason))
            if head_decision == "GOOD":
                return finish(self._result(None, None, None, "", "", steps, len(probed), "NO_REGRESSION",
                                           (), "HEAD is healthy or does not contain the target"))
            if head_decision not in ("FLAKY_TEST", "DETERMINISTIC_REGRESSION"):
                return finish(self._result(None, None, None, "", "", steps, len(probed), "INCONCLUSIVE",
                                           (), f"unsupported HEAD probe decision: {head_decision}"))

            lo, hi = -1, len(commits) - 1
            while hi - lo > 1:
                if self.kill_switch.aborted:
                    raise ProbeAborted("ABORTED_BY_KILL_SWITCH")
                mid = (lo + hi) // 2
                candidate = commits[mid]
                decision, result, reason = probe(candidate)
                if decision == "INCONCLUSIVE":
                    return finish(self._result(None, None, None, "", "", steps, len(probed), "INCONCLUSIVE",
                                               (), f"probe at {candidate} was inconclusive: {reason}"))
                if decision == "GOOD":
                    lo = mid
                elif decision in ("FLAKY_TEST", "DETERMINISTIC_REGRESSION"):
                    hi = mid
                else:
                    return finish(self._result(None, None, None, "", "", steps, len(probed), "INCONCLUSIVE",
                                               (), f"unrecognized probe decision {decision!r} at {candidate}"))

            culprit = commits[hi]
            parent_text = self._git("rev-parse", "--verify", "--quiet", f"{culprit}^1", revision=latest,
                                    allow_failure=True)
            parent = parent_text if parent_text and len(parent_text.splitlines()) == 1 else None
            subject = self._git("show", "-s", "--format=%s", culprit, revision=culprit)
            author = self._git("show", "-s", "--format=%an <%ae>", culprit, revision=culprit)
            stat = self._git("show", "--format=", "--stat", "--first-parent", culprit,
                             revision=culprit) or "(no file changes)"
            _, culprit_result, culprit_reason = probe(culprit)
            classification = (culprit_result.classification if culprit_result else "FLAKY_TEST")
            snippets = culprit_result.failure_snippets if culprit_result else ()
            final = self._result(culprit, parent, subject, author, stat, steps,
                                 len(probed), classification, snippets, culprit_reason)
            return finish(final)
        except ProbeAborted:
            result = self._result(None, None, None, "", "", steps, len(probed),
                                  "ABORTED_BY_KILL_SWITCH", (), "kill switch interrupted bisect")
            self._log("bisect_aborted", asdict(result))
            return result

    @staticmethod
    def _result(culprit: str | None, parent: str | None, subject: str | None,
                author: str, stat: str, steps: list[BisectStep], probes: int, classification: str,
                snippets: tuple[str, ...], reason: str) -> BisectResult:
        return BisectResult(culprit, parent, subject, author, stat, tuple(steps), probes,
                            classification, snippets, reason)

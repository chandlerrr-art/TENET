"""Wald SPRT classification of pytest outcomes inside isolated worktrees."""
from __future__ import annotations

import math
import re
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, Literal, Mapping

from src.core.audit import AuditLogger
from src.core.kill_switch import KillSwitch
from src.core.sandbox import Sandbox


@dataclass(frozen=True, slots=True)
class SPRTConfig:
    """Two failure-rate hypotheses: p1 is healthy, p0 is elevated/broken."""

    p1: float = 0.01
    p0: float = 0.35
    alpha: float = 0.05
    beta: float = 0.05
    max_trials: int = 12
    min_trials: int = 4
    deterministic_rate: float = 0.90
    timeout_seconds: float | None = 120.0

    def __post_init__(self) -> None:
        if not (0.0 < self.p1 < self.p0 < 1.0):
            raise ValueError("require 0 < p1 < p0 < 1")
        if not (0.0 < self.alpha < 0.5 and 0.0 < self.beta < 0.5):
            raise ValueError("alpha and beta must each be strictly between 0 and 0.5")
        if (isinstance(self.max_trials, bool) or not isinstance(self.max_trials, int) or
                isinstance(self.min_trials, bool) or not isinstance(self.min_trials, int)):
            raise ValueError("max_trials and min_trials must be integers")
        if self.max_trials < 1 or self.min_trials < 1 or self.min_trials > self.max_trials:
            raise ValueError("require 1 <= min_trials <= max_trials")
        if not (self.p0 < self.deterministic_rate <= 1.0):
            raise ValueError("deterministic_rate must be greater than p0 and at most 1")
        if self.timeout_seconds is not None and (not math.isfinite(self.timeout_seconds) or self.timeout_seconds <= 0):
            raise ValueError("timeout_seconds must be finite and positive or None")

    @property
    def lower_bound(self) -> float:
        return math.log(self.beta / (1.0 - self.alpha))

    @property
    def upper_bound(self) -> float:
        return math.log((1.0 - self.beta) / self.alpha)


@dataclass(frozen=True, slots=True)
class SPRTResult:
    classification: Literal["FLAKY_TEST", "DETERMINISTIC_REGRESSION", "HEALTHY"]
    trials_run: int
    passes: int
    failures: int
    empirical_fail_rate: float
    log_likelihood_ratio: float
    upper_bound: float
    lower_bound: float
    stopped_early: bool
    reason: str
    conclusive: bool
    failure_snippets: tuple[str, ...] = ()


class ProbeError(RuntimeError):
    """A pytest trial could not produce a valid pass/fail observation."""


class TargetNotFound(ProbeError):
    """The requested nodeid is absent at this revision (normal before introduction)."""


class ProbeAborted(RuntimeError):
    """Raised when the shared Phase 1 kill switch interrupts a probe."""


class SPRTClassifier:
    """Run bounded pytest trials and apply the exact Wald log-likelihood test.

    A pytest exit code of 0 is x=0 (pass), and exit code 1 is x=1 (failure).
    The LLR is log(L(p1)/L(p0)); therefore crossing the upper boundary supports
    the healthy hypothesis and crossing the lower boundary supports elevated
    failure probability. A minimum sample count prevents two coincidental
    failures from being mislabeled as deterministic.
    """

    def __init__(
        self,
        repository: str | Path,
        *,
        config: SPRTConfig | None = None,
        sandbox: Sandbox | None = None,
        kill_switch: KillSwitch | None = None,
        audit_logger: AuditLogger | None = None,
    ) -> None:
        self.repository = Path(repository).resolve()
        self.config = config or SPRTConfig()
        self.kill_switch = kill_switch or (sandbox.kill_switch if sandbox else KillSwitch())
        self.sandbox = sandbox or Sandbox(self.repository, kill_switch=self.kill_switch)
        if self.sandbox.kill_switch is not self.kill_switch:
            raise ValueError("sandbox and classifier must share the same KillSwitch")
        self.audit_logger = audit_logger

    def _log(self, event: str, payload: dict[str, object]) -> None:
        if self.audit_logger:
            self.audit_logger.log(event, payload)

    def evaluate(
        self,
        nodeid: str,
        *,
        revision: str = "HEAD",
        env: Mapping[str, str] | Callable[[int], Mapping[str, str]] | None = None,
        timeout: float | None = None,
    ) -> SPRTResult:
        """Classify one nodeid at one revision; raise on missing/invalid targets."""
        if not nodeid or "\x00" in nodeid:
            raise ValueError("nodeid must be a non-empty string without NUL")
        cfg = self.config
        lower, upper = cfg.lower_bound, cfg.upper_bound
        llr = 0.0
        passes = failures = 0
        snippets: list[str] = []
        early = False
        decision: str | None = None
        effective_timeout = timeout if timeout is not None else cfg.timeout_seconds
        started = time.monotonic()
        self._log("sprt_start", {"nodeid": nodeid, "revision": revision, "max_trials": cfg.max_trials,
                                 "p1": cfg.p1, "p0": cfg.p0, "alpha": cfg.alpha, "beta": cfg.beta,
                                 "lower_bound": lower, "upper_bound": upper})
        try:
            for trial in range(1, cfg.max_trials + 1):
                if self.kill_switch.aborted:
                    raise ProbeAborted("ABORTED_BY_KILL_SWITCH")
                trial_env = env(trial) if callable(env) else env
                try:
                    completed = self.sandbox.run(
                        [getattr(self.sandbox, "python_executable", sys.executable),
                         "-m", "pytest", "-q", "--tb=short", "--", nodeid],
                        revision=revision,
                        timeout=effective_timeout,
                        env=trial_env,
                    )
                except RuntimeError as exc:
                    if self.kill_switch.aborted:
                        raise ProbeAborted("ABORTED_BY_KILL_SWITCH") from exc
                    raise ProbeError(f"sandbox rejected pytest trial: {exc}") from exc
                except TimeoutError as exc:
                    raise ProbeError(f"pytest trial {trial} timed out: {exc}") from exc

                output = (completed.stdout + b"\n" + completed.stderr).decode("utf-8", errors="replace")
                if "No module named pytest" in output or "No module named 'pytest'" in output:
                    raise ProbeError(f"pytest is not installed for test runner Python {self.sandbox.python_executable}; "
                                     "install pytest in that environment")
                if completed.returncode == 1 and re.search(
                    r"ERROR collecting|INTERNALERROR|Error in plugin", output, re.IGNORECASE
                ):
                    raise ProbeError(f"pytest collection/plugin error at {revision}: {output[-1500:]}")
                if completed.returncode not in (0, 1):
                    if completed.returncode in (4, 5) and re.search(
                        r"not found:|no tests ran|not found in", output, re.IGNORECASE
                    ):
                        raise TargetNotFound(f"nodeid {nodeid!r} is absent at {revision}: {output[-1500:]}")
                    raise ProbeError(
                        f"pytest returned infrastructure/collection exit code {completed.returncode} "
                        f"at {revision}: {output[-1500:]}"
                    )

                failed = completed.returncode == 1
                if failed:
                    failures += 1
                    if output.strip():
                        snippets.append(output.strip()[-2000:])
                        snippets = snippets[-3:]
                    llr += math.log(cfg.p1 / cfg.p0)
                else:
                    passes += 1
                    llr += math.log((1.0 - cfg.p1) / (1.0 - cfg.p0))
                self._log("sprt_trial", {"nodeid": nodeid, "revision": revision, "trial": trial,
                                          "outcome": "FAIL" if failed else "PASS", "returncode": completed.returncode,
                                          "passes": passes, "failures": failures, "llr": llr,
                                          "lower_bound": lower, "upper_bound": upper})

                if trial >= cfg.min_trials:
                    if llr >= upper:
                        decision = "HEALTHY"
                        early = trial < cfg.max_trials
                    elif llr <= lower:
                        decision = ("DETERMINISTIC_REGRESSION"
                                    if failures / trial >= cfg.deterministic_rate else "FLAKY_TEST")
                        early = trial < cfg.max_trials
                    if decision:
                        break

            trials = passes + failures
            rate = failures / trials if trials else 0.0
            conclusive = decision is not None
            if decision is None:
                # At the hard cap report the empirical bucket but mark it
                # inconclusive; a bisector must never move a boundary on it.
                if failures == 0:
                    decision = "HEALTHY"
                elif rate >= cfg.deterministic_rate:
                    decision = "DETERMINISTIC_REGRESSION"
                else:
                    decision = "FLAKY_TEST"
                reason = f"max_trials={cfg.max_trials} reached without crossing a Wald boundary"
            elif decision == "HEALTHY":
                reason = f"LLR crossed upper boundary {upper:.6g}; evidence supports p1={cfg.p1}"
            elif decision == "DETERMINISTIC_REGRESSION":
                reason = f"LLR crossed lower boundary {lower:.6g}; failure rate {rate:.3f} is deterministic-range"
            else:
                reason = f"LLR crossed lower boundary {lower:.6g}; elevated but non-deterministic failures"
            result = SPRTResult(decision, trials, passes, failures, rate, llr, upper, lower,
                                early, reason, conclusive, tuple(snippets))
            decision_payload = asdict(result)
            # Test output can contain repository/user data; keep audit evidence
            # statistical and structured rather than copying raw tracebacks.
            decision_payload.pop("failure_snippets", None)
            self._log("sprt_decision", {"nodeid": nodeid, "revision": revision,
                                        **decision_payload, "elapsed_seconds": time.monotonic() - started})
            return result
        except (ProbeAborted, ProbeError) as exc:
            self._log("sprt_interrupted", {"nodeid": nodeid, "revision": revision,
                                            "error_type": type(exc).__name__,
                                            "trials_run": passes + failures})
            raise

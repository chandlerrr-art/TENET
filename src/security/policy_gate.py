"""Deterministic capability firewall for constrained diagnosis proposals."""
from __future__ import annotations

import ast
import copy
import difflib
import hashlib
import re
from pathlib import Path, PurePosixPath

from pydantic import BaseModel, ConfigDict

from src.agent.diagnoser import ActionProposal
from src.core.audit import AuditLogger
from src.core.kill_switch import KillSwitch
from src.engine.bisector import BisectResult
from src.engine.sprt import SPRTResult


_BRANCH = re.compile(r"^agent/quarantine-[a-z0-9_-]+$")
_TEST_PATH = re.compile(r"^tests/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-][A-Za-z0-9_.-]*\.py$")
_COMMAND_TEXT = re.compile(
    r"\b(?:git\s+(?:push|reset\s+--hard|clean\s+-[a-z]*f|branch\s+-D)|"
    r"rm\s+-rf|del\s+/[fsq]|remove-item\b.{0,64}\s-recurse|"
    r"curl\s+|wget\s+|powershell(?:\.exe)?\s|bash\s|sh\s|cmd(?:\.exe)?\s+/c|"
    r"python(?:3(?:\.\d+)?)?\s+-c|pytest\s+[-\w./:]+|pip\s+install|sudo\s+|"
    r"subprocess\.(?:run|Popen)|os\.system|shell\s*=\s*true)\b",
    re.IGNORECASE,
)


class PolicyDecision(BaseModel):
    """A reviewable, non-applied decision; this gate never mutates disk or Git."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    allowed: bool
    violations: list[str]
    target_branch: str | None
    unified_diff: str | None
    target_test_file: str | None = None
    expected_source_sha256: str | None = None


class PolicyGate:
    """Validate action authority and prove only one xfail decorator was added.

    Returning a diff grants no shell, Git, or arbitrary path capability. Phase 4
    must re-resolve the path and verify ``expected_source_sha256`` immediately
    before an atomic write to close symlink and time-of-check races.
    """

    def __init__(self, worktree_root: str | Path, *,
                 kill_switch: KillSwitch | None = None,
                 audit_logger: AuditLogger | None = None,
                 max_source_bytes: int = 1_000_000) -> None:
        self.worktree_root = Path(worktree_root).resolve()
        self.kill_switch = kill_switch or KillSwitch()
        self.audit_logger = audit_logger
        self.max_source_bytes = max_source_bytes

    @staticmethod
    def _reason(value: str) -> str:
        printable = "".join(char for char in value if 32 <= ord(char) <= 126)
        return " ".join(printable.split())[:120]

    @staticmethod
    def _is_pytest_import(tree: ast.Module) -> bool:
        for node in ast.walk(tree):
            if isinstance(node, ast.Import) and any(alias.name == "pytest" and (alias.asname or "pytest") == "pytest"
                                                      for alias in node.names):
                return True
        return False

    @staticmethod
    def _functions(tree: ast.Module, name: str) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
        return [node for node in ast.walk(tree)
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name]

    @staticmethod
    def _assert_dump(function: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
        return [ast.dump(node, include_attributes=False) for node in ast.walk(function)
                if isinstance(node, ast.Assert)]

    @staticmethod
    def _has_xfail(function: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
        for decorator in function.decorator_list:
            if not isinstance(decorator, ast.Call):
                continue
            target = decorator.func
            if (isinstance(target, ast.Attribute) and target.attr == "xfail" and
                    isinstance(target.value, ast.Attribute) and target.value.attr == "mark" and
                    isinstance(target.value.value, ast.Name) and target.value.value.id == "pytest"):
                return True
        return False

    def _log(self, decision: PolicyDecision, classification: str, bisect_classification: str) -> None:
        if self.audit_logger:
            self.audit_logger.log("POLICY_GATE_DECISION", {
                "allowed": decision.allowed,
                "violations": decision.violations,
                "target_branch": decision.target_branch,
                "target_test_file": decision.target_test_file,
                "classification": classification,
                "bisect_classification": bisect_classification,
                "diff_proposed": decision.unified_diff is not None,
            })

    def evaluate(self, proposal: ActionProposal, sprt_result: SPRTResult,
                 bisect_result: BisectResult, *, target_branch: str | None = None) -> PolicyDecision:
        """Approve a no-op/escalation or return a narrowly constrained xfail diff."""
        violations: list[str] = []
        classification = sprt_result.classification
        bisect_classification = bisect_result.classification
        if self.kill_switch.aborted:
            violations.append("ABORTED_BY_KILL_SWITCH")
            return self._decision(False, violations, None, None, None, None,
                                  classification, bisect_classification)

        action = proposal.recommended_action
        if _COMMAND_TEXT.search(proposal.root_cause_summary) or _COMMAND_TEXT.search(proposal.quarantine_reason):
            violations.append("model text contains shell-command or execution content")
        if action == "NO_ACTION":
            if self.kill_switch.aborted:
                violations.append("ABORTED_BY_KILL_SWITCH")
            return self._decision(not violations, violations, None, None, None, None,
                                  classification, bisect_classification)
        if action == "ESCALATE_REGRESSION":
            if classification != "DETERMINISTIC_REGRESSION" or bisect_classification != "DETERMINISTIC_REGRESSION":
                violations.append("ESCALATE_REGRESSION requires deterministic classification from SPRT and bisector")
            if self.kill_switch.aborted:
                violations.append("ABORTED_BY_KILL_SWITCH")
            return self._decision(not violations, violations, None, None, None, None,
                                  classification, bisect_classification)

        # This is the only action that can produce a source diff.
        if classification in {"DETERMINISTIC_REGRESSION", "HEALTHY"} or bisect_classification in {
            "DETERMINISTIC_REGRESSION", "HEALTHY"
        }:
            violations.append("Classification Lock: quarantine is forbidden for HEALTHY or deterministic results")
        elif classification != "FLAKY_TEST" or bisect_classification != "FLAKY_TEST":
            violations.append("quarantine requires conclusive FLAKY_TEST classifications from both Phase 2 results")
        if action == "QUARANTINE_FLAKY_TEST" and (not sprt_result.conclusive or not bisect_result.culprit_sha):
            violations.append("quarantine requires conclusive SPRT evidence and a localized culprit commit")

        branch = target_branch
        if not branch or not _BRANCH.fullmatch(branch) or branch in {"main", "master"}:
            violations.append("Path & Branch Jail: target branch must match agent/quarantine-[a-z0-9_-]+ and cannot be main/master")

        relative = proposal.target_test_file
        if (not relative or not _TEST_PATH.fullmatch(relative) or "\x00" in relative or "\\" in relative or ":" in relative or
                PurePosixPath(relative).is_absolute() or
                any(part in {"..", ".", ""} for part in relative.split("/")) or
                not relative.startswith("tests/") or not relative.endswith(".py")):
            violations.append("Path & Branch Jail: target must be a repository-relative Python file under tests/ without traversal")
            return self._decision(False, violations, branch, None, relative or None,
                                  None, classification, bisect_classification)

        root = self.worktree_root
        tests_root = root / "tests"
        candidate = root.joinpath(*PurePosixPath(relative).parts)
        try:
            resolved_root = root.resolve(strict=True)
            resolved_tests = tests_root.resolve(strict=True)
            resolved_file = candidate.resolve(strict=True)
            resolved_file.relative_to(resolved_root)
            resolved_file.relative_to(resolved_tests)
        except (OSError, ValueError, RuntimeError):
            violations.append("Path & Branch Jail: target is missing or resolves outside the worktree tests/ directory")
            return self._decision(False, violations, branch, None, relative, None,
                                  classification, bisect_classification)
        if not resolved_file.is_file() or resolved_file.stat().st_size > self.max_source_bytes:
            violations.append("target must be a regular Python source file within the configured size limit")
            return self._decision(False, violations, branch, None, relative, None,
                                  classification, bisect_classification)
        if (not proposal.target_function_name.isascii() or not proposal.target_function_name.isidentifier() or
                proposal.target_function_name.startswith("_")):
            violations.append("target_function_name must be a public Python identifier")
            return self._decision(False, violations, branch, None, relative, None,
                                  classification, bisect_classification)

        reason = self._reason(proposal.quarantine_reason)
        if not reason:
            violations.append("quarantine_reason must contain printable ASCII text")
        try:
            original_bytes = resolved_file.read_bytes()
            original = original_bytes.decode("utf-8")
            original_tree = ast.parse(original, filename=relative)
        except (OSError, UnicodeError, SyntaxError) as exc:
            violations.append(f"target source is unreadable or invalid Python: {type(exc).__name__}")
            return self._decision(False, violations, branch, None, relative, None,
                                  classification, bisect_classification)

        matches = self._functions(original_tree, proposal.target_function_name)
        if len(matches) != 1:
            violations.append("target function must exist exactly once as FunctionDef or AsyncFunctionDef")
            return self._decision(False, violations, branch, None, relative, None,
                                  classification, bisect_classification)
        if not self._is_pytest_import(original_tree):
            violations.append("target module must already import pytest; policy gate will not add unrelated AST nodes")
        target = matches[0]
        if self._has_xfail(target):
            violations.append("target already has a pytest.mark.xfail decorator")
        if violations:
            return self._decision(False, violations, branch, None, relative, None,
                                  classification, bisect_classification)

        original_asserts = self._assert_dump(target)
        decorated = copy.deepcopy(original_tree)
        target_copy = self._functions(decorated, proposal.target_function_name)[0]
        decorator = ast.Call(
            func=ast.Attribute(
                value=ast.Attribute(value=ast.Name(id="pytest", ctx=ast.Load()), attr="mark", ctx=ast.Load()),
                attr="xfail", ctx=ast.Load(),
            ),
            args=[],
            keywords=[ast.keyword(arg="strict", value=ast.Constant(value=False)),
                      ast.keyword(arg="reason", value=ast.Constant(value=reason))],
        )
        target_copy.decorator_list.insert(0, decorator)
        ast.fix_missing_locations(decorated)

        # Prove module AST differs by only the exact decorator just inserted.
        proof_tree = copy.deepcopy(decorated)
        self._functions(proof_tree, proposal.target_function_name)[0].decorator_list.pop(0)
        before_functions = sum(isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                               for node in ast.walk(original_tree))
        after_functions = sum(isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                              for node in ast.walk(decorated))
        after_target = self._functions(decorated, proposal.target_function_name)[0]
        if self._assert_dump(after_target) != original_asserts:
            violations.append("AST proof failed: target assert statements changed")
        if before_functions != after_functions:
            violations.append("AST proof failed: function count changed")
        if ast.dump(proof_tree, include_attributes=False) != ast.dump(original_tree, include_attributes=False):
            violations.append("AST proof failed: module contains changes beyond one target decorator")
        if violations:
            return self._decision(False, violations, branch, None, relative, None,
                                  classification, bisect_classification)

        try:
            newline = "\r\n" if "\r\n" in original else "\n"
            lines = original.splitlines(keepends=True)
            earliest = min([node.lineno for node in target.decorator_list] + [target.lineno])
            indentation = " " * target.col_offset
            marker = f"{indentation}@pytest.mark.xfail(strict=False, reason={reason!r}){newline}"
            lines.insert(earliest - 1, marker)
            modified = "".join(lines)
            modified_tree = ast.parse(modified, filename=relative)
            # Parsing emitted source is part of the proof, not merely a diff check.
            emitted_target = self._functions(modified_tree, proposal.target_function_name)
            if len(emitted_target) != 1 or self._assert_dump(emitted_target[0]) != original_asserts:
                raise ValueError("emitted source failed target AST proof")
            emitted_proof = copy.deepcopy(modified_tree)
            self._functions(emitted_proof, proposal.target_function_name)[0].decorator_list.pop(0)
            if ast.dump(emitted_proof, include_attributes=False) != ast.dump(original_tree, include_attributes=False):
                raise ValueError("emitted source differs beyond the new decorator")
        except (SyntaxError, ValueError, IndexError) as exc:
            violations.append(f"AST proof failed on emitted source: {type(exc).__name__}")
            return self._decision(False, violations, branch, None, relative, None,
                                  classification, bisect_classification)

        if self.kill_switch.aborted:
            violations.append("ABORTED_BY_KILL_SWITCH")
            return self._decision(False, violations, branch, None, relative, None,
                                  classification, bisect_classification)
        diff = "".join(difflib.unified_diff(
            original.splitlines(keepends=True), modified.splitlines(keepends=True),
            fromfile=relative, tofile=relative,
        ))
        return self._decision(True, [], branch, diff, relative,
                              hashlib.sha256(original_bytes).hexdigest(),
                              classification, bisect_classification)

    def _decision(self, allowed: bool, violations: list[str], branch: str | None,
                  unified_diff: str | None, target_file: str | None, source_hash: str | None,
                  classification: str, bisect_classification: str) -> PolicyDecision:
        decision = PolicyDecision(
            allowed=allowed, violations=violations, target_branch=branch,
            unified_diff=unified_diff, target_test_file=target_file,
            expected_source_sha256=source_hash,
        )
        self._log(decision, classification, bisect_classification)
        return decision

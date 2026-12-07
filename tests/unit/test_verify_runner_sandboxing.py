"""Security and isolation unit tests for SEC-01D verification runner sandboxing.

Verifies:
1. Verifier dependency injection of a shared SandboxManager and SandboxPolicy.
2. Mandatory sandboxed execution across TestRunner, ESLintRunner, SemgrepRunner, and RuffRunner.
3. No silent unsandboxed fallback when SandboxManager raises SandboxError.
4. Fail-closed incomplete/finding reporting on capability unavailability, init failure, timeout, and cleanup failure.
5. Trust and approval gating before sandbox invocation.
6. Runner-specific policy mapping (STAGED_ISOLATED vs READ_ONLY_WORKSPACE, Semgrep rule paths, Ruff batching & deadline).
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

from sarthi.core.models import ProjectConfig, RunContext, VerifyConfig
from sarthi.core.sandbox.backends.null import NullSandboxBackend
from sarthi.core.sandbox.exceptions import (
    SandboxCapabilityUnavailableError,
    SandboxInitializationError,
)
from sarthi.core.sandbox.manager import SandboxManager
from sarthi.core.sandbox.policy import (
    FilesystemPolicy,
    NetworkPolicy,
    SandboxPolicy,
)
from sarthi.core.sandbox.result import SandboxResult
from sarthi.core.verify.runners.eslint import ESLintRunner
from sarthi.core.verify.runners.ruff import RuffRunner
from sarthi.core.verify.runners.semgrep import SemgrepRunner
from sarthi.core.verify.runners.tests import TestRunner
from sarthi.core.verify.trust import CommandTrustManager
from sarthi.core.verify.verifier import Verifier

# -----------------------------------------------------------------------------
# 1. Dependency Injection & Shared Lifecycle
# -----------------------------------------------------------------------------


def test_verifier_creates_default_sandbox_manager_and_injects_policy(tmp_path: Path) -> None:
    """Verifier always initializes a SandboxManager and stores optional SandboxPolicy."""
    custom_policy = SandboxPolicy(filesystem=FilesystemPolicy.READ_ONLY_WORKSPACE)
    v_default = Verifier(tmp_path)
    assert isinstance(v_default.sandbox_mgr, SandboxManager)
    assert v_default.sandbox_policy is None

    v_custom = Verifier(tmp_path, sandbox_policy=custom_policy)
    assert v_custom.sandbox_policy is custom_policy


def test_verifier_injects_shared_sandbox_manager_into_all_runners(tmp_path: Path) -> None:
    """Verifier injects the exact same SandboxManager instance into Ruff, Semgrep, ESLint, and TestRunner."""
    shared_mgr = MagicMock(spec=SandboxManager)
    shared_mgr.run.return_value = SandboxResult(command=["cmd"], exit_code=0, stdout="", stderr="")
    trust_mgr = MagicMock(spec=CommandTrustManager)
    trust_mgr.is_approved.return_value = True

    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "app.js").write_text("const x = 1;\n", encoding="utf-8")
    (tmp_path / "test_app.py").write_text("def test_ok(): pass\n", encoding="utf-8")

    verifier = Verifier(tmp_path, trust_mgr=trust_mgr, sandbox_mgr=shared_mgr)
    rule_file = tmp_path / "semgrep" / "rule.yaml"
    rule_file.parent.mkdir(parents=True)
    rule_file.write_text("rules: []\n", encoding="utf-8")

    with (
        patch.object(RuffRunner, "_find_binary", return_value="ruff"),
        patch.object(SemgrepRunner, "available", return_value=True),
        patch.object(SemgrepRunner, "_get_rule_configs", return_value=[rule_file]),
        patch.object(ESLintRunner, "_find_binary", return_value=["eslint"]),
        patch.object(TestRunner, "_detect_default_command", return_value=["pytest", "-q"]),
    ):
        verifier.verify(scope="all", checks=["ruff", "semgrep", "eslint", "tests"])

    # Ruff, Semgrep, ESLint, and TestRunner all called shared_mgr.run
    assert shared_mgr.run.call_count == 4


# -----------------------------------------------------------------------------
# 2. Fail-Closed Enforcement & No Unsandboxed Fallback
# -----------------------------------------------------------------------------


def test_null_backend_fails_closed_in_verifier_without_subprocess_fallback(tmp_path: Path) -> None:
    """Using NullSandboxBackend in Verifier must fail closed and never fall back to subprocess.run."""
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    null_mgr = SandboxManager(backend=NullSandboxBackend())
    verifier = Verifier(tmp_path, sandbox_mgr=null_mgr)

    with (
        patch.object(RuffRunner, "_find_binary", return_value="ruff"),
        patch("subprocess.run", side_effect=AssertionError("Unsandboxed subprocess.run must never be called!")),
    ):
        report = verifier.verify(scope="all", checks=["ruff"])

    assert report.status == "incomplete"
    assert any(s.check == "ruff" and s.required and "sandbox isolation error" in s.reason.lower() for s in report.skipped)


def test_eslint_runner_fails_closed_on_sandbox_error_no_silent_swallow(tmp_path: Path) -> None:
    """ESLintRunner records SkippedCheck on SandboxInitializationError instead of swallowing."""
    js_file = tmp_path / "index.js"
    js_file.write_text("console.log(1);\n", encoding="utf-8")

    mock_mgr = MagicMock(spec=SandboxManager)
    mock_mgr.run.side_effect = SandboxInitializationError("AppContainer init failed")

    runner = ESLintRunner(sandbox_mgr=mock_mgr)
    ctx = RunContext(project_root=tmp_path, active_layers=["react"], config=ProjectConfig())

    with (
        patch.object(ESLintRunner, "_find_binary", return_value=["eslint"]),
        patch("subprocess.run", side_effect=AssertionError("Must not fall back to subprocess.run")),
    ):
        findings = runner.run(ctx, [js_file])

    assert findings == []
    assert len(runner.skipped) == 1
    assert runner.skipped[0].check == "eslint"
    assert "AppContainer init failed" in runner.skipped[0].reason


def test_eslint_runner_timeout_and_cleanup_failure_reported(tmp_path: Path) -> None:
    """ESLintRunner reports SkippedCheck when sandboxed execution times out or cleanup fails."""
    js_file = tmp_path / "index.js"
    js_file.write_text("console.log(1);\n", encoding="utf-8")

    mock_mgr = MagicMock(spec=SandboxManager)
    mock_mgr.run.return_value = SandboxResult(
        command=["eslint"],
        exit_code=-1,
        stdout="",
        stderr="",
        timed_out=True,
        cleanup_successful=False,
    )

    runner = ESLintRunner(sandbox_mgr=mock_mgr)
    ctx = RunContext(project_root=tmp_path, active_layers=["react"], config=ProjectConfig())

    with patch.object(ESLintRunner, "_find_binary", return_value=["eslint"]):
        findings = runner.run(ctx, [js_file])

    assert findings == []
    assert len(runner.skipped) == 2
    assert any("cleanup" in s.reason.lower() for s in runner.skipped)
    assert any("timed out" in s.reason.lower() for s in runner.skipped)


# -----------------------------------------------------------------------------
# 3. Trust & Approval Preservation
# -----------------------------------------------------------------------------


def test_unapproved_test_command_never_reaches_sandbox_manager(tmp_path: Path) -> None:
    """CommandTrustManager rejection must happen before SandboxManager.run() is invoked."""
    (tmp_path / "test_sample.py").write_text("def test_a(): pass\n", encoding="utf-8")
    mock_mgr = MagicMock(spec=SandboxManager)
    trust_mgr = MagicMock(spec=CommandTrustManager)
    trust_mgr.is_approved.return_value = False

    runner = TestRunner(trust_mgr=trust_mgr, sandbox_mgr=mock_mgr)
    ctx = RunContext(
        project_root=tmp_path,
        config=ProjectConfig(verify=VerifyConfig(commands={"test": "pytest -q"})),
    )

    findings = runner.run(ctx, [])
    assert findings == []
    mock_mgr.run.assert_not_called()


# -----------------------------------------------------------------------------
# 4. Runner-Specific Policies, Staging, Rule Paths & Batching
# -----------------------------------------------------------------------------


def test_test_runner_uses_staged_isolated_and_blocked_network(tmp_path: Path) -> None:
    """TestRunner enforces STAGED_ISOLATED + BLOCKED network policy by default."""
    mock_mgr = MagicMock(spec=SandboxManager)
    mock_mgr.run.return_value = SandboxResult(command=["pytest"], exit_code=0, stdout="1 passed", stderr="")
    trust_mgr = MagicMock(spec=CommandTrustManager)
    trust_mgr.is_approved.return_value = True

    runner = TestRunner(trust_mgr=trust_mgr, sandbox_mgr=mock_mgr)
    ctx = RunContext(
        project_root=tmp_path,
        config=ProjectConfig(verify=VerifyConfig(commands={"test": "pytest -q"})),
    )
    findings = runner.run(ctx, [])

    assert findings == []
    policy = mock_mgr.run.call_args.kwargs["policy"]
    assert policy.filesystem == FilesystemPolicy.STAGED_ISOLATED
    assert policy.network == NetworkPolicy.BLOCKED


def test_eslint_runner_uses_staged_isolated_and_parses_findings(tmp_path: Path) -> None:
    """ESLintRunner uses STAGED_ISOLATED + BLOCKED and parses JSON lint findings."""
    js_file = tmp_path / "app.js"
    js_file.write_text("var a = 1;\n", encoding="utf-8")

    payload = json.dumps(
        [
            {
                "filePath": str(js_file),
                "messages": [{"ruleId": "no-var", "severity": 2, "line": 1, "message": "Unexpected var"}],
            }
        ]
    )
    mock_mgr = MagicMock(spec=SandboxManager)
    mock_mgr.run.return_value = SandboxResult(command=["eslint"], exit_code=1, stdout=payload, stderr="")

    runner = ESLintRunner(sandbox_mgr=mock_mgr)
    ctx = RunContext(project_root=tmp_path, active_layers=["react"], config=ProjectConfig())

    with patch.object(ESLintRunner, "_find_binary", return_value=["eslint"]):
        findings = runner.run(ctx, [js_file])

    assert len(findings) == 1
    assert findings[0].rule_id == "ESLINT-no-var"
    policy = mock_mgr.run.call_args.kwargs["policy"]
    assert policy.filesystem == FilesystemPolicy.STAGED_ISOLATED
    assert policy.network == NetworkPolicy.BLOCKED


def test_semgrep_runner_uses_read_only_workspace_and_exposes_rule_dir(tmp_path: Path) -> None:
    """SemgrepRunner enforces READ_ONLY_WORKSPACE + BLOCKED and adds standards/verifiers/semgrep to read_only_paths."""
    py_file = tmp_path / "app.py"
    py_file.write_text("eval('1')\n", encoding="utf-8")

    mock_mgr = MagicMock(spec=SandboxManager)
    mock_mgr.run.return_value = SandboxResult(
        command=["semgrep"],
        exit_code=0,
        stdout=json.dumps({"results": []}),
        stderr="",
    )

    rule_dir = tmp_path / "standards" / "verifiers" / "semgrep"
    rule_dir.mkdir(parents=True)
    rule_file = rule_dir / "security.yaml"
    rule_file.write_text("rules: []\n", encoding="utf-8")

    runner = SemgrepRunner(sandbox_mgr=mock_mgr)
    ctx = RunContext(project_root=tmp_path, config=ProjectConfig())

    with (
        patch.object(SemgrepRunner, "available", return_value=True),
        patch.object(SemgrepRunner, "_get_rule_configs", return_value=[rule_file]),
    ):
        findings = runner.run(ctx, [py_file])

    assert findings == []
    assert mock_mgr.run.called
    policy = mock_mgr.run.call_args.kwargs["policy"]
    assert policy.filesystem == FilesystemPolicy.READ_ONLY_WORKSPACE
    assert policy.network == NetworkPolicy.BLOCKED
    assert any(p.name == "semgrep" for p in policy.read_only_paths)


def test_ruff_runner_preserves_batching_read_only_and_deadline(tmp_path: Path) -> None:
    """RuffRunner uses READ_ONLY_WORKSPACE, batches 250 files into 3 calls, and respects ctx.deadline."""
    files = []
    for i in range(250):
        f = tmp_path / f"mod_{i:03d}.py"
        f.write_text("x = 1\n", encoding="utf-8")
        files.append(f)

    mock_mgr = MagicMock(spec=SandboxManager)
    mock_mgr.run.return_value = SandboxResult(command=["ruff"], exit_code=0, stdout="[]", stderr="")

    runner = RuffRunner(sandbox_mgr=mock_mgr)
    ctx = RunContext(project_root=tmp_path, config=ProjectConfig(), deadline=time.perf_counter() + 20.0)

    with patch.object(RuffRunner, "_find_binary", return_value="ruff"):
        findings = runner.run(ctx, files)

    assert findings == []
    assert mock_mgr.run.call_count == 3
    policy = mock_mgr.run.call_args.kwargs["policy"]
    assert policy.filesystem == FilesystemPolicy.READ_ONLY_WORKSPACE
    assert policy.network == NetworkPolicy.BLOCKED
    assert policy.limits.timeout_seconds <= 20.0

    # Expired deadline skips without invoking sandbox_mgr
    mock_mgr.reset_mock()
    expired_ctx = RunContext(project_root=tmp_path, config=ProjectConfig(), deadline=time.perf_counter() - 1.0)
    with patch.object(RuffRunner, "_find_binary", return_value="ruff"):
        runner.run(expired_ctx, files)
    mock_mgr.run.assert_not_called()
    assert any("wall-clock budget expired" in s.reason for s in runner.skipped)


def test_ruff_runner_stops_on_sandbox_capability_unavailable(tmp_path: Path) -> None:
    """RuffRunner stops immediately and marks SkippedCheck(required=True) when sandbox is unavailable."""
    files = [tmp_path / f"f_{i}.py" for i in range(150)]
    for f in files:
        f.write_text("x = 1\n", encoding="utf-8")

    mock_mgr = MagicMock(spec=SandboxManager)
    mock_mgr.run.side_effect = SandboxCapabilityUnavailableError("bwrap missing")

    runner = RuffRunner(sandbox_mgr=mock_mgr)
    ctx = RunContext(project_root=tmp_path, config=ProjectConfig())

    with patch.object(RuffRunner, "_find_binary", return_value="ruff"):
        runner.run(ctx, files)

    assert mock_mgr.run.call_count == 1
    assert len(runner.skipped) == 1
    assert runner.skipped[0].required is True
    assert "bwrap missing" in runner.skipped[0].reason

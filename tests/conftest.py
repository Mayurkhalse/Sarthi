"""Shared test-only fixtures for Sarthi unit and E2E suites.

Provides an explicit, opt-in test-only SandboxManager double for legacy
unit/E2E verification tests (e.g. CommandTrustManager, Verifier scope/budget,
and E2E lifecycle tests) that run in standard CI environments without
Bubblewrap/cgroup delegation or macOS deprecated-mechanism opt-in.

Security tests (test_verify_runner_sandboxing.py, test_verify_sandbox_cross_platform.py,
and security-sandbox.yml penetration suites) MUST NOT use this fixture.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import pytest

from sarthi.core.sandbox.policy import SandboxPolicy
from sarthi.core.sandbox.result import SandboxResult


class _TestOnlySubprocessSandboxManager:
    """Test-only SandboxManager double that executes subprocesses directly in-repo."""

    def run(
        self,
        command: list[str],
        project_root: Path | str,
        policy: SandboxPolicy | None = None,
        custom_env: dict[str, str] | None = None,
    ) -> SandboxResult:
        timeout = policy.limits.timeout_seconds if policy is not None else 60.0
        try:
            proc = subprocess.run(
                command,
                cwd=str(Path(project_root).resolve()),
                env=custom_env,
                capture_output=True,
                text=True,
                timeout=timeout,
                shell=False,
            )
            return SandboxResult(
                command=command,
                exit_code=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
                timed_out=False,
                cleanup_successful=True,
            )
        except subprocess.TimeoutExpired as exc:
            return SandboxResult(
                command=command,
                exit_code=-1,
                stdout=exc.stdout or "" if isinstance(exc.stdout, str) else "",
                stderr=exc.stderr or "" if isinstance(exc.stderr, str) else "",
                timed_out=True,
                cleanup_successful=True,
            )


@pytest.fixture
def test_only_subprocess_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    """Opt-in test-only bypass for non-sandbox Verifier unit/E2E tests."""
    import sarthi.core.verify.verifier as verifier_mod

    def _factory(*_args: Any, **_kwargs: Any) -> _TestOnlySubprocessSandboxManager:
        return _TestOnlySubprocessSandboxManager()

    monkeypatch.setattr(verifier_mod, "SandboxManager", _factory)

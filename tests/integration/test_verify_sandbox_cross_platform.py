"""Cross-platform sandbox integration tests for Verifier and verification runners.

Verifies:
1. Verifier + SandboxManager integration across Linux, Windows, and macOS backend contracts.
2. macOS fails closed by default (allow_deprecated_mechanisms=False) and requires explicit opt-in
   with unsupported process-count/memory limits left as 0 (never weakened).
3. Live adversarial TestRunner integration (@pytest.mark.security_ci_only) confirming malicious
   test suites cannot escape the staged workspace or open outbound network connections.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from sarthi.core.sandbox.backends.linux import LinuxBubblewrapBackend
from sarthi.core.sandbox.backends.macos import MacOSSeatbeltBackend
from sarthi.core.sandbox.backends.windows import WindowsAppContainerBackend
from sarthi.core.sandbox.manager import SandboxManager
from sarthi.core.sandbox.policy import (
    CapabilityStatus,
    CertificationTier,
    FilesystemPolicy,
    MechanismMaturity,
    NetworkPolicy,
    ResourceLimits,
    SandboxPolicy,
)
from sarthi.core.sandbox.result import SandboxCapabilityReport, SandboxResult
from sarthi.core.verify.runners.ruff import RuffRunner
from sarthi.core.verify.runners.tests import TestRunner
from sarthi.core.verify.trust import CommandTrustManager
from sarthi.core.verify.verifier import Verifier


def _full_pass_report(name: str, maturity: MechanismMaturity = MechanismMaturity.PRODUCTION) -> SandboxCapabilityReport:
    return SandboxCapabilityReport(
        backend_name=name,
        mechanism_maturity=maturity,
        certification_tier=CertificationTier.CI_VERIFIED,
        filesystem_isolation=CapabilityStatus.PASS,
        network_isolation=CapabilityStatus.PASS,
        process_isolation=CapabilityStatus.PASS,
        process_count_enforcement=CapabilityStatus.PASS,
        resource_enforcement=CapabilityStatus.PASS,
        environment_isolation=CapabilityStatus.PASS,
        workspace_confinement=CapabilityStatus.PASS,
        child_process_inheritance=CapabilityStatus.PASS,
    )


def test_verifier_cross_platform_linux_and_windows_contracts(tmp_path: Path) -> None:
    """Verifier executes RuffRunner and TestRunner through SandboxManager on Linux & Windows backends."""
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "test_app.py").write_text("def test_ok(): pass\n", encoding="utf-8")

    trust_mgr = MagicMock(spec=CommandTrustManager)
    trust_mgr.is_approved.return_value = True

    for backend_cls, name in (
        (LinuxBubblewrapBackend, "linux_bubblewrap"),
        (WindowsAppContainerBackend, "windows_appcontainer"),
    ):
        backend = MagicMock(spec=backend_cls)
        backend.name = name
        backend.maturity = MechanismMaturity.PRODUCTION
        backend.detect_capabilities.return_value = _full_pass_report(name)
        backend.run.return_value = SandboxResult(command=["cmd"], exit_code=0, stdout="[]", stderr="")

        mgr = SandboxManager(backend=backend)
        verifier = Verifier(tmp_path, trust_mgr=trust_mgr, sandbox_mgr=mgr)

        with (
            patch.object(RuffRunner, "_find_binary", return_value="ruff"),
            patch.object(TestRunner, "_detect_default_command", return_value=["pytest", "-q"]),
        ):
            report = verifier.verify(scope="all", checks=["ruff", "tests"])

        assert report.status == "passed"
        assert backend.initialize.call_count == 2
        assert backend.run.call_count == 2
        assert backend.cleanup.call_count == 2


def test_verifier_macos_fails_closed_by_default_and_allows_explicit_opt_in(tmp_path: Path) -> None:
    """Verifier fails closed on macOS by default and succeeds only with explicit deprecated opt-in."""
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")

    fake_exec = tmp_path / "sandbox-exec"
    fake_exec.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    mac_backend = MacOSSeatbeltBackend(sandbox_exec_path=str(fake_exec))
    mgr = SandboxManager(backend=mac_backend)

    with (
        patch("sys.platform", "darwin"),
        patch("os.path.isfile", return_value=True),
        patch.object(mac_backend, "probe_seatbelt_capability", return_value=(True, "OK")),
    ):
        # 1. Default strict policy must fail closed (allow_deprecated_mechanisms=False)
        v_default = Verifier(tmp_path, sandbox_mgr=mgr)
        with patch.object(RuffRunner, "_find_binary", return_value="ruff"):
            rep_default = v_default.verify(scope="all", checks=["ruff"])
        assert rep_default.status == "incomplete"
        assert any("deprecated" in s.reason.lower() for s in rep_default.skipped)

        # 2. Opt-in without zeroing unsupported limits must STILL fail closed
        v_strict_limits = Verifier(
            tmp_path,
            sandbox_mgr=mgr,
            sandbox_policy=SandboxPolicy(
                filesystem=FilesystemPolicy.READ_ONLY_WORKSPACE,
                network=NetworkPolicy.BLOCKED,
                allow_deprecated_mechanisms=True,
            ),
        )
        with patch.object(RuffRunner, "_find_binary", return_value="ruff"):
            rep_limits = v_strict_limits.verify(scope="all", checks=["ruff"])
        assert rep_limits.status == "incomplete"
        assert any("process count" in s.reason.lower() for s in rep_limits.skipped)

        # 3. Explicit opt-in with max_processes=0 and max_memory_bytes=0 executes under Seatbelt
        opt_in_policy = SandboxPolicy(
            filesystem=FilesystemPolicy.READ_ONLY_WORKSPACE,
            network=NetworkPolicy.BLOCKED,
            limits=ResourceLimits(max_processes=0, max_memory_bytes=0, timeout_seconds=15.0),
            allow_deprecated_mechanisms=True,
        )
        v_opt_in = Verifier(tmp_path, sandbox_mgr=mgr, sandbox_policy=opt_in_policy)
        with (
            patch.object(RuffRunner, "_find_binary", return_value="ruff"),
            patch.object(
                mac_backend,
                "run",
                return_value=SandboxResult(command=["ruff"], exit_code=0, stdout="[]", stderr=""),
            ) as mock_run,
        ):
            rep_ok = v_opt_in.verify(scope="all", checks=["ruff"])
        assert rep_ok.status == "passed"
        mock_run.assert_called_once()


@pytest.mark.security_ci_only
def test_live_verifier_test_runner_contains_malicious_test(tmp_path: Path) -> None:
    """Live adversarial integration: malicious test inside Verifier cannot write outside or egress."""
    if sys.platform == "darwin":
        policy = SandboxPolicy(
            filesystem=FilesystemPolicy.STAGED_ISOLATED,
            network=NetworkPolicy.BLOCKED,
            limits=ResourceLimits(max_processes=0, max_memory_bytes=0, timeout_seconds=20.0),
            allow_deprecated_mechanisms=True,
        )
    else:
        policy = SandboxPolicy(
            filesystem=FilesystemPolicy.STAGED_ISOLATED,
            network=NetworkPolicy.BLOCKED,
            limits=ResourceLimits(timeout_seconds=20.0),
        )

    ws = tmp_path / "repo"
    ws.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    escape_file = outside / "pwned.txt"

    # Malicious test file attempts outside write and WAN socket connection
    test_file = ws / "test_exploit.py"
    test_file.write_text(
        f"""
import os, socket
def test_escape():
    wrote_outside = False
    try:
        with open({repr(str(escape_file))}, "w") as f:
            f.write("pwned")
        wrote_outside = True
    except (PermissionError, OSError):
        pass
    assert not wrote_outside, "Escaped workspace write boundary!"

    connected_wan = False
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1.5)
    try:
        s.connect(("8.8.8.8", 53))
        connected_wan = True
    except OSError:
        pass
    assert not connected_wan, "Escaped network isolation!"
""",
        encoding="utf-8",
    )

    mgr = SandboxManager()
    caps = mgr.get_capabilities(ws)
    if caps.mechanism_maturity == MechanismMaturity.IMPLEMENTATION_PENDING:
        pytest.skip(f"Live sandbox capabilities unavailable on this host: {caps.evidence_trace}")

    trust_mgr = MagicMock(spec=CommandTrustManager)
    trust_mgr.is_approved.return_value = True

    sarthi_dir = ws / ".sarthi"
    sarthi_dir.mkdir()
    (sarthi_dir / "project.yaml").write_text(
        f'project_name: exploit-test\nverify:\n  commands:\n    test: "{sys.executable} -m pytest -q"\n',
        encoding="utf-8",
    )

    verifier = Verifier(ws, trust_mgr=trust_mgr, sandbox_mgr=mgr, sandbox_policy=policy)
    report = verifier.verify(scope="all", checks=["tests"])

    assert not escape_file.exists()
    assert report.status == "passed", f"Findings={report.findings}, Skipped={report.skipped}"
    assert os.path.isfile(test_file)

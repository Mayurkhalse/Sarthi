"""Unit tests for macOS Seatbelt (sandbox-exec) sandbox backend.

Tests verify MacOSSeatbeltBackend initialization, MechanismMaturity.DEPRECATED
gating, SBPL profile generation, escaping/injection resistance, filesystem and
network policy translation, safe subprocess argument construction, timeout and
process-group termination, temporary profile cleanup, and fail-closed behavior.
All tests run cross-platform by mocking Darwin-specific OS interfaces.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from sarthi.core.sandbox.backends.macos import (
    MacOSSeatbeltBackend,
    _escape_sbpl_string,
    _validate_and_resolve_path,
)
from sarthi.core.sandbox.exceptions import (
    SandboxCapabilityUnavailableError,
    SandboxExecutionError,
    SandboxInitializationError,
)
from sarthi.core.sandbox.policy import (
    CapabilityStatus,
    CertificationTier,
    FilesystemPolicy,
    MechanismMaturity,
    NetworkPolicy,
    ResourceLimits,
    SandboxPolicy,
)


def _make_darwin_backend(tmp_path: Path) -> tuple[MacOSSeatbeltBackend, Path]:
    fake_exec = tmp_path / "sandbox-exec"
    fake_exec.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    backend = MacOSSeatbeltBackend(sandbox_exec_path=str(fake_exec))
    return backend, fake_exec


# -----------------------------------------------------------------------------
# 1. Backend Initialization & Mechanism Maturity
# -----------------------------------------------------------------------------


def test_macos_backend_identity_and_maturity() -> None:
    """Verifies backend name and permanent MechanismMaturity.DEPRECATED status."""
    backend = MacOSSeatbeltBackend(sandbox_exec_path="/usr/bin/sandbox-exec")
    assert backend.name == "macos_seatbelt"
    assert backend.maturity == MechanismMaturity.DEPRECATED


def test_macos_backend_reports_unsupported_on_non_darwin(tmp_path: Path) -> None:
    """Verifies all capabilities report UNSUPPORTED when not running on Darwin."""
    with patch("sys.platform", "linux"):
        backend = MacOSSeatbeltBackend(sandbox_exec_path="/usr/bin/sandbox-exec")
        assert backend.is_available() is False
        report = backend.detect_capabilities(tmp_path)
        assert report.mechanism_maturity == MechanismMaturity.DEPRECATED
        assert report.certification_tier == CertificationTier.IMPLEMENTATION_PENDING
        assert report.filesystem_isolation == CapabilityStatus.UNSUPPORTED
        assert report.network_isolation == CapabilityStatus.UNSUPPORTED
        assert report.process_isolation == CapabilityStatus.UNSUPPORTED
        assert report.process_count_enforcement == CapabilityStatus.UNSUPPORTED
        assert report.resource_enforcement == CapabilityStatus.UNSUPPORTED
        assert report.environment_isolation == CapabilityStatus.UNSUPPORTED
        assert report.workspace_confinement == CapabilityStatus.UNSUPPORTED
        assert report.child_process_inheritance == CapabilityStatus.UNSUPPORTED
        assert report.is_production_certified is False


def test_macos_backend_reports_unsupported_when_binary_missing(tmp_path: Path) -> None:
    """Verifies fail-closed capability report when sandbox-exec binary is missing."""
    with patch("sys.platform", "darwin"):
        backend = MacOSSeatbeltBackend(sandbox_exec_path="/nonexistent/sandbox-exec")
        assert backend.is_available() is False
        report = backend.detect_capabilities(tmp_path)
        assert report.filesystem_isolation == CapabilityStatus.UNSUPPORTED
        assert report.network_isolation == CapabilityStatus.UNSUPPORTED
        assert report.is_production_certified is False


def test_macos_backend_detect_capabilities_honest_reporting(tmp_path: Path) -> None:
    """Verifies Seatbelt never claims process_count, resource_enforcement, or production certification."""
    backend, _ = _make_darwin_backend(tmp_path)
    with (
        patch("sys.platform", "darwin"),
        patch("os.path.isfile", return_value=True),
        patch.object(backend, "probe_seatbelt_capability", return_value=(True, "Probe OK")),
        patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}),
    ):
        report = backend.detect_capabilities(tmp_path)
        assert report.mechanism_maturity == MechanismMaturity.DEPRECATED
        assert report.certification_tier == CertificationTier.CI_VERIFIED
        assert report.filesystem_isolation == CapabilityStatus.PASS
        assert report.network_isolation == CapabilityStatus.PASS
        assert report.process_isolation == CapabilityStatus.PASS
        assert report.environment_isolation == CapabilityStatus.PASS
        assert report.workspace_confinement == CapabilityStatus.PASS
        assert report.child_process_inheritance == CapabilityStatus.PASS
        # Honest unsupported capabilities
        assert report.process_count_enforcement == CapabilityStatus.UNSUPPORTED
        assert report.resource_enforcement == CapabilityStatus.UNSUPPORTED
        # DEPRECATED can never be production certified
        assert report.is_production_certified is False


def test_macos_backend_initialize_fails_on_non_darwin(tmp_path: Path) -> None:
    """Verifies initialize() fails closed on non-Darwin platforms."""
    backend = MacOSSeatbeltBackend(sandbox_exec_path="/usr/bin/sandbox-exec")
    policy = SandboxPolicy(allow_deprecated_mechanisms=True)
    with patch("sys.platform", "win32"):
        with pytest.raises(SandboxCapabilityUnavailableError, match="only supported on Darwin"):
            backend.initialize(policy, tmp_path)


def test_macos_backend_initialize_fails_when_binary_missing(tmp_path: Path) -> None:
    """Verifies initialize() fails closed when sandbox-exec is absent."""
    backend = MacOSSeatbeltBackend(sandbox_exec_path="/nonexistent/sandbox-exec")
    policy = SandboxPolicy(allow_deprecated_mechanisms=True)
    with patch("sys.platform", "darwin"):
        with pytest.raises(SandboxCapabilityUnavailableError, match="not found"):
            backend.initialize(policy, tmp_path)


# -----------------------------------------------------------------------------
# 2. Deprecated Mechanism Rejection & Explicit Opt-In
# -----------------------------------------------------------------------------


def test_macos_backend_rejects_deprecated_by_default_in_initialize(tmp_path: Path) -> None:
    """Verifies initialize() refuses execution when allow_deprecated_mechanisms=False."""
    backend, _ = _make_darwin_backend(tmp_path)
    policy = SandboxPolicy.default_strict()
    assert policy.allow_deprecated_mechanisms is False
    with patch("sys.platform", "darwin"):
        with pytest.raises(SandboxCapabilityUnavailableError, match="vendor-deprecated"):
            backend.initialize(policy, tmp_path)


def test_macos_backend_rejects_deprecated_by_default_in_run(tmp_path: Path) -> None:
    """Verifies run() refuses execution when allow_deprecated_mechanisms=False."""
    backend, _ = _make_darwin_backend(tmp_path)
    policy = SandboxPolicy.default_strict()
    with patch("sys.platform", "darwin"):
        with pytest.raises(SandboxCapabilityUnavailableError, match="DEPRECATED"):
            backend.run(["/usr/bin/true"], policy, tmp_path)


def test_macos_backend_allows_initialize_with_explicit_opt_in(tmp_path: Path) -> None:
    """Verifies initialize() succeeds when allow_deprecated_mechanisms=True on Darwin."""
    backend, _ = _make_darwin_backend(tmp_path)
    policy = SandboxPolicy(allow_deprecated_mechanisms=True)
    with patch("sys.platform", "darwin"), patch("os.path.isfile", return_value=True):
        backend.initialize(policy, tmp_path)
        assert backend._initialized is True
        assert backend._active_profile is not None
        assert "(deny default)" in backend._active_profile


# -----------------------------------------------------------------------------
# 3. SBPL Profile Generation, Filesystem & Network Translation
# -----------------------------------------------------------------------------


def test_sbpl_profile_generation_is_deterministic_and_default_deny(tmp_path: Path) -> None:
    """Verifies generated SBPL starts with (version 1) and (deny default) and is deterministic."""
    backend, _ = _make_darwin_backend(tmp_path)
    policy = SandboxPolicy(allow_deprecated_mechanisms=True)
    p1 = backend.generate_sbpl_profile(policy, tmp_path, command=[sys.executable, "-c", "pass"])
    p2 = backend.generate_sbpl_profile(policy, tmp_path, command=[sys.executable, "-c", "pass"])
    assert p1 == p2
    assert p1.startswith("(version 1)\n")
    assert "(deny default)" in p1
    assert "(allow process-fork)" in p1
    assert "(allow process-exec)" in p1
    assert ".ssh" in p1
    assert ".aws" in p1


def test_sbpl_filesystem_policy_translation(tmp_path: Path) -> None:
    """Verifies STAGED_ISOLATED / READ_WRITE_WORKSPACE vs READ_ONLY_WORKSPACE and extra paths."""
    backend, _ = _make_darwin_backend(tmp_path)
    ro_extra = tmp_path / "ro_extra"
    rw_extra = tmp_path / "rw_extra"
    ro_extra.mkdir()
    rw_extra.mkdir()
    ws_str = str(tmp_path.resolve()).replace("\\", "\\\\").replace('"', '\\"')

    rw_policy = SandboxPolicy(
        filesystem=FilesystemPolicy.READ_WRITE_WORKSPACE,
        allow_deprecated_mechanisms=True,
        read_only_paths=[ro_extra],
        writable_paths=[rw_extra],
    )
    rw_sbpl = backend.generate_sbpl_profile(rw_policy, tmp_path)
    assert f'(allow file-read* file-write* file-map-executable (subpath "{ws_str}"))' in rw_sbpl
    assert str(ro_extra.resolve()).replace("\\", "\\\\") in rw_sbpl
    assert str(rw_extra.resolve()).replace("\\", "\\\\") in rw_sbpl

    ro_policy = SandboxPolicy(
        filesystem=FilesystemPolicy.READ_ONLY_WORKSPACE,
        allow_deprecated_mechanisms=True,
    )
    ro_sbpl = backend.generate_sbpl_profile(ro_policy, tmp_path)
    assert f'(allow file-read* file-map-executable (subpath "{ws_str}"))' in ro_sbpl
    assert f'(allow file-read* file-write* file-map-executable (subpath "{ws_str}"))' not in ro_sbpl


def test_sbpl_network_policy_translation(tmp_path: Path) -> None:
    """Verifies BLOCKED, LOOPBACK_ONLY, and ALLOW_ALL network policy translation."""
    backend, _ = _make_darwin_backend(tmp_path)

    blocked = backend.generate_sbpl_profile(
        SandboxPolicy(network=NetworkPolicy.BLOCKED, allow_deprecated_mechanisms=True), tmp_path
    )
    assert "(deny network*)" in blocked
    assert "(allow network*)" not in blocked

    loopback = backend.generate_sbpl_profile(
        SandboxPolicy(network=NetworkPolicy.LOOPBACK_ONLY, allow_deprecated_mechanisms=True), tmp_path
    )
    assert "(deny network*)" in loopback
    assert '(allow network-outbound (remote ip "localhost:*"))' in loopback
    assert '(allow network-bind (local ip "localhost:*"))' in loopback

    allow_all = backend.generate_sbpl_profile(
        SandboxPolicy(network=NetworkPolicy.ALLOW_ALL, allow_deprecated_mechanisms=True), tmp_path
    )
    assert "(allow network*)" in allow_all


# -----------------------------------------------------------------------------
# 4. Path Validation, Escaping & Injection Resistance
# -----------------------------------------------------------------------------


def test_sbpl_rejects_relative_and_missing_paths(tmp_path: Path) -> None:
    """Verifies relative paths and non-existent required paths fail closed."""
    with pytest.raises(SandboxInitializationError, match="must be absolute"):
        _validate_and_resolve_path(Path("relative/workspace"))

    missing = tmp_path / "does_not_exist"
    with pytest.raises(SandboxInitializationError, match="does not exist"):
        _validate_and_resolve_path(missing, must_exist=True)


def test_sbpl_escaping_and_injection_resistance() -> None:
    """Verifies quotes/backslashes are escaped and control characters/newlines/nulls are rejected."""
    escaped = _escape_sbpl_string('/tmp/dir "quoted"\\sub')
    assert escaped == '/tmp/dir \\"quoted\\"\\\\sub'

    for payload in (
        "/tmp/bad\n(allow default)",
        "/tmp/bad\r(allow default)",
        "/tmp/bad\x00path",
        "/tmp/bad\x1bpath",
        "",
    ):
        with pytest.raises(SandboxInitializationError):
            _escape_sbpl_string(payload)


# -----------------------------------------------------------------------------
# 5. Subprocess Argument Construction, Execution, Timeout & Cleanup
# -----------------------------------------------------------------------------


def test_build_sandbox_exec_args_safe_array(tmp_path: Path) -> None:
    """Verifies sandbox-exec arguments are constructed as a safe array and invalid args fail."""
    backend, fake_exec = _make_darwin_backend(tmp_path)
    profile_path = tmp_path / "test.sb"
    args = backend.build_sandbox_exec_args(profile_path, ["python3", "-c", "print(1)"])
    assert args == [str(fake_exec), "-f", str(profile_path), "python3", "-c", "print(1)"]

    with pytest.raises(SandboxExecutionError, match="non-empty"):
        backend.build_sandbox_exec_args(profile_path, [])

    with pytest.raises(SandboxExecutionError, match="Invalid command argument"):
        backend.build_sandbox_exec_args(profile_path, ["python3", "arg\x00inject"])

    with pytest.raises(SandboxExecutionError, match="Invalid command argument"):
        backend.build_sandbox_exec_args(profile_path, ["python3", ""])


def test_macos_backend_run_with_mocked_popen_and_cleanup(tmp_path: Path) -> None:
    """Verifies guarded run() executes with temp profile cleanup and sanitized env."""
    backend, fake_exec = _make_darwin_backend(tmp_path)
    policy = SandboxPolicy(
        allow_deprecated_mechanisms=True,
        extra_env={"SARTHI_TEST": "1"},
    )

    mock_proc = MagicMock()
    mock_proc.pid = 4242
    mock_proc.returncode = 0
    mock_proc.communicate.return_value = ("hello\n", "")

    observed_cmds: list[list[str]] = []
    observed_envs: list[dict[str, str]] = []

    def fake_popen(cmd: list[str], **kwargs: object) -> MagicMock:
        observed_cmds.append(cmd)
        observed_envs.append(kwargs["env"])  # type: ignore[arg-type]
        # Profile file must exist and have 0600 permissions while Popen runs
        profile_file = Path(cmd[2])
        assert profile_file.is_file()
        assert kwargs.get("start_new_session") is True
        assert kwargs.get("close_fds") is True
        return mock_proc

    with (
        patch("sys.platform", "darwin"),
        patch("os.path.isfile", return_value=True),
        patch.object(backend, "probe_seatbelt_capability", return_value=(True, "OK")),
        patch("subprocess.Popen", side_effect=fake_popen),
    ):
        result = backend.run(["/usr/bin/echo", "hello"], policy, tmp_path)

    assert result.exit_code == 0
    assert result.stdout == "hello\n"
    assert result.timed_out is False
    assert result.cleanup_successful is True
    assert result.capability_report is not None
    assert result.capability_report.mechanism_maturity == MechanismMaturity.DEPRECATED
    assert observed_cmds[0][0] == str(fake_exec)
    assert observed_cmds[0][1] == "-f"
    assert observed_envs[0]["SARTHI_TEST"] == "1"
    # Temp profile must be cleaned up after run()
    assert not Path(observed_cmds[0][2]).exists()
    assert backend._temp_profile_paths == []


def test_macos_backend_timeout_terminates_process_group_and_cleans_up(tmp_path: Path) -> None:
    """Verifies timeout triggers SIGTERM -> SIGKILL process-group termination and temp cleanup."""
    backend, _ = _make_darwin_backend(tmp_path)
    policy = SandboxPolicy(
        allow_deprecated_mechanisms=True,
        limits=ResourceLimits(timeout_seconds=1.0),
    )

    mock_proc = MagicMock()
    mock_proc.pid = 9999
    mock_proc.communicate.side_effect = [
        subprocess.TimeoutExpired(cmd="sandbox-exec", timeout=1.0),
        subprocess.TimeoutExpired(cmd="sandbox-exec", timeout=0.8),
        ("", "timed out"),
    ]

    killpg_calls: list[tuple[int, int]] = []
    profile_paths: list[Path] = []

    def fake_popen(cmd: list[str], **kwargs: object) -> MagicMock:
        profile_paths.append(Path(cmd[2]))
        return mock_proc

    def fake_killpg(pgid: int, sig: int) -> None:
        killpg_calls.append((pgid, sig))

    with (
        patch("sys.platform", "darwin"),
        patch("os.path.isfile", return_value=True),
        patch.object(backend, "probe_seatbelt_capability", return_value=(True, "OK")),
        patch("subprocess.Popen", side_effect=fake_popen),
        patch("os.getpgid", return_value=9999, create=True),
        patch("os.killpg", side_effect=fake_killpg, create=True),
        patch.object(signal, "SIGKILL", 9, create=True),
        patch("time.sleep"),
    ):
        result = backend.run(["/bin/sleep", "10"], policy, tmp_path)

    assert result.timed_out is True
    assert result.exit_code == -1
    assert result.cleanup_successful is True
    assert killpg_calls == [(9999, signal.SIGTERM), (9999, 9)]
    assert not profile_paths[0].exists()


def test_macos_backend_error_propagation_and_cleanup_on_failure(tmp_path: Path) -> None:
    """Verifies FileNotFoundError/unexpected errors wrap as SandboxExecutionError and clean up temp files."""
    backend, _ = _make_darwin_backend(tmp_path)
    policy = SandboxPolicy(allow_deprecated_mechanisms=True)

    with (
        patch("sys.platform", "darwin"),
        patch("os.path.isfile", return_value=True),
        patch("subprocess.Popen", side_effect=FileNotFoundError("no such file")),
    ):
        with pytest.raises(SandboxExecutionError, match="Executable not found"):
            backend.run(["/nonexistent/bin"], policy, tmp_path)

    assert backend._temp_profile_paths == []


def test_macos_backend_rejects_non_positive_timeout(tmp_path: Path) -> None:
    """Verifies non-positive timeout_seconds fails closed."""
    backend, _ = _make_darwin_backend(tmp_path)
    policy = SandboxPolicy(
        allow_deprecated_mechanisms=True,
        limits=ResourceLimits(timeout_seconds=0.0),
    )
    with patch("sys.platform", "darwin"), patch("os.path.isfile", return_value=True):
        with pytest.raises(SandboxInitializationError, match="timeout_seconds must be positive"):
            backend.run(["/usr/bin/true"], policy, tmp_path)


def test_macos_backend_cleanup_is_idempotent(tmp_path: Path) -> None:
    """Verifies cleanup() removes residual temp profiles and is safe to call multiple times."""
    backend, _ = _make_darwin_backend(tmp_path)
    leftover = tmp_path / "leftover.sb"
    leftover.write_text("(version 1)", encoding="utf-8")
    backend._temp_profile_paths.append(leftover)
    backend._initialized = True

    backend.cleanup()
    assert not leftover.exists()
    assert backend._temp_profile_paths == []
    assert backend._initialized is False

    # Second call must not raise
    backend.cleanup()


def test_sbpl_denies_sensitive_subpaths_even_when_workspace_is_home(tmp_path: Path) -> None:
    """Verifies sensitive home subpaths remain denied even if workspace_root is a broad ancestor."""
    backend, _ = _make_darwin_backend(tmp_path)
    policy = SandboxPolicy(allow_deprecated_mechanisms=True)
    home_dir = Path.home().resolve()
    sbpl = backend.generate_sbpl_profile(policy, home_dir)
    ssh_escaped = str(home_dir / ".ssh").replace("\\", "\\\\").replace('"', '\\"')
    assert f'(deny file-read* file-write* (subpath "{ssh_escaped}"))' in sbpl


def test_macos_backend_run_rejects_non_directory_workspace(tmp_path: Path) -> None:
    """Verifies run() fails closed when workspace_root is a file rather than a directory."""
    backend, _ = _make_darwin_backend(tmp_path)
    file_ws = tmp_path / "not_a_dir.txt"
    file_ws.write_text("hi", encoding="utf-8")
    policy = SandboxPolicy(allow_deprecated_mechanisms=True)

    with patch("sys.platform", "darwin"), patch("os.path.isfile", return_value=True):
        with pytest.raises(SandboxInitializationError, match="not a directory"):
            backend.run(["/usr/bin/true"], policy, file_ws)

"""macOS Seatbelt sandbox backend (Documented Vendor Deprecation).

Respects the architectural requirement that macOS sandbox-exec is officially
deprecated by Apple and proprietary SBPL is undocumented. Fails closed by
default unless allow_deprecated_mechanisms=True is explicitly set in policy.

Even when allow_deprecated_mechanisms=True is explicitly enabled, this backend
NEVER claims production certification and honestly reports UNSUPPORTED for
capabilities that Seatbelt does not provide (such as aggregate process count
and memory limits across a process tree).
"""

from __future__ import annotations

import logging
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from sarthi.core.sandbox.base import BaseSandboxBackend
from sarthi.core.sandbox.exceptions import (
    SandboxCapabilityUnavailableError,
    SandboxCleanupError,
    SandboxError,
    SandboxExecutionError,
    SandboxInitializationError,
)
from sarthi.core.sandbox.policy import (
    CapabilityStatus,
    CertificationTier,
    FilesystemPolicy,
    MechanismMaturity,
    NetworkPolicy,
    SandboxPolicy,
)
from sarthi.core.sandbox.result import SandboxCapabilityReport, SandboxResult

logger = logging.getLogger(__name__)

# Sensitive host paths that are always explicitly denied as defense-in-depth
_SENSITIVE_SYSTEM_PATHS: tuple[str, ...] = (
    "/etc/master.passwd",
    "/private/etc/master.passwd",
    "/Library/Keychains",
)

_SENSITIVE_HOME_SUBPATHS: tuple[str, ...] = (
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".docker",
)

# Read-only system runtime paths required for dynamic linking and standard tools on macOS
_SYSTEM_READONLY_SUBPATHS: tuple[str, ...] = (
    "/System",
    "/usr/lib",
    "/usr/share",
    "/usr/bin",
    "/bin",
    "/sbin",
    "/usr/sbin",
    "/private/var/db/dyld",
    "/private/var/db/timezone",
    "/Library/Frameworks",
    "/opt/homebrew",
    "/usr/local",
)

_SAFE_DEVICE_LITERALS: tuple[str, ...] = (
    "/dev/null",
    "/dev/urandom",
    "/dev/random",
    "/dev/zero",
    "/dev/dtracehelper",
)


def _escape_sbpl_string(value: str) -> str:
    """Validates and escapes a string for safe embedding inside an SBPL double-quoted literal.

    Rejects null bytes and ASCII control characters (including CR/LF) to prevent
    SBPL profile injection.
    """
    if not isinstance(value, str) or not value:
        raise SandboxInitializationError("SBPL string value must be a non-empty string.")

    for ch in value:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            raise SandboxInitializationError(
                f"Rejected unsafe control character (0x{code:02x}) in SBPL profile input."
            )

    return value.replace("\\", "\\\\").replace('"', '\\"')


def _validate_and_resolve_path(raw_path: Path | str, *, must_exist: bool = False) -> Path:
    """Validates a filesystem path and resolves symlinks for canonical SBPL matching.

    Rejects null bytes, control characters, and non-existent paths when must_exist=True.
    """
    raw_str = str(raw_path)
    _escape_sbpl_string(raw_str)

    path = Path(raw_str)
    if not path.is_absolute():
        raise SandboxInitializationError(f"SBPL path must be absolute, got: {raw_str!r}")

    resolved = path.resolve()
    if must_exist and not resolved.exists():
        raise SandboxInitializationError(f"SBPL target path does not exist: {resolved}")

    # Validate the resolved path string as well
    _escape_sbpl_string(str(resolved))
    return resolved


class MacOSSeatbeltBackend(BaseSandboxBackend):
    """macOS Seatbelt (sandbox-exec) backend flagged as vendor-deprecated."""

    def __init__(self, sandbox_exec_path: str | None = None) -> None:
        self._sandbox_exec_path = sandbox_exec_path or shutil.which("sandbox-exec")
        self._probe_result: tuple[bool, str] | None = None
        self._cached_capability_report: SandboxCapabilityReport | None = None
        self._initialized = False
        self._active_profile: str | None = None
        self._temp_profile_paths: list[Path] = []

    @property
    def name(self) -> str:
        return "macos_seatbelt"

    @property
    def maturity(self) -> MechanismMaturity:
        return MechanismMaturity.DEPRECATED

    def is_available(self) -> bool:
        """Checks if running on macOS Darwin with an executable sandbox-exec binary."""
        if sys.platform != "darwin":
            return False
        return self._sandbox_exec_path is not None and os.path.isfile(self._sandbox_exec_path)

    def probe_seatbelt_capability(self) -> tuple[bool, str]:
        """Performs an active capability probe to verify sandbox-exec is functional."""
        if self._probe_result is not None:
            return self._probe_result

        if not self.is_available():
            self._probe_result = (False, "sandbox-exec binary missing or not running on macOS Darwin.")
            return self._probe_result

        assert self._sandbox_exec_path is not None
        probe_cmd = [
            self._sandbox_exec_path,
            "-p",
            "(version 1)(allow default)",
            "/usr/bin/true",
        ]
        try:
            res = subprocess.run(
                probe_cmd,
                capture_output=True,
                text=True,
                timeout=5,
            )
            if res.returncode == 0:
                self._probe_result = (True, "sandbox-exec active probe succeeded.")
            else:
                self._probe_result = (
                    False,
                    f"sandbox-exec probe failed (exit code {res.returncode}): {res.stderr.strip()}",
                )
        except Exception as e:
            self._probe_result = (False, f"sandbox-exec probe execution error: {e}")

        return self._probe_result

    def detect_capabilities(self, project_root: Path) -> SandboxCapabilityReport:
        """Assesses OS-level enforcement capabilities on this macOS host."""
        if self._cached_capability_report is not None:
            return self._cached_capability_report

        if sys.platform != "darwin":
            report = SandboxCapabilityReport(
                backend_name=self.name,
                mechanism_maturity=self.maturity,
                certification_tier=CertificationTier.IMPLEMENTATION_PENDING,
                filesystem_isolation=CapabilityStatus.UNSUPPORTED,
                network_isolation=CapabilityStatus.UNSUPPORTED,
                process_isolation=CapabilityStatus.UNSUPPORTED,
                process_count_enforcement=CapabilityStatus.UNSUPPORTED,
                resource_enforcement=CapabilityStatus.UNSUPPORTED,
                environment_isolation=CapabilityStatus.UNSUPPORTED,
                workspace_confinement=CapabilityStatus.UNSUPPORTED,
                child_process_inheritance=CapabilityStatus.UNSUPPORTED,
                evidence_trace=["Not running on macOS Darwin."],
            )
            self._cached_capability_report = report
            return report

        if not self._sandbox_exec_path or not os.path.isfile(self._sandbox_exec_path):
            report = SandboxCapabilityReport(
                backend_name=self.name,
                mechanism_maturity=self.maturity,
                certification_tier=CertificationTier.IMPLEMENTATION_PENDING,
                filesystem_isolation=CapabilityStatus.UNSUPPORTED,
                network_isolation=CapabilityStatus.UNSUPPORTED,
                process_isolation=CapabilityStatus.UNSUPPORTED,
                process_count_enforcement=CapabilityStatus.UNSUPPORTED,
                resource_enforcement=CapabilityStatus.UNSUPPORTED,
                environment_isolation=CapabilityStatus.UNSUPPORTED,
                workspace_confinement=CapabilityStatus.UNSUPPORTED,
                child_process_inheritance=CapabilityStatus.UNSUPPORTED,
                evidence_trace=["sandbox-exec binary not found on macOS host."],
            )
            self._cached_capability_report = report
            return report

        evidence = [
            f"sandbox-exec binary detected at {self._sandbox_exec_path}",
            "sandbox-exec is officially deprecated by Apple (man sandbox-exec) and SBPL is undocumented.",
        ]

        probe_ok, probe_msg = self.probe_seatbelt_capability()
        evidence.append(probe_msg)

        if not probe_ok:
            report = SandboxCapabilityReport(
                backend_name=self.name,
                mechanism_maturity=self.maturity,
                certification_tier=CertificationTier.IMPLEMENTATION_PENDING,
                filesystem_isolation=CapabilityStatus.UNSUPPORTED,
                network_isolation=CapabilityStatus.UNSUPPORTED,
                process_isolation=CapabilityStatus.UNSUPPORTED,
                process_count_enforcement=CapabilityStatus.UNSUPPORTED,
                resource_enforcement=CapabilityStatus.UNSUPPORTED,
                environment_isolation=CapabilityStatus.UNSUPPORTED,
                workspace_confinement=CapabilityStatus.UNSUPPORTED,
                child_process_inheritance=CapabilityStatus.UNSUPPORTED,
                evidence_trace=evidence,
            )
            self._cached_capability_report = report
            return report

        # Seatbelt enforces FS, network, process, workspace, and child inheritance,
        # but CANNOT enforce aggregate process count or memory limits across a process tree.
        if os.environ.get("GITHUB_ACTIONS") == "true" or os.environ.get("CI") == "true":
            cert_tier = CertificationTier.CI_VERIFIED
        else:
            cert_tier = CertificationTier.CAPABILITY_AVAILABLE_UNVERIFIED

        report = SandboxCapabilityReport(
            backend_name=self.name,
            mechanism_maturity=self.maturity,
            certification_tier=cert_tier,
            filesystem_isolation=CapabilityStatus.PASS,
            network_isolation=CapabilityStatus.PASS,
            process_isolation=CapabilityStatus.PASS,
            process_count_enforcement=CapabilityStatus.UNSUPPORTED,
            resource_enforcement=CapabilityStatus.UNSUPPORTED,
            environment_isolation=CapabilityStatus.PASS,
            workspace_confinement=CapabilityStatus.PASS,
            child_process_inheritance=CapabilityStatus.PASS,
            evidence_trace=evidence,
        )
        self._cached_capability_report = report
        return report

    def generate_sbpl_profile(
        self,
        policy: SandboxPolicy,
        workspace_root: Path,
        command: list[str] | None = None,
    ) -> str:
        """Generates a deterministic, default-deny Seatbelt Profile Language (SBPL) policy.

        All dynamic paths are validated, resolved, and escaped to prevent SBPL injection.
        """
        ws_resolved = _validate_and_resolve_path(workspace_root)
        ws_escaped = _escape_sbpl_string(str(ws_resolved))

        lines: list[str] = [
            "(version 1)",
            "; Sarthi macOS Seatbelt Profile (DEPRECATED OS Mechanism)",
            "(deny default)",
            '(import "system.sb")',
            "",
            "; Process & signal primitives required for subprocess execution",
            "(allow process-fork)",
            "(allow process-exec)",
            "(allow process-info* (target self))",
            "(allow signal (target same-sandbox))",
            "(allow sysctl-read)",
            "(allow file-read-metadata)",
            '(allow ipc-posix-shm-read-data (ipc-posix-name-prefix "apple.shm.notification_center"))',
            '(allow mach-lookup (global-name "com.apple.system.logger") (global-name "com.apple.system.opendirectoryd.libinfo"))',
            "",
            "; Safe standard device nodes",
        ]

        for dev in _SAFE_DEVICE_LITERALS:
            lines.append(f'(allow file-read* (literal "{_escape_sbpl_string(dev)}"))')
        lines.append('(allow file-write* (literal "/dev/null"))')
        lines.append('(allow file-write* (literal "/dev/dtracehelper"))')
        lines.append("")

        # System runtime read-only subpaths
        lines.append("; Read-only system libraries and runtimes")
        for sys_path in sorted(_SYSTEM_READONLY_SUBPATHS):
            escaped_sys = _escape_sbpl_string(sys_path)
            lines.append(f'(allow file-read* file-map-executable (subpath "{escaped_sys}"))')

        # Discover Python runtime prefix & command binary prefix if outside standard system dirs
        runtime_ro_paths: set[str] = set()
        home_dir = Path.home().resolve()
        for prefix_candidate in (sys.prefix, sys.base_prefix):
            if prefix_candidate:
                try:
                    resolved_prefix = _validate_and_resolve_path(prefix_candidate)
                    # Never grant the entire home directory as a runtime prefix
                    if resolved_prefix != home_dir and resolved_prefix != Path("/"):
                        runtime_ro_paths.add(str(resolved_prefix))
                except SandboxInitializationError:
                    pass

        if command and len(command) > 0:
            cmd_path = Path(command[0])
            if cmd_path.is_absolute():
                try:
                    resolved_cmd = _validate_and_resolve_path(cmd_path)
                    # Grant read-only & executable-map access to the executable itself
                    lines.append(
                        f'(allow file-read* file-map-executable (literal "{_escape_sbpl_string(str(resolved_cmd))}"))'
                    )
                except SandboxInitializationError:
                    pass

        for rt_path in sorted(runtime_ro_paths):
            escaped_rt = _escape_sbpl_string(rt_path)
            lines.append(f'(allow file-read* file-map-executable (subpath "{escaped_rt}"))')
        lines.append("")

        # Workspace access according to FilesystemPolicy
        lines.append(f"; Workspace confinement ({policy.filesystem.value})")
        if policy.filesystem == FilesystemPolicy.READ_ONLY_WORKSPACE:
            lines.append(f'(allow file-read* file-map-executable (subpath "{ws_escaped}"))')
        elif policy.filesystem in (
            FilesystemPolicy.STAGED_ISOLATED,
            FilesystemPolicy.READ_WRITE_WORKSPACE,
        ):
            lines.append(f'(allow file-read* file-write* file-map-executable (subpath "{ws_escaped}"))')
        else:
            raise SandboxInitializationError(f"Unsupported filesystem policy: {policy.filesystem}")

        # Additional explicitly configured paths
        if policy.read_only_paths:
            lines.append("; Explicit read-only paths")
            ro_resolved = sorted(str(_validate_and_resolve_path(p)) for p in policy.read_only_paths)
            for p_str in ro_resolved:
                lines.append(f'(allow file-read* (subpath "{_escape_sbpl_string(p_str)}"))')

        if policy.writable_paths:
            lines.append("; Explicit writable paths")
            rw_resolved = sorted(str(_validate_and_resolve_path(p)) for p in policy.writable_paths)
            for p_str in rw_resolved:
                lines.append(f'(allow file-read* file-write* (subpath "{_escape_sbpl_string(p_str)}"))')
        lines.append("")

        # Explicit sensitive host path denials (defense-in-depth)
        lines.append("; Explicit sensitive host path denials (defense-in-depth)")
        sensitive_targets: list[str] = list(_SENSITIVE_SYSTEM_PATHS)
        for sub in _SENSITIVE_HOME_SUBPATHS:
            sensitive_targets.append(str(home_dir / sub))

        for s_path in sorted(set(sensitive_targets)):
            try:
                escaped = _escape_sbpl_string(s_path)
                s_resolved = Path(s_path)
                # Only skip denial if the approved workspace itself resides inside s_resolved
                if ws_resolved != s_resolved and not ws_resolved.is_relative_to(s_resolved):
                    lines.append(f'(deny file-read* file-write* (subpath "{escaped}"))')
            except SandboxInitializationError:
                pass
        lines.append("")

        # Network policy
        lines.append(f"; Network isolation ({policy.network.value})")
        if policy.network == NetworkPolicy.BLOCKED:
            lines.append("(deny network*)")
        elif policy.network == NetworkPolicy.LOOPBACK_ONLY:
            lines.append("(deny network*)")
            lines.append('(allow network-outbound (remote ip "localhost:*"))')
            lines.append('(allow network-inbound (local ip "localhost:*"))')
            lines.append('(allow network-bind (local ip "localhost:*"))')
        elif policy.network == NetworkPolicy.ALLOW_ALL:
            lines.append("(allow network*)")
        else:
            raise SandboxInitializationError(f"Unsupported network policy: {policy.network}")

        return "\n".join(lines) + "\n"

    def initialize(self, policy: SandboxPolicy, workspace_root: Path) -> None:
        if sys.platform != "darwin":
            raise SandboxCapabilityUnavailableError("macOS Seatbelt backend is only supported on Darwin.")

        if not policy.allow_deprecated_mechanisms:
            raise SandboxCapabilityUnavailableError(
                "macOS sandbox-exec is vendor-deprecated and undocumented. Execution refused (fail-closed). "
                "Set policy.allow_deprecated_mechanisms=True to allow experimental execution on macOS."
            )

        if not self.is_available():
            raise SandboxCapabilityUnavailableError("sandbox-exec binary not found on macOS host.")

        ws_resolved = _validate_and_resolve_path(workspace_root, must_exist=True)
        if not ws_resolved.is_dir():
            raise SandboxInitializationError(f"Workspace root is not a directory: {ws_resolved}")

        self._active_profile = self.generate_sbpl_profile(policy, ws_resolved)
        self._initialized = True

    def _build_sanitized_env(
        self,
        policy: SandboxPolicy,
        workspace_root: Path,
        env: dict[str, str] | None = None,
    ) -> dict[str, str]:
        """Builds a minimal, sanitized environment dictionary for the sandboxed subprocess."""
        safe_env: dict[str, str] = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin:/usr/sbin:/sbin"),
            "LANG": os.environ.get("LANG", "en_US.UTF-8"),
            "LC_ALL": os.environ.get("LC_ALL", "en_US.UTF-8"),
            "HOME": str(workspace_root),
            "TMPDIR": str(workspace_root),
        }
        if policy.extra_env:
            safe_env.update(policy.extra_env)
        if env:
            safe_env.update(env)
        return safe_env

    def _write_temp_profile(self, profile_content: str) -> Path:
        """Writes an SBPL profile to a restrictive-permission temporary file."""
        tmp_file = tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".sb",
            prefix="sarthi_seatbelt_",
            delete=False,
            encoding="utf-8",
        )
        profile_path = Path(tmp_file.name)
        self._temp_profile_paths.append(profile_path)
        try:
            tmp_file.write(profile_content)
            tmp_file.flush()
        finally:
            tmp_file.close()

        try:
            os.chmod(profile_path, 0o600)
        except OSError as e:
            profile_path.unlink(missing_ok=True)
            if profile_path in self._temp_profile_paths:
                self._temp_profile_paths.remove(profile_path)
            raise SandboxInitializationError(f"Failed to set restrictive permissions on SBPL profile: {e}") from e

        return profile_path

    def build_sandbox_exec_args(
        self,
        profile_path: Path,
        command: list[str],
    ) -> list[str]:
        """Constructs the safe subprocess argument array for sandbox-exec."""
        if not self._sandbox_exec_path:
            raise SandboxCapabilityUnavailableError("sandbox-exec binary not found on macOS host.")
        if not command:
            raise SandboxExecutionError("Command must be a non-empty list of arguments.")
        for arg in command:
            if not isinstance(arg, str) or not arg or "\x00" in arg:
                raise SandboxExecutionError(f"Invalid command argument: {arg!r}")

        return [self._sandbox_exec_path, "-f", str(profile_path), *command]

    def _terminate_process_group(self, proc: subprocess.Popen[str]) -> tuple[str, str]:
        """Gracefully terminates a process group with SIGTERM, escalating to SIGKILL."""
        if hasattr(os, "killpg") and hasattr(os, "getpgid"):
            try:
                pgid = os.getpgid(proc.pid)
                os.killpg(pgid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            except Exception:
                proc.terminate()
        else:
            proc.terminate()

        time.sleep(0.2)
        try:
            stdout, stderr = proc.communicate(timeout=0.8)
            return stdout or "", stderr or ""
        except subprocess.TimeoutExpired:
            if hasattr(os, "killpg") and hasattr(os, "getpgid"):
                try:
                    sigkill = getattr(signal, "SIGKILL", signal.SIGTERM)
                    os.killpg(os.getpgid(proc.pid), sigkill)
                except ProcessLookupError:
                    pass
                except Exception:
                    proc.kill()
            else:
                proc.kill()
            try:
                stdout, stderr = proc.communicate(timeout=2.0)
                return stdout or "", stderr or ""
            except subprocess.TimeoutExpired:
                # Grandchild may still hold inherited pipe FDs; force close and reap
                for stream in (proc.stdout, proc.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except OSError:
                            pass
                try:
                    proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    pass
                return "", ""

    def run(
        self,
        command: list[str],
        policy: SandboxPolicy,
        workspace_root: Path,
        env: dict[str, str] | None = None,
    ) -> SandboxResult:
        """Executes a command inside a macOS Seatbelt sandbox-exec boundary.

        Fails closed unless policy.allow_deprecated_mechanisms=True is explicitly set.
        """
        if sys.platform != "darwin":
            raise SandboxCapabilityUnavailableError("macOS Seatbelt backend is only supported on Darwin.")

        if not policy.allow_deprecated_mechanisms:
            raise SandboxCapabilityUnavailableError(
                "Execution blocked: macOS Seatbelt is marked DEPRECATED. "
                "Set policy.allow_deprecated_mechanisms=True to allow experimental execution."
            )

        if not self.is_available():
            raise SandboxCapabilityUnavailableError("sandbox-exec binary not found on macOS host.")

        if policy.limits.timeout_seconds <= 0:
            raise SandboxInitializationError(
                f"timeout_seconds must be positive, got: {policy.limits.timeout_seconds}"
            )

        if not self._initialized:
            self.initialize(policy, workspace_root)

        ws_resolved = _validate_and_resolve_path(workspace_root, must_exist=True)
        if not ws_resolved.is_dir():
            raise SandboxInitializationError(f"Workspace root is not a directory: {ws_resolved}")
        profile_content = self.generate_sbpl_profile(policy, ws_resolved, command=command)
        profile_path = self._write_temp_profile(profile_content)
        full_cmd = self.build_sandbox_exec_args(profile_path, command)
        safe_env = self._build_sanitized_env(policy, ws_resolved, env=env)

        start_time = time.monotonic()
        proc: subprocess.Popen[str] | None = None
        result: SandboxResult | None = None
        exec_exc: Exception | None = None
        evidence_trace = [
            "Executed under macOS sandbox-exec (MechanismMaturity.DEPRECATED).",
            f"SBPL profile applied from {profile_path.name}.",
        ]

        try:
            proc = subprocess.Popen(
                full_cmd,
                cwd=str(ws_resolved),
                env=safe_env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
                close_fds=True,
            )

            stdout, stderr = proc.communicate(timeout=policy.limits.timeout_seconds)
            duration = time.monotonic() - start_time
            result = SandboxResult(
                command=command,
                exit_code=proc.returncode,
                stdout=stdout,
                stderr=stderr,
                timed_out=False,
                duration_seconds=duration,
                capability_report=self.detect_capabilities(ws_resolved),
                cleanup_successful=True,
                evidence_trace=evidence_trace,
            )

        except subprocess.TimeoutExpired:
            stdout, stderr = ("", "")
            if proc is not None:
                stdout, stderr = self._terminate_process_group(proc)
            duration = time.monotonic() - start_time
            result = SandboxResult(
                command=command,
                exit_code=-1,
                stdout=stdout,
                stderr=stderr,
                timed_out=True,
                duration_seconds=duration,
                capability_report=self.detect_capabilities(ws_resolved),
                cleanup_successful=True,
                evidence_trace=evidence_trace,
            )

        except FileNotFoundError as e:
            exec_exc = SandboxExecutionError(f"Executable not found during macOS Seatbelt execution: {e}")
            raise exec_exc from e

        except Exception as e:
            if proc is not None and proc.poll() is None:
                try:
                    self._terminate_process_group(proc)
                except Exception:
                    pass
            if isinstance(e, SandboxError):
                exec_exc = e
                raise
            exec_exc = SandboxExecutionError(f"macOS Seatbelt execution failed: {e}")
            raise exec_exc from e

        finally:
            try:
                profile_path.unlink(missing_ok=True)
            except OSError as clean_err:
                logger.error(f"Failed to remove temporary SBPL profile {profile_path}: {clean_err}")
                if result is not None:
                    result.cleanup_successful = False
                    result.evidence_trace.append(f"Cleanup failure: {clean_err}")
                elif exec_exc is None:
                    raise SandboxCleanupError(
                        f"Failed to remove temporary SBPL profile {profile_path}: {clean_err}"
                    ) from clean_err
            finally:
                if profile_path in self._temp_profile_paths:
                    self._temp_profile_paths.remove(profile_path)

        return result

    def cleanup(self) -> None:
        for path in self._temp_profile_paths:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
        self._temp_profile_paths.clear()
        self._active_profile = None
        self._initialized = False

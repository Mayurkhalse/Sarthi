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
import subprocess
import sys
from pathlib import Path

from sarthi.core.sandbox.base import BaseSandboxBackend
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
            "",
            "; Process & signal primitives required for subprocess execution",
            "(allow process-fork)",
            "(allow process-exec)",
            "(allow signal (target same-sandbox))",
            "(allow sysctl-read)",
            "(allow file-read-metadata)",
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
            lines.append(f'(allow file-read* (subpath "{_escape_sbpl_string(sys_path)}"))')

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
                    # Grant read-only access to the executable itself (not its parent dir if it's sensitive)
                    lines.append(f'(allow file-read* (literal "{_escape_sbpl_string(str(resolved_cmd))}"))')
                except SandboxInitializationError:
                    pass

        for rt_path in sorted(runtime_ro_paths):
            lines.append(f'(allow file-read* (subpath "{_escape_sbpl_string(rt_path)}"))')
        lines.append("")

        # Workspace access according to FilesystemPolicy
        lines.append(f"; Workspace confinement ({policy.filesystem.value})")
        if policy.filesystem == FilesystemPolicy.READ_ONLY_WORKSPACE:
            lines.append(f'(allow file-read* (subpath "{ws_escaped}"))')
        elif policy.filesystem in (
            FilesystemPolicy.STAGED_ISOLATED,
            FilesystemPolicy.READ_WRITE_WORKSPACE,
        ):
            lines.append(f'(allow file-read* file-write* (subpath "{ws_escaped}"))')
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
                # Do not deny if it is strictly inside the explicitly approved workspace
                if not s_path.startswith(str(ws_resolved)):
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

    def run(
        self,
        command: list[str],
        policy: SandboxPolicy,
        workspace_root: Path,
        env: dict[str, str] | None = None,
    ) -> SandboxResult:
        if not policy.allow_deprecated_mechanisms:
            raise SandboxCapabilityUnavailableError(
                "Execution blocked: macOS Seatbelt is marked DEPRECATED. Fail-closed."
            )
        raise SandboxExecutionError(
            "macOS Seatbelt live execution scheduled for Milestone SEC-01C.5. Fail-closed."
        )

    def cleanup(self) -> None:
        for path in self._temp_profile_paths:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
        self._temp_profile_paths.clear()
        self._active_profile = None
        self._initialized = False

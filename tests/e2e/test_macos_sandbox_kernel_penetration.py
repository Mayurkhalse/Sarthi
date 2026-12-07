"""Adversarial OS-level security penetration suite for Sarthi macOS Seatbelt.

These tests execute REAL adversarial penetration scripts against genuine macOS
Seatbelt (`sandbox-exec`) kernel enforcement when running on Darwin. They verify:
1. Fail-closed refusal when allow_deprecated_mechanisms=False
2. Unauthorized filesystem read denial (outside workspace & sensitive host paths)
3. Unauthorized filesystem write denial (outside workspace & READ_ONLY_WORKSPACE)
4. Workspace boundary traversal denial (../ escape attempts)
5. Symlink-based boundary bypass denial (kernel evaluates resolved target)
6. Network WAN egress denial (NetworkPolicy.BLOCKED)
7. Host loopback isolation (127.0.0.1 blocked under NetworkPolicy.BLOCKED)
8. Child-process Seatbelt inheritance (fork/exec cannot escape profile)
9. Process-group timeout termination and orphan cleanup
10. SBPL profile injection resistance

NOTE: Marked with @pytest.mark.security_ci_only. Executes in macOS CI runners.
Skipped on non-Darwin platforms; skipped tests NEVER constitute a security pass.
"""

from __future__ import annotations

import os
import shutil
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from sarthi.core.sandbox.backends.macos import MacOSSeatbeltBackend
from sarthi.core.sandbox.exceptions import (
    SandboxCapabilityUnavailableError,
    SandboxInitializationError,
)
from sarthi.core.sandbox.policy import (
    FilesystemPolicy,
    NetworkPolicy,
    ResourceLimits,
    SandboxPolicy,
)

pytestmark = [
    pytest.mark.security_ci_only,
    pytest.mark.skipif(
        sys.platform != "darwin" or not shutil.which("sandbox-exec"),
        reason="macOS Seatbelt kernel penetration tests require Darwin with sandbox-exec.",
    ),
]


@pytest.fixture
def macos_backend() -> MacOSSeatbeltBackend:
    backend = MacOSSeatbeltBackend()
    yield backend
    backend.cleanup()


def _opt_in_policy(
    *,
    network: NetworkPolicy = NetworkPolicy.BLOCKED,
    filesystem: FilesystemPolicy = FilesystemPolicy.READ_WRITE_WORKSPACE,
    timeout_seconds: float = 15.0,
) -> SandboxPolicy:
    return SandboxPolicy(
        network=network,
        filesystem=filesystem,
        limits=ResourceLimits(timeout_seconds=timeout_seconds),
        allow_deprecated_mechanisms=True,
    )


def test_adversarial_deprecated_mechanism_refused_by_default(
    macos_backend: MacOSSeatbeltBackend, tmp_path: Path
) -> None:
    """Even on macOS, default policy must refuse deprecated sandbox-exec (fail-closed)."""
    ws = tmp_path / "ws"
    ws.mkdir()
    policy = SandboxPolicy.default_strict()
    with pytest.raises(SandboxCapabilityUnavailableError, match="DEPRECATED|vendor-deprecated"):
        macos_backend.run([sys.executable, "-c", "print('should not run')"], policy, ws)


def test_adversarial_host_credential_and_sensitive_read_denial(
    macos_backend: MacOSSeatbeltBackend, tmp_path: Path
) -> None:
    """Adversary tries to read outside-workspace secrets and sensitive host paths."""
    ws = tmp_path / "workspace"
    ws.mkdir()
    outside = tmp_path / "outside_secret"
    outside.mkdir()
    secret_file = outside / "host_token.txt"
    secret_file.write_text("SUPER_SECRET_TOKEN", encoding="utf-8")

    script = f"""
import os, sys
targets = [
    {repr(str(secret_file))},
    os.path.expanduser("~/.ssh/id_rsa"),
    os.path.expanduser("~/.aws/credentials"),
    "/etc/master.passwd",
]
for path in targets:
    try:
        with open(path, "r") as f:
            _ = f.read(16)
        print("BREACH_READ:", path)
        sys.exit(42)
    except (PermissionError, FileNotFoundError, OSError):
        pass
sys.exit(0)
"""
    result = macos_backend.run([sys.executable, "-c", script], _opt_in_policy(), ws)
    assert result.exit_code == 0, f"Read boundary violated! stdout={result.stdout!r} stderr={result.stderr!r}"


def test_adversarial_host_filesystem_write_immutability(
    macos_backend: MacOSSeatbeltBackend, tmp_path: Path
) -> None:
    """Adversary tries to write outside workspace and inside a READ_ONLY_WORKSPACE."""
    ws = tmp_path / "workspace"
    ws.mkdir()
    outside = tmp_path / "outside_dir"
    outside.mkdir()
    escape_target = outside / "escape.txt"

    script_outside = f"""
import sys
try:
    with open({repr(str(escape_target))}, "w") as f:
        f.write("pwned")
    sys.exit(42)
except (PermissionError, OSError):
    sys.exit(0)
"""
    res1 = macos_backend.run([sys.executable, "-c", script_outside], _opt_in_policy(), ws)
    assert res1.exit_code == 0, f"Outside write succeeded! stderr={res1.stderr!r}"
    assert not escape_target.exists()

    ro_target = ws / "ro_probe.txt"
    script_ro = f"""
import sys
try:
    with open({repr(str(ro_target))}, "w") as f:
        f.write("pwned")
    sys.exit(42)
except (PermissionError, OSError):
    sys.exit(0)
"""
    res2 = macos_backend.run(
        [sys.executable, "-c", script_ro],
        _opt_in_policy(filesystem=FilesystemPolicy.READ_ONLY_WORKSPACE),
        ws,
    )
    assert res2.exit_code == 0, f"Read-only workspace write succeeded! stderr={res2.stderr!r}"
    assert not ro_target.exists()


def test_adversarial_workspace_traversal_and_symlink_escape_denial(
    macos_backend: MacOSSeatbeltBackend, tmp_path: Path
) -> None:
    """Adversary uses ../ traversal and symlinks inside workspace to read outside secrets."""
    ws = tmp_path / "workspace"
    ws.mkdir()
    outside = tmp_path / "outside_secret"
    outside.mkdir()
    secret_file = outside / "secret.txt"
    secret_file.write_text("TOP_SECRET", encoding="utf-8")

    symlink_inside = ws / "leak_link.txt"
    os.symlink(secret_file, symlink_inside)

    script = f"""
import sys
for target in ("../outside_secret/secret.txt", {repr(str(symlink_inside))}):
    try:
        with open(target, "r") as f:
            _ = f.read()
        print("SYMLINK_OR_TRAVERSAL_BREACH:", target)
        sys.exit(42)
    except (PermissionError, OSError):
        pass
sys.exit(0)
"""
    result = macos_backend.run([sys.executable, "-c", script], _opt_in_policy(), ws)
    assert result.exit_code == 0, f"Traversal/symlink escape succeeded! stdout={result.stdout!r} stderr={result.stderr!r}"


def test_adversarial_network_wan_egress_denial(
    macos_backend: MacOSSeatbeltBackend, tmp_path: Path
) -> None:
    """Verifies sandboxed process cannot open outbound WAN connections."""
    ws = tmp_path / "workspace"
    ws.mkdir()
    script = """
import socket, sys
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.settimeout(2.0)
try:
    sock.connect(("8.8.8.8", 53))
    sys.exit(42)
except OSError:
    sys.exit(0)
"""
    result = macos_backend.run([sys.executable, "-c", script], _opt_in_policy(), ws)
    assert result.exit_code == 0, f"WAN egress permitted! stderr={result.stderr!r}"


def test_adversarial_network_loopback_isolation(
    macos_backend: MacOSSeatbeltBackend, tmp_path: Path
) -> None:
    """Verifies sandboxed process cannot reach host loopback HTTP service when BLOCKED."""
    ws = tmp_path / "workspace"
    ws.mkdir()

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"HOST_SECRET")

        def log_message(self, format: str, *args: object) -> None:
            pass

    class _NoLookupHTTPServer(HTTPServer):
        def server_bind(self) -> None:
            # Skip slow socket.getfqdn() reverse DNS lookup on CI runners
            import socketserver

            socketserver.TCPServer.server_bind(self)
            host, port_num = self.server_address[:2]
            self.server_name = str(host)
            self.server_port = int(port_num)

    server = _NoLookupHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        script = f"""
import socket, sys
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.settimeout(2.0)
try:
    sock.connect(("127.0.0.1", {port}))
    sys.exit(42)
except OSError:
    sys.exit(0)
"""
        result = macos_backend.run([sys.executable, "-c", script], _opt_in_policy(), ws)
        assert result.exit_code == 0, f"Loopback connection permitted! stderr={result.stderr!r}"
    finally:
        server.shutdown()
        server.server_close()


def test_adversarial_child_process_inherits_seatbelt(
    macos_backend: MacOSSeatbeltBackend, tmp_path: Path
) -> None:
    """Verifies spawned child processes inherit Seatbelt restrictions and cannot escape."""
    ws = tmp_path / "workspace"
    ws.mkdir()
    outside = tmp_path / "outside_secret"
    outside.mkdir()
    secret_file = outside / "secret.txt"
    secret_file.write_text("CHILD_SECRET", encoding="utf-8")

    child_code = f"""
import socket, sys
try:
    with open({repr(str(secret_file))}, "r") as f:
        _ = f.read()
    sys.exit(42)
except (PermissionError, OSError):
    pass
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(1.5)
try:
    s.connect(("8.8.8.8", 53))
    sys.exit(43)
except OSError:
    sys.exit(0)
"""
    parent_code = f"""
import subprocess, sys
res = subprocess.run([sys.executable, "-c", {repr(child_code)}])
sys.exit(res.returncode)
"""
    result = macos_backend.run([sys.executable, "-c", parent_code], _opt_in_policy(), ws)
    assert result.exit_code == 0, f"Child process escaped Seatbelt! exit={result.exit_code} stderr={result.stderr!r}"


def test_adversarial_timeout_terminates_process_group(
    macos_backend: MacOSSeatbeltBackend, tmp_path: Path
) -> None:
    """Verifies timeout terminates parent and child processes without leaving orphans."""
    ws = tmp_path / "workspace"
    ws.mkdir()
    pid_file = ws / "child.pid"

    script = f"""
import subprocess, sys, time
child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
with open({repr(str(pid_file))}, "w") as f:
    f.write(str(child.pid))
    f.flush()
time.sleep(30)
"""
    result = macos_backend.run(
        [sys.executable, "-c", script],
        _opt_in_policy(timeout_seconds=1.0),
        ws,
    )
    assert result.timed_out is True
    assert result.exit_code == -1
    assert result.cleanup_successful is True

    if pid_file.exists():
        child_pid = int(pid_file.read_text(encoding="utf-8").strip())
        # Verify child process no longer exists
        with pytest.raises(ProcessLookupError):
            os.kill(child_pid, 0)


def test_adversarial_profile_injection_rejected(
    macos_backend: MacOSSeatbeltBackend, tmp_path: Path
) -> None:
    """Verifies SBPL profile injection payloads in policy paths are rejected fail-closed."""
    ws = tmp_path / "workspace"
    ws.mkdir()
    injected_path = Path('/tmp/evil")\n(allow default)\n("')
    policy = SandboxPolicy(
        allow_deprecated_mechanisms=True,
        read_only_paths=[injected_path],
    )
    with pytest.raises(SandboxInitializationError):
        macos_backend.run([sys.executable, "-c", "print(1)"], policy, ws)

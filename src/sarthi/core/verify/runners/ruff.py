from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

from sarthi.core.models import Finding, RunContext, Severity, SkippedCheck
from sarthi.core.sandbox.exceptions import SandboxError
from sarthi.core.sandbox.manager import SandboxManager
from sarthi.core.sandbox.policy import (
    FilesystemPolicy,
    NetworkPolicy,
    ResourceLimits,
    SandboxPolicy,
)
from sarthi.core.verify.runners.base import Runner
from sarthi.core.verify.trust import build_sanitized_subprocess_env

BATCH_SIZE = 100


class RuffRunner(Runner):
    """Executes Ruff linter and static security analysis on Python files."""

    def __init__(
        self,
        sandbox_mgr: SandboxManager | None = None,
        sandbox_policy: SandboxPolicy | None = None,
    ) -> None:
        # Note: sandbox_mgr=None is strictly for standalone/unit-test usage; Verifier always injects SandboxManager.
        self.sandbox_mgr = sandbox_mgr
        self.sandbox_policy = sandbox_policy
        self.skipped: list[SkippedCheck] = []

    @property
    def name(self) -> str:
        return "ruff"

    @property
    def required(self) -> bool:
        return True

    def _find_binary(self, ctx: RunContext) -> str | None:
        # Check project .venv
        if sys.platform == "win32":
            venv_bin = ctx.project_root / ".venv" / "Scripts" / "ruff.exe"
        else:
            venv_bin = ctx.project_root / ".venv" / "bin" / "ruff"

        if venv_bin.is_file():
            return str(venv_bin)
        return shutil.which("ruff")

    def available(self, ctx: RunContext) -> bool:
        return self._find_binary(ctx) is not None

    def run(self, ctx: RunContext, files: list[Path]) -> list[Finding]:
        self.skipped = []
        bin_path = self._find_binary(ctx)
        if not bin_path:
            return []

        py_files = [f for f in files if f.suffix == ".py" and f.is_file()]
        if not py_files:
            return []

        findings: list[Finding] = []

        # Process in batches of BATCH_SIZE to stay well within OS command line limits
        batches = [py_files[i : i + BATCH_SIZE] for i in range(0, len(py_files), BATCH_SIZE)]

        for batch_idx, batch in enumerate(batches, start=1):
            if ctx.deadline and time.perf_counter() >= ctx.deadline:
                self.skipped.append(
                    SkippedCheck(
                        check="ruff",
                        reason=f"Batches {batch_idx}-{len(batches)} skipped: wall-clock budget expired.",
                    )
                )
                break

            file_args = [str(f.relative_to(ctx.project_root)) for f in batch]
            cmd = [bin_path, "check", "--no-cache", "--force-exclude", "--output-format=json", *file_args]

            safe_env = build_sanitized_subprocess_env(ctx.project_root)
            timeout_seconds = 30.0
            if ctx.deadline is not None:
                timeout_seconds = min(timeout_seconds, max(0.1, ctx.deadline - time.perf_counter()))

            try:
                if self.sandbox_mgr is not None:
                    active_policy = self.sandbox_policy or SandboxPolicy(
                        network=NetworkPolicy.BLOCKED,
                        filesystem=FilesystemPolicy.READ_ONLY_WORKSPACE,
                        limits=ResourceLimits(timeout_seconds=timeout_seconds),
                    )
                    sandbox_res = self.sandbox_mgr.run(
                        cmd,
                        ctx.project_root,
                        policy=active_policy,
                        custom_env=safe_env,
                    )
                    if not sandbox_res.cleanup_successful:
                        self.skipped.append(
                            SkippedCheck(
                                check="ruff",
                                reason=f"Batch {batch_idx}/{len(batches)} sandbox cleanup failed.",
                                required=self.required,
                            )
                        )
                    if sandbox_res.timed_out:
                        self.skipped.append(
                            SkippedCheck(
                                check="ruff",
                                reason=f"Batch {batch_idx}/{len(batches)} timed out after {timeout_seconds:.1f}s",
                                required=self.required,
                            )
                        )
                        continue
                    returncode = sandbox_res.exit_code
                    stdout_raw = sandbox_res.stdout
                    stderr_raw = sandbox_res.stderr
                else:
                    res = subprocess.run(
                        cmd,
                        cwd=str(ctx.project_root),
                        env=safe_env,
                        capture_output=True,
                        text=True,
                        timeout=timeout_seconds,
                        shell=False,
                    )
                    returncode = res.returncode
                    stdout_raw = res.stdout
                    stderr_raw = res.stderr

                # Ruff exit codes: 0 = clean, 1 = rule violations found, >1 = error
                if returncode not in (0, 1):
                    err_msg = stderr_raw.strip() or f"exited with code {returncode}"
                    self.skipped.append(
                        SkippedCheck(
                            check="ruff",
                            reason=f"Batch {batch_idx}/{len(batches)} failed: {err_msg[:200]}",
                        )
                    )
                    continue

                stdout = stdout_raw.strip()
                if not stdout:
                    continue

                try:
                    data = json.loads(stdout)
                except json.JSONDecodeError as jde:
                    self.skipped.append(
                        SkippedCheck(
                            check="ruff",
                            reason=f"Batch {batch_idx}/{len(batches)} output parsing failed: {jde}",
                        )
                    )
                    continue

                if not isinstance(data, list):
                    continue

                for item in data:
                    code = item.get("code", "")
                    msg = item.get("message", "")
                    filename = item.get("filename", "")
                    location = item.get("location", {})
                    line = location.get("row", 1)

                    # Determine severity: Security (S rules) and critical syntax/undefined (E9, F821) are High
                    severity = Severity.MEDIUM
                    if code.startswith("S") or code.startswith("E9") or code in {"F821", "F822", "F823"}:
                        severity = Severity.HIGH

                    try:
                        rel_file = str(Path(filename).relative_to(ctx.project_root)).replace("\\", "/")
                    except ValueError:
                        rel_file = filename.replace("\\", "/")

                    findings.append(
                        Finding(
                            rule_id=f"RUFF-{code}",
                            severity=severity,
                            file=rel_file,
                            line=line,
                            message=f"{code}: {msg}",
                            recommendation=f"Address Ruff finding {code} according to Python standards.",
                            verifier=self.name,
                            fix_hint=f"Run 'ruff check --fix {rel_file}' or inspect code at line {line}.",
                        )
                    )

            except SandboxError as e:
                self.skipped.append(
                    SkippedCheck(
                        check="ruff",
                        reason=f"Batch {batch_idx}/{len(batches)} sandbox isolation error: {e}",
                        required=self.required,
                    )
                )
                break
            except subprocess.TimeoutExpired:
                self.skipped.append(
                    SkippedCheck(
                        check="ruff",
                        reason=f"Batch {batch_idx}/{len(batches)} timed out after 30s",
                    )
                )
            except Exception as e:
                self.skipped.append(
                    SkippedCheck(
                        check="ruff",
                        reason=f"Batch {batch_idx}/{len(batches)} execution error: {e}",
                    )
                )

        return findings

from __future__ import annotations

import json
import os
import shutil
import subprocess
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


class ESLintRunner(Runner):
    """Executes ESLint on JavaScript and TypeScript source files."""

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
        return "eslint"

    @property
    def required(self) -> bool:
        return True

    def _find_binary(self, ctx: RunContext) -> list[str] | None:
        local_bin = ctx.project_root / "node_modules" / ".bin" / ("eslint.cmd" if os.name == "nt" else "eslint")
        if local_bin.is_file():
            # Use relative path when running inside a staged sandbox copy
            return [str(local_bin.relative_to(ctx.project_root))] if self.sandbox_mgr is not None else [str(local_bin)]
        if shutil.which("eslint"):
            return ["eslint"]
        if shutil.which("npx"):
            return ["npx", "eslint"]
        return None

    def available(self, ctx: RunContext) -> bool:
        has_js_ts = any(ext in ctx.active_layers for ext in ["react", "react-native", "node-express"])
        return has_js_ts and (self._find_binary(ctx) is not None)

    def run(self, ctx: RunContext, files: list[Path]) -> list[Finding]:
        self.skipped = []
        cmd_prefix = self._find_binary(ctx)
        if not cmd_prefix:
            return []

        js_ts_files = [f for f in files if f.suffix in {".js", ".jsx", ".ts", ".tsx"} and f.is_file()]
        if not js_ts_files:
            return []

        timeout_seconds = 45.0
        if ctx.deadline is not None:
            remaining = ctx.deadline - time.perf_counter()
            if remaining <= 0:
                self.skipped.append(
                    SkippedCheck(
                        check=self.name,
                        reason="Skipped: wall-clock budget expired before ESLint execution.",
                        required=self.required,
                    )
                )
                return []
            timeout_seconds = min(timeout_seconds, remaining)

        findings: list[Finding] = []
        file_args = [str(f.relative_to(ctx.project_root)) for f in js_ts_files]
        cmd = [*cmd_prefix, "--format=json", *file_args]
        safe_env = build_sanitized_subprocess_env(ctx.project_root)

        try:
            if self.sandbox_mgr is not None:
                active_policy = self.sandbox_policy or SandboxPolicy(
                    network=NetworkPolicy.BLOCKED,
                    filesystem=FilesystemPolicy.STAGED_ISOLATED,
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
                            check=self.name,
                            reason="Sandbox cleanup did not complete cleanly after ESLint execution.",
                            required=self.required,
                        )
                    )
                if sandbox_res.timed_out:
                    self.skipped.append(
                        SkippedCheck(
                            check=self.name,
                            reason=f"ESLint execution timed out after {timeout_seconds:.1f}s.",
                            required=self.required,
                        )
                    )
                    return []
                stdout = sandbox_res.stdout.strip()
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
                stdout = res.stdout.strip()

            if not stdout:
                return []

            data = json.loads(stdout)
            for file_result in data:
                file_path = file_result.get("filePath", "")
                try:
                    rel_path = str(Path(file_path).relative_to(ctx.project_root)).replace("\\", "/")
                except ValueError:
                    rel_path = file_path.replace("\\", "/")

                for msg in file_result.get("messages", []):
                    rule_id = msg.get("ruleId") or "ESLINT-SYNTAX"
                    sev_num = msg.get("severity", 1)  # 1 = warning, 2 = error
                    severity = Severity.HIGH if sev_num == 2 else Severity.MEDIUM

                    findings.append(
                        Finding(
                            rule_id=f"ESLINT-{rule_id}",
                            severity=severity,
                            file=rel_path,
                            line=msg.get("line", 1),
                            message=msg.get("message", ""),
                            recommendation="Fix ESLint issue according to project style guide.",
                            verifier=self.name,
                            fix_hint=f"Run eslint --fix on {rel_path} or address rule {rule_id}.",
                        )
                    )
        except SandboxError as e:
            self.skipped.append(
                SkippedCheck(
                    check=self.name,
                    reason=f"Sandbox isolation error: {e}",
                    required=self.required,
                )
            )
            return []
        except subprocess.TimeoutExpired:
            self.skipped.append(
                SkippedCheck(
                    check=self.name,
                    reason=f"ESLint execution timed out after {timeout_seconds:.1f}s.",
                    required=self.required,
                )
            )
            return []
        except Exception as e:
            self.skipped.append(
                SkippedCheck(
                    check=self.name,
                    reason=f"ESLint execution error: {e}",
                    required=self.required,
                )
            )
            return []

        return findings

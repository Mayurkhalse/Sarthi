from __future__ import annotations

import json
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


class SemgrepRunner(Runner):
    """Executes Semgrep against Sarthi custom rules and community packs."""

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
        return "semgrep"

    @property
    def required(self) -> bool:
        return False

    def available(self, ctx: RunContext) -> bool:
        return shutil.which("semgrep") is not None

    def _get_rule_configs(self, ctx: RunContext) -> list[Path]:
        standards_dir = Path(__file__).resolve().parent.parent.parent.parent.parent / "standards"
        configs: list[Path] = []
        verifiers_dir = standards_dir / "verifiers" / "semgrep"
        if verifiers_dir.is_dir():
            configs.extend(verifiers_dir.glob("*.yaml"))
            configs.extend(verifiers_dir.glob("*.yml"))
        return configs

    def _build_policy(self, rule_dirs: list[Path], timeout_seconds: float) -> SandboxPolicy:
        if self.sandbox_policy is not None:
            merged_ro = list(self.sandbox_policy.read_only_paths)
            for d in rule_dirs:
                if d not in merged_ro:
                    merged_ro.append(d)
            return SandboxPolicy(
                network=self.sandbox_policy.network,
                filesystem=self.sandbox_policy.filesystem,
                limits=self.sandbox_policy.limits,
                allow_deprecated_mechanisms=self.sandbox_policy.allow_deprecated_mechanisms,
                extra_env=self.sandbox_policy.extra_env,
                writable_paths=self.sandbox_policy.writable_paths,
                read_only_paths=merged_ro,
            )

        return SandboxPolicy(
            network=NetworkPolicy.BLOCKED,
            filesystem=FilesystemPolicy.READ_ONLY_WORKSPACE,
            limits=ResourceLimits(timeout_seconds=timeout_seconds),
            read_only_paths=rule_dirs,
        )

    def run(self, ctx: RunContext, files: list[Path]) -> list[Finding]:
        self.skipped = []
        if not self.available(ctx):
            return []

        rule_configs = self._get_rule_configs(ctx)
        if not rule_configs:
            return []

        target_files = [f for f in files if f.is_file()]
        if not target_files:
            return []

        rule_dirs = sorted({c.resolve().parent for c in rule_configs})
        findings: list[Finding] = []
        safe_env = build_sanitized_subprocess_env(ctx.project_root)

        for config_path in rule_configs:
            timeout_seconds = 45.0
            if ctx.deadline is not None:
                remaining = ctx.deadline - time.perf_counter()
                if remaining <= 0:
                    self.skipped.append(
                        SkippedCheck(
                            check=self.name,
                            reason="Skipped: wall-clock budget expired before Semgrep execution.",
                            required=self.required,
                        )
                    )
                    break
                timeout_seconds = min(timeout_seconds, remaining)

            cmd = [
                "semgrep",
                f"--config={config_path}",
                "--json",
                "--quiet",
                *[str(f.relative_to(ctx.project_root)) for f in target_files],
            ]
            try:
                if self.sandbox_mgr is not None:
                    active_policy = self._build_policy(rule_dirs, timeout_seconds)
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
                                reason="Sandbox cleanup did not complete cleanly after Semgrep execution.",
                                required=self.required,
                            )
                        )
                    if sandbox_res.timed_out:
                        self.skipped.append(
                            SkippedCheck(
                                check=self.name,
                                reason=f"Semgrep execution timed out after {timeout_seconds:.1f}s.",
                                required=self.required,
                            )
                        )
                        continue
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
                    continue

                data = json.loads(stdout)
                results = data.get("results", [])
                for item in results:
                    check_id = item.get("check_id", "SEMGREP")
                    msg = item.get("extra", {}).get("message", "")
                    raw_sev = item.get("extra", {}).get("severity", "WARNING").upper()
                    sev_map = {
                        "ERROR": Severity.HIGH,
                        "WARNING": Severity.MEDIUM,
                        "INFO": Severity.LOW,
                    }
                    severity = sev_map.get(raw_sev, Severity.MEDIUM)
                    path = item.get("path", "")
                    line = item.get("start", {}).get("line", 1)

                    findings.append(
                        Finding(
                            rule_id=check_id,
                            severity=severity,
                            file=path.replace("\\", "/"),
                            line=line,
                            message=msg,
                            recommendation="Refactor the code according to the architecture and security rules.",
                            verifier=self.name,
                            fix_hint=f"Check rule definition for {check_id}.",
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
            except subprocess.TimeoutExpired:
                self.skipped.append(
                    SkippedCheck(
                        check=self.name,
                        reason=f"Semgrep execution timed out after {timeout_seconds:.1f}s.",
                        required=self.required,
                    )
                )
            except Exception as e:
                self.skipped.append(
                    SkippedCheck(
                        check=self.name,
                        reason=f"Semgrep execution error: {e}",
                        required=self.required,
                    )
                )

        return findings

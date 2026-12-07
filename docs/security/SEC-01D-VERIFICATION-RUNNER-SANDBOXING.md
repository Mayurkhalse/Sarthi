# SEC-01D: Sandbox Enforcement in Verification Runners — Implementation Plan

**Status:** PROPOSED IMPLEMENTATION PLAN (NOT YET IMPLEMENTED)  
**Target Milestone:** SEC-01D (Integration of `SandboxManager` into Sarthi Verification Pipeline)  
**Prerequisite:** SEC-01C (OS-Level Subprocess Sandbox Backends — Complete & CI-Verified)

---

## 1. Current Gap Analysis

While SEC-01C delivered and CI-verified OS-level sandbox backends for Linux (`LinuxBubblewrapBackend`), Windows (`WindowsAppContainerBackend`), and macOS (`MacOSSeatbeltBackend`, `DEPRECATED`), **Sarthi's verification pipeline does not yet enforce sandboxing by default**:

| Component | Current State | Security Gap |
|---|---|---|
| [`Verifier`](file:///c:/Users/Mayur/Desktop/Projects/ForgeCore/src/sarthi/core/verify/verifier.py) | Accepts `trust_mgr`, constructs `TestRunner(self.trust_mgr)` with `sandbox_mgr=None`, and constructs `RuffRunner()`, `SemgrepRunner()`, `ESLintRunner()` without `SandboxManager`. | Untrusted repository commands execute directly under the developer's host security context. |
| [`TestRunner`](file:///c:/Users/Mayur/Desktop/Projects/ForgeCore/src/sarthi/core/verify/runners/tests.py) | Accepts optional `sandbox_mgr: SandboxManager \| None = None` and routes `run()` through `sandbox_mgr.run()` when provided; falls back to `subprocess.run()` when `sandbox_mgr is None`. | `Verifier` never passes a `SandboxManager` instance, so `TestRunner` runs unsandboxed in production `verify()` calls. |
| [`ESLintRunner`](file:///c:/Users/Mayur/Desktop/Projects/ForgeCore/src/sarthi/core/verify/runners/eslint.py) | No `sandbox_mgr` parameter; calls `subprocess.run(..., timeout=45)` directly and swallows exceptions (`except Exception: pass`). | `eslint.config.js` executes arbitrary JavaScript on the host; errors are silently ignored. |
| [`SemgrepRunner`](file:///c:/Users/Mayur/Desktop/Projects/ForgeCore/src/sarthi/core/verify/runners/semgrep.py) | No `sandbox_mgr` parameter; calls `subprocess.run(..., timeout=45)` directly and swallows exceptions (`except Exception: pass`). | Runs unsandboxed and silently ignores execution/sandbox failures. |
| [`RuffRunner`](file:///c:/Users/Mayur/Desktop/Projects/ForgeCore/src/sarthi/core/verify/runners/ruff.py) | No `sandbox_mgr` parameter; runs batched `subprocess.run(..., timeout=30)` with `SkippedCheck` reporting. | Runs unsandboxed against untrusted repository files. |

---

## 2. Target Architecture & Design

### 2.1 `SandboxManager` Dependency Injection
- Update `Verifier.__init__`:
  ```python
  def __init__(
      self,
      root: Path | str,
      trust_mgr: CommandTrustManager | None = None,
      fail_on_override: Severity | str | None = None,
      sandbox_mgr: SandboxManager | None = None,
      sandbox_policy: SandboxPolicy | None = None,
  ) -> None:
  ```
- When `sandbox_mgr` is `None`, `Verifier` instantiates `SandboxManager()` by default (fail-closed) unless an explicit policy or test double is injected.
- Inject `sandbox_mgr` into `TestRunner`, `ESLintRunner`, `SemgrepRunner`, and `RuffRunner` inside `Verifier.verify()`.
- Keep `ChecklistRunner`, `SecretsRunner`, and `SterileGitExecutor` Tier 1 metadata queries (`rev-parse`, `diff --name-only`, `status --porcelain`) outside `SandboxManager` (already in-process or Tier 1 sterile).

### 2.2 Runner-Specific Policy Contracts
| Runner | Code Execution Risk | `FilesystemPolicy` | `NetworkPolicy` | Notes |
|---|---|---|---|---|
| `TestRunner` | **CRITICAL** (arbitrary test code, `conftest.py`, lifecycle hooks) | `STAGED_ISOLATED` | `BLOCKED` | Default `SandboxPolicy.default_strict()`. |
| `ESLintRunner` | **HIGH** (`eslint.config.js` executes JS) | `STAGED_ISOLATED` | `BLOCKED` | Needs `node` / `eslint` binary read-only access when outside workspace. |
| `SemgrepRunner` | **MEDIUM** (rule engine + YAML configs) | `READ_ONLY_WORKSPACE` | `BLOCKED` | Must mount `standards/verifiers/semgrep` via `policy.read_only_paths`. |
| `RuffRunner` | **LOW** (native Rust binary) | `READ_ONLY_WORKSPACE` | `BLOCKED` | Preserves `BATCH_SIZE = 100` batching and `ctx.deadline` checks. |

### 2.3 Runner Execution Lifecycle & Fail-Closed Enforcement
- **No Silent Fallback:** When `sandbox_mgr` is configured (the default in `Verifier`), runners **must never** fall back to `subprocess.run()` if `SandboxCapabilityUnavailableError`, `SandboxInitializationError`, `SandboxExecutionError`, or `SandboxCleanupError` is raised.
- **Explicit Reporting:**
  - Replace `except Exception: pass` in `ESLintRunner` and `SemgrepRunner` with structured `Finding` / `SkippedCheck(required=runner.required)` reporting on `SandboxError` or timeout.
  - On `SandboxCapabilityUnavailableError` (e.g., macOS without explicit `allow_deprecated_mechanisms=True`, or Linux without `bwrap`/cgroup delegation), mark the required check as `SkippedCheck(..., required=True)` so `VerifyReport.status` resolves to `"incomplete"` (fail-closed) rather than `"passed"`.

### 2.4 Timeout & Process Cleanup
- Map each runner's timeout (`TestRunner`: 60s, `ESLintRunner`: 45s, `SemgrepRunner`: 45s, `RuffRunner`: 30s, bounded by remaining `ctx.deadline`) into `ResourceLimits(timeout_seconds=...)` passed to `SandboxManager.run()`.
- Rely on `SandboxManager._execute_sandboxed()` `finally` block and backend process-tree teardown (`cgroup.kill` on Linux, `KILL_ON_JOB_CLOSE` on Windows, `killpg` `SIGTERM`→`SIGKILL` on macOS) to guarantee zero orphaned processes.

### 2.5 Trust & Approval Preservation
- `CommandTrustManager` (`check_trust()`, `parse_and_validate_command()`, `sarthi approve`) remains the **first** gate before `SandboxManager` is invoked:
  - Unapproved custom or default test commands are still rejected with `SkippedCheck` before any staging or sandbox initialization occurs.
  - `build_sanitized_subprocess_env()` continues to strip host secrets in `SandboxManager.run()`.

### 2.6 Cross-Platform Behavior
- **Linux (`ubuntu-latest` / dev):** Uses `LinuxBubblewrapBackend` with `STAGED_ISOLATED` / `READ_ONLY_WORKSPACE` and cgroup v2 limits.
- **Windows (`windows-latest` / dev):** Uses `WindowsAppContainerBackend` + Job Objects.
- **macOS (`darwin`):** Fails closed by default (`allow_deprecated_mechanisms=False`) unless the user/config explicitly opts in (`allow_deprecated_mechanisms=True` with `max_processes=0, max_memory_bytes=0` because Seatbelt reports those `UNSUPPORTED`). Never silently runs unsandboxed.

### 2.7 Backward Compatibility
- Direct callers of `TestRunner()`, `ESLintRunner()`, `SemgrepRunner()`, or `RuffRunner()` with `sandbox_mgr=None` remain signature-compatible for isolated unit tests, while `Verifier` defaults to `SandboxManager()` for production verification.
- Provide an explicit, auditable opt-out flag only if required for legacy non-sandboxed CI environments, never enabled silently.

---

## 3. Verification & Rollout Plan

1. **Unit Tests:**
   - Mocked `SandboxManager` injection tests for `Verifier`, `TestRunner`, `ESLintRunner`, `SemgrepRunner`, and `RuffRunner`.
   - Fail-closed tests verifying `SandboxCapabilityUnavailableError` produces `VerifyReport.status == "incomplete"` (never `"passed"` or unsandboxed fallback).
   - Trust-gate ordering tests verifying `CommandTrustManager` blocks unapproved commands before `SandboxManager.run()` is called.
2. **Integration & Adversarial Tests:**
   - End-to-end `Verifier.verify()` tests with a malicious `conftest.py` / `eslint.config.js` attempting host file read (`~/.ssh`) and outbound socket connection inside the sandbox.
3. **CI Verification:**
   - Run the runner integration suite across Linux, Windows, and macOS in GitHub Actions alongside existing unit and kernel penetration suites.

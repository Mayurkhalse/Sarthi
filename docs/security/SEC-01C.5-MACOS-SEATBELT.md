# SEC-01C.5: macOS Seatbelt Subprocess Sandbox Architecture (`sandbox-exec`)

**Status:** COMPLETE — VERIFIED ON `macos-latest` CI (DEPRECATED MECHANISM)  
**Document Version:** 1.0.0  
**Target Milestone:** SEC-01C.5 (macOS Seatbelt Backend & Deprecated-Mechanism Guardrails)  
**Implementation Modules:**
- Core Backend: [`src/sarthi/core/sandbox/backends/macos.py`](file:///c:/Users/Mayur/Desktop/Projects/ForgeCore/src/sarthi/core/sandbox/backends/macos.py)
- Unit Test Suite: [`tests/unit/test_macos_sandbox.py`](file:///c:/Users/Mayur/Desktop/Projects/ForgeCore/tests/unit/test_macos_sandbox.py)
- Adversarial Penetration Suite: [`tests/e2e/test_macos_sandbox_kernel_penetration.py`](file:///c:/Users/Mayur/Desktop/Projects/ForgeCore/tests/e2e/test_macos_sandbox_kernel_penetration.py)
- CI Workflow: [`.github/workflows/security-sandbox.yml`](file:///c:/Users/Mayur/Desktop/Projects/ForgeCore/.github/workflows/security-sandbox.yml)

---

## 1. Executive Summary & Vendor Deprecation Status

Apple officially deprecated `sandbox-exec` (`man sandbox-exec`), and the Seatbelt Profile Language (SBPL) is proprietary, undocumented, and subject to change across macOS releases. Apple's modern replacement (App Sandbox) requires signed `.app` bundles and entitlements and cannot wrap arbitrary developer CLI subprocesses such as `pytest`, `eslint`, or `python3`.

Accordingly, `MacOSSeatbeltBackend` enforces strict architectural guardrails:
1. **Permanent `MechanismMaturity.DEPRECATED`:** The backend always reports `MechanismMaturity.DEPRECATED` and can **never** receive `is_production_certified == True`.
2. **Fail-Closed by Default:** Execution and initialization are refused with `SandboxCapabilityUnavailableError` unless `policy.allow_deprecated_mechanisms=True` is explicitly set.
3. **Never Silently Unsandboxed:** There is no silent fallback to host execution if `sandbox-exec` is missing, non-Darwin, or unpermitted.
4. **Honest Capability Reporting:** `process_count_enforcement` and `resource_enforcement` are explicitly reported as `CapabilityStatus.UNSUPPORTED`, because Seatbelt does not enforce aggregate process counts (`pids.max` / `ActiveProcessLimit`) or aggregate memory caps (`memory.max` / `JobMemoryLimit`).

---

## 2. SBPL Profile Generation

`MacOSSeatbeltBackend.generate_sbpl_profile()` deterministically translates `SandboxPolicy` into an SBPL `(version 1)` profile:

- **Default-Deny Baseline:** Starts with `(deny default)`.
- **Process & Runtime Primitives:** Permits `(allow process-fork)`, `(allow process-exec)`, `(allow signal (target same-sandbox))`, `(allow sysctl-read)`, and `(allow file-read-metadata)` (stat/lstat traversal without file content or directory listing access).
- **Minimal System Runtime Reads:** Grants read-only and `file-map-executable` `(subpath ...)` access to macOS system libraries (`/System`, `/usr/lib`, `/usr/share`, `/usr/bin`, `/bin`, `/sbin`, `/usr/sbin`, `/private/var/db/dyld`, `/private/var/db/timezone`, `/Library/Frameworks`, `/opt/homebrew`, `/usr/local`), imports `(import "system.sb")` for `libSystem`/`dyld`/`CoreFoundation` initialization, safe device nodes (`/dev/null`, `/dev/urandom`, `/dev/random`, `/dev/zero`, `/dev/dtracehelper`), and the active Python prefix (`sys.prefix`, `sys.base_prefix`, excluding `HOME` and `/`).
- **Workspace Confinement:**
  - `STAGED_ISOLATED` / `READ_WRITE_WORKSPACE`: `(allow file-read* file-write* (subpath "<resolved_workspace>"))`
  - `READ_ONLY_WORKSPACE`: `(allow file-read* (subpath "<resolved_workspace>"))`
  - Explicit `policy.read_only_paths` and `policy.writable_paths` are resolved and sorted deterministically.
- **Sensitive Host Path Denials (Defense-in-Depth):** Explicitly denies `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.docker`, `/etc/master.passwd`, `/private/etc/master.passwd`, and `/Library/Keychains` unless inside the explicitly approved workspace.
- **Network Policy Translation:**
  - `NetworkPolicy.BLOCKED`: `(deny network*)`
  - `NetworkPolicy.LOOPBACK_ONLY`: `(deny network*)` plus `localhost:*` outbound, inbound, and bind rules.
  - `NetworkPolicy.ALLOW_ALL`: `(allow network*)`
- **Injection Resistance:** `_escape_sbpl_string()` rejects null bytes and ASCII control characters (`< 0x20`, `0x7F`, including `\r` and `\n`) and escapes `\` and `"`. `_validate_and_resolve_path()` requires absolute paths and canonicalizes symlinks (`/var` -> `/private/var`, `/tmp` -> `/private/tmp`).

---

## 3. Execution Lifecycle & Process Cleanup

1. **Opt-In & Platform Validation:** `initialize()` and `run()` verify `sys.platform == "darwin"`, `policy.allow_deprecated_mechanisms is True`, `sandbox-exec` availability, positive `timeout_seconds`, and an existing directory `workspace_root`.
2. **Controlled Temp Profile:** The generated SBPL profile is written to a `0600`-permission temporary `.sb` file tracked in `self._temp_profile_paths`.
3. **Safe Subprocess Array:** Executed via `[sandbox_exec_path, "-f", str(profile_path), *command]` with `start_new_session=True`, `close_fds=True`, `stdin=subprocess.DEVNULL`, and a sanitized environment (`HOME` and `TMPDIR` scoped to `workspace_root`).
4. **Process-Group Termination:** On `subprocess.TimeoutExpired`, `_terminate_process_group()` sends `SIGTERM` to the process group (`os.killpg`), waits briefly, and escalates to `SIGKILL` with bounded pipe cleanup to prevent orphaned descendants.
5. **Deterministic Cleanup:** `finally` unlinks the temporary `.sb` file and updates `cleanup_successful` (raising `SandboxCleanupError` if cleanup fails without a prior execution error). `cleanup()` is idempotent.

---

## 4. Threat Model & Limitations

| Threat / Attack Class | Seatbelt Enforcement | Status / Limitation |
|---|---|---|
| Host credential & sensitive read (`~/.ssh`, `~/.aws`, outside files) | `(deny default)` + explicit `(deny file-read* ...)` | Enforced by macOS kernel `sandbox_check` |
| Unauthorized host filesystem write & `READ_ONLY_WORKSPACE` | `(deny default)` + omission of `file-write*` | Enforced by macOS kernel |
| Symlink & `../` workspace traversal | Kernel evaluates resolved vnode paths | Enforced by macOS kernel |
| Outbound WAN & loopback network egress (`BLOCKED`) | `(deny network*)` | Enforced by macOS kernel |
| Child process escape (`fork`/`exec`) | Seatbelt profile inherited across `fork`/`exec` | Enforced by macOS kernel |
| Fork bomb / aggregate process count (`max_processes`) | **Not supported by Seatbelt** | Reported `UNSUPPORTED`; `SandboxManager` fails closed if `max_processes > 0` |
| Aggregate memory cap (`max_memory_bytes`) | **Not supported by Seatbelt** | Reported `UNSUPPORTED`; `SandboxManager` fails closed if `max_memory_bytes > 0` |
| Vendor deprecation / future macOS breakage | `sandbox-exec` deprecated by Apple | Marked `MechanismMaturity.DEPRECATED`; never `PRODUCTION_CERTIFIED` |

---

## 5. Test Coverage & Verification Evidence

- **Unit Tests ([`tests/unit/test_macos_sandbox.py`](file:///c:/Users/Mayur/Desktop/Projects/ForgeCore/tests/unit/test_macos_sandbox.py)):** 22 unit tests covering initialization, `MechanismMaturity.DEPRECATED`, default rejection, explicit opt-in, SBPL determinism, filesystem/network translation, path validation, escaping/injection resistance, safe argument arrays, timeout/process-group termination, temp cleanup, and error propagation. Verified locally (22 passed) and in GitHub Actions `macos-latest` CI.
- **Kernel Penetration Suite ([`tests/e2e/test_macos_sandbox_kernel_penetration.py`](file:///c:/Users/Mayur/Desktop/Projects/ForgeCore/tests/e2e/test_macos_sandbox_kernel_penetration.py)):** 9 live adversarial tests marked `@pytest.mark.security_ci_only`, executed directly against Darwin `sandbox-exec` on `macos-latest` in CI (skipped on non-Darwin hosts).
- **CI Integration ([`.github/workflows/security-sandbox.yml`](file:///c:/Users/Mayur/Desktop/Projects/ForgeCore/.github/workflows/security-sandbox.yml)):** Verified passing on GitHub Actions:
  - **Workflow Run URL:** `https://github.com/Mayurkhalse/Sarthi/actions/runs/47863890133`
  - **Run ID:** `47863890133`
  - **Commit SHA:** `4648ba6c36ef7f1e996827d660167d9ea4c40173`
  - **Job (`macos-seatbelt-penetration`):** `completed` / `success` (all unit and adversarial penetration tests passed on `macos-latest`; `macos-seatbelt-penetration-report` artifact uploaded).
  - **Preserved Limitations:** `mechanism_maturity` remains `DEPRECATED`, `allow_deprecated_mechanisms=True` remains mandatory, `process_count_enforcement` and `resource_enforcement` remain `UNSUPPORTED`, and `is_production_certified` remains `False`.

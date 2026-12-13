# Debugging Stealth Benchmarks & 24-Tool AI Control Suite

This document records the empirical debugging stealth benchmarks (using **Al-Khaser v0.82** `--check DEBUG --check ANALYSIS_TOOLS --check INJECTION` and **`anti-debug-audit.exe`**) on the long-term Windows 10 IoT Enterprise LTSC 2021 x64 VM (`Win10-LTSC-QEMU-Baseline`), the layered ScyllaHide + neutral process-name mitigations applied, and the upgraded **24-tool MCP AI Control & Customization Suite (`ai-control/`)**.

> **Scope note:** Scores below reflect open-source heuristic benchmarks (`al-khaser.exe`, `anti-debug-audit.exe`, `vm-audit.exe`). They are **not** empirical runs against commercial VMProtect/Themida targets, and user-mode ScyllaHide hooks can still be detected by custom direct-syscall probes, timing deltas, or kernel-level anti-debug checks.

---

## 1. Live Al-Khaser & `anti-debug-audit.exe` Debugging Benchmark Progression

### Summary Table

| Configuration | `anti-debug-audit.exe` (13 checks) | Al-Khaser `DEBUG` (39 checks) | Al-Khaser `INJECTION` (9 checks) | Al-Khaser `ANALYSIS_TOOLS` (48 checks) | Combined Al-Khaser (96 checks) | Key Outcome |
|---|---|---|---|---|---|---|
| **Baseline A: Idle (`stealth-mode on`, SSH context)** | `0 / 13` detected (`CLEAN`) | `36 / 39` (`92.3%`, 3 `[BAD]`: `IsParentExplorerExe`, `SeDebugPrivilege`, `ProcessJob`) | `9 / 9` (`100%`) | `48 / 48` (`100%`) | `93 / 96` (`96.88%`) | Clean idle baseline |
| **Baseline B: Stock Unhidden `cdb.exe -g -G`** | **`10 / 13` detected** (`DBG-01`..`08`, `DBG-11`, `DBG-13`) | **Terminated early (`0xC000008E`)** | — | `48 / 48` (no `windbg`/`x64dbg` process) | Unusable / crashes | `ThreadHideFromDebugger` + `RaiseException(0xC000008E)` in `UnhandledExcepFilterTest` kills debuggee |
| **Baseline C1: Background `x64dbg.exe` (no ScyllaHide)** | — | — | — | `47 / 48` (`x64dbg.exe [BAD]`) | — | Process-name blacklist triggers even when unattached |
| **Baseline C2: Background `labdbg64.exe` / CLI + 64-bit tools** | — | — | — | **`48 / 48` (`100%`)** | — | `labdbg64.exe`, `cdb.exe`, `procexp64.exe`, `tcpview64.exe`, `PE-bear.exe` avoid all 48 static process names |
| **Round 2: `headless.exe` + ScyllaHide `StealthVM_AntiDebug` (`DLLNormal=1`)** | — | `36 / 39` (with `NtYieldExecutionHook=1`) | **`9 / 9` (`100%`)** | **`48 / 48` (`100%`)** | **`93 / 96` (`96.88%`)** | Fixes crash, PEB, DebugPort/Object/Flags, Parent=`explorer.exe`, `SeDebugPrivilege`, handles, exceptions; even hides background `x64dbg.exe` -> `0` |
| **Round 3A: `StealthVM_AntiDebug_StealthDLL` (`DLLStealth=1, DLLUnload=1`)** | — | `36 / 39` | **`9 / 9` (`100%`)** | **`48 / 48` (`100%`)** | **`93 / 96` (`96.88%`)** | Parity with `DLLNormal=1`; retained as alternate profile |
| **Round 3B (Final): `StealthVM_AntiDebug` with `NtYieldExecutionHook=0`** | — | **`37 / 39` (`94.87%`)** | **`9 / 9` (`100%`)** | **`48 / 48` (`100%`)** | **`94 / 96` (`97.92%`)** | **+1** fix (`NtYieldExecution` now `-> 0`); only `ThreadHideFromDebugger` anti-hook test & Win32 `ProcessJob` remain |

---

## 2. Why ScyllaHide Alone Is Not Always Enough (& What Was Fixed)

1. **`NtYieldExecutionHook=1` Backfire (`NtYieldExecution.cpp`):**
   Al-Khaser's `NtYieldExecutionAPI()` expects `NtYieldExecution()` to return `STATUS_NO_YIELD_PERFORMED` (`0x40000024`). Because ScyllaHide's hook returns `STATUS_SUCCESS`, enabling `NtYieldExecutionHook=1` actually **caused** a `[BAD]` detection inside an uncrowded VM. Disabling `NtYieldExecutionHook=0` inside `[StealthVM_AntiDebug]` immediately flipped the check back to **`-> 0` (`[GOOD]`)**.
2. **`AutostartServer=1` Port Exposure & Unconfigured Default Profile:**
   Before tuning, `scylla_hide.ini` defaulted to `CurrentProfile=VMProtect x86/x64`, which had `NtQuerySystemInformationHook=0`, `NtUser*Hook=0`, `RemoveDebugPrivileges=0`, `NtSetContextThreadHook=0`, and `AutostartServer=1` listening on TCP port `1337`. Switching `CurrentProfile=StealthVM_AntiDebug` eliminated port `1337` and enabled full process, window, handle, token (`SeDebugPrivilege`), and parent-process (`explorer.exe`) concealment.
3. **Process-Name Blacklists Against Standalone / Non-Debugged Binaries:**
   Al-Khaser's `AntiAnalysis\process.cpp` scans 48 exact `.exe` filenames (`x64dbg.exe`, `x32dbg.exe`, `windbg.exe`, `procmon.exe`, `procexp.exe`, `tcpview.exe`, `autoruns.exe`, `DetectItEasy.exe`, etc.). Even when ScyllaHide injects into a debugged sample and masks `x64dbg.exe` via `NtQuerySystemInformationHook=1`, a *second* sample running unattached sees `x64dbg.exe` if named `x64dbg.exe`. Mitigations in place inside the VM:
   - Neutral-named x64dbg binary: `C:\Users\Alex\Tools\x64dbg-2026.05.27\release\x64\labdbg64.exe` (`x64dbg (Stealth Name).lnk` in `Desktop\RE Tools\`), verified at `48/48 [GOOD]`.
   - Default 64-bit / CLI Sysinternals & DIE binaries (`cdb.exe`, `diec.exe`, `floss.exe`, `Procmon64.exe`, `procexp64.exe`, `tcpview64.exe`, `Autoruns64.exe`, `PE-bear.exe`), verified at `48/48 [GOOD]`.
4. **Honest Architectural Ceilings Remaining Inside ScyllaHide (2/96 in Al-Khaser):**
   - `NtSetInformationThread with ThreadHideFromDebugger`: Al-Khaser v0.82 deliberately sends bogus handle `0xFFFF`, invalid size `12345`, and unaligned `NtQueryInformationThread` buffers specifically to detect user-mode `ntdll` hooks. Even though ScyllaHide is flagged by this meta-check, its hook **is still essential** because without it, calling `ThreadHideFromDebugger` causes the very next exception (`UnhandledExcepFilterTest` `0xC000008E`) to kill the debuggee at the kernel boundary.
   - `Checking if process is in a job`: OpenSSH/automated launches inherit a Win32 Job Object (`-> 1`); interactive launches from Windows Explorer inside Session 1 do not.
   - **Direct syscalls & kernel anti-debug:** Custom malware performing direct `syscall` instructions (bypassing `ntdll.dll` inline hooks), custom hypervisor/hardware timing checks, or kernel-driver `KdDebuggerEnabled` checks would require kernel-mode or out-of-band hypervisor inspection (`vm_memory_dump`, QMP).

---

## 3. VM Configuration & Exception Tuning Applied

- **`C:\Users\Alex\Tools\x64dbg-2026.05.27\release\x64\plugins\scylla_hide.ini`** (backup at `scylla_hide.ini.bak`):
  - Active `CurrentProfile=StealthVM_AntiDebug` (`DLLNormal=1`, `NtQuerySystemInformationHook=1`, `NtUser*Hook=1`, `RemoveDebugPrivileges=1`, `KillAntiAttach=1`, `AutostartServer=0`, `NtYieldExecutionHook=0`, `WindowTitle=System Monitor`, all `handleException*=1`).
  - Alternate profile `[StealthVM_AntiDebug_StealthDLL]` (`DLLStealth=1`, `DLLUnload=1`) ready via `vm_scyllahide_config` or x64dbg UI.
- **`C:\Users\Alex\Tools\x64dbg-2026.05.27\release\x64\x64dbg.ini`** & **`headless\headless.ini`** (backups `.bak`):
  - Configured `[Exceptions] IgnoreRange` for Guard Page (`80000001`), Int3/Single-Step (`80000003`/`80000004`), Invalid Handle (`C0000008`), Protected Handle (`C0000235`), Illegal Instruction (`C000001D`), `DBG_PRINTEXCEPTION_C` (`40010006-4001000A`), and `FLT_DIVIDE_BY_ZERO` (`C000008E`).
- **On-Demand Session 1 Helper (`C:\Users\Alex\Tools\StealthVM\gui-launch-helper.ps1` + `\UserGuiLaunch`):**
  - Exact same zero-daemon pattern as `\UserClipWrite` / `\UserClipRead` — zero persistent background service or open listening socket.

---

## 4. Live-Verified 24-Tool MCP Server & Zero-Regression Checks

`ai-control/vm_mcp_server.py` (v2.0.0) and `ai-control/vm_controller.py` were compiled cleanly (`python -W error -m py_compile` exit `0`) and verified live over stdio JSON-RPC 2.0:

| Verification Check | Observed Result |
|---|---|
| `initialize` & `tools/list` | `serverInfo.version == "2.0.0"`, **`24` tools** returned |
| `vm_status` | `backend=qemu`, `power_state=running`, `ssh.reachable=True`, `snapshots=2` |
| `vm_profile` (`get`) | `qemu_memory_mb=6144`, `qemu_cpu_brand="Intel(R) Core(TM) i7-9750H CPU @ 2.60GHz"` |
| `vm_workspace` | `write` -> `read` -> `list` -> `delete` inside `C:\Users\Alex\Desktop\ai work` verified |
| `vm_re_triage` (`notepad.exe`) | SHA-256 `DA5807BB0997CC6B...`, `7` PE sections + Shannon entropy, `signature=Valid`, `diec.exe -j` JSON parsed |
| `vm_proc_list` | `102` processes, `23` TCP endpoints, `22` UDP endpoints |
| `vm_scyllahide_config` (`get`) | `current_profile=StealthVM_AntiDebug`, `61` keys loaded |
| `vm_clipboard` (`set_vm` + `get_vm`) | 13-char Session 1 clipboard round-trip exact match |
| `vm_mouse` + `vm_type` + `vm_screenshot` | QMP `input-send-event` (`960,540`) + `send-key` + PNG `204789` bytes + inline MCP image block |
| `vm_gui_launch` + `vm_debug_attach` (`-pv`) | Launched `notepad.exe` (`PID 3496`) in Session 1, attached non-invasively with `cdb.exe -pv -p 3496`, verified modules & clean `qd` detach |
| **Post-work zero-regression `vm-audit.exe`** | **`6 / 24` hard flags** (`2` soft warnings) — **unchanged from Round 2** |
| **Post-work zero-regression `anti-debug-audit.exe`** | **`0 / 13` detected (`CLEAN_NO_DEBUGGER_INDICATORS`)** |

# Windows Debugger Detection Mechanics & Out-of-Guest Hypervisor Debugging Analysis

> **Scope & Defensive Research Notice:** This document provides defensive security and malware-analysis engineering documentation covering (1) the taxonomy of Windows anti-debugging mechanisms cataloged in open-source benchmarks (*Al-Khaser*, *Pafish*) and threat-research literature (*Check Point Research Anti-Debug Encyclopedia*), (2) architectural trade-offs across standard user-mode, kernel-mode (`KDNet`), and out-of-guest hypervisor debugging (`QEMU GDB Stub` + QMP), (3) an exact read-only source audit of **QEMU 11.1.3 WHPX** guest debugging (`target/i386/whpx/whpx-all.c`, `accel/whpx/whpx-common.c`, `accel/whpx/whpx-accel-ops.c`, `gdbstub/system.c`), and (4) the companion read-only diagnostic benchmark `debug-audit/build/anti-debug-audit.exe`. No evasion patchers, Parent-PID spoofing tools, or commercial DRM/protector bypass instructions are included.

---

## 1. Taxonomy of Windows Debugger Detection Mechanisms

Malware samples and defensive sandbox-evaluation suites (such as [Al-Khaser](https://github.com/LordNoteworthy/al-khaser) and [Pafish](https://github.com/a0rtega/pafish), along with Check Point Research's *Anti-Debug Tricks* encyclopedia) detect debugging across **multiple independent telemetry layers**: process/GUI artifacts, Process Environment Block (PEB) and heap initialization flags, kernel-backed Native API queries, CPU debug context, kernel global state, exception-dispatch semantics, and execution timing.

### 1.1 Process, GUI, Metadata & Ancestry Enumeration

| Vector | Windows APIs / Structures | Concrete Artifacts Inspected |
| --- | --- | --- |
| **Running Process Enumeration** | `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)` + `Process32FirstW`/`Process32NextW`; `NtQuerySystemInformation(SystemProcessInformation)` | Image filenames of common debuggers and analysis tools (`x64dbg.exe`, `x32dbg.exe`, `windbg.exe`, `windbgx.exe`, `cdb.exe`, `ollydbg.exe`, `ida64.exe`, `procmon64.exe`, `systeminformer.exe`, etc.). |
| **Window Class & Title Enumeration** | `EnumWindows`, `FindWindowW`, `GetClassNameW`, `GetWindowTextW` | Top-level and child GUI window classes (`WinDbgFrameClass`, `OLLYDBG`, `ID`, `Qt5QWindowIcon` paired with debugger title tokens) and window captions (`x64dbg`, `WinDbg`, `IDA Pro`, `OllyDbg`, `Ghidra`). |
| **PE `VersionInfo` & Binary Metadata** | `GetFileVersionInfoW`, `VerQueryValueW`, PE resource `.rsrc` section, Authenticode signer, debug directory (`IMAGE_DEBUG_DIRECTORY`) | `StringFileInfo` fields (`OriginalFilename`, `ProductName`, `FileDescription`, `CompanyName`, `InternalName`), PDB paths, and embedded icons/strings inside the debugger executable on disk or in memory. |
| **Loaded Debugger Support DLLs** | `CreateToolhelp32Snapshot(TH32CS_SNAPMODULE)`, `EnumProcessModules`, `PEB->Ldr` | Companion libraries hosted by the debugger process (`dbgeng.dll`, `dbghelp.dll`, `x64bridge.dll`, `x64dbg.dll`, `TitanEngine.dll`, `Qt5Widgets.dll`, `Qt5WinExtras.dll`) or injected instrumentation/hook modules inside the target process address space. |
| **Parent Process Ancestry** | `NtQueryInformationProcess(ProcessBasicInformation)` (`InheritedFromUniqueProcessId`), `PROCESSENTRY32W.th32ParentProcessID` | Compares the target's parent PID image against expected interactive/system shells (`explorer.exe`, `cmd.exe`, `powershell.exe`, `services.exe`). When launched directly via a debugger's *File -> Open* (`CreateProcess` with `DEBUG_PROCESS`), the debugger itself is recorded as the parent process. |

#### Analytical Explanation: Why Simply Renaming an Executable Fails to Hide a User-Mode Debugger

Renaming `x64dbg.exe` or `windbg.exe` to an innocuous filename (e.g., `notepad.exe`) only alters one superficial string (`PROCESSENTRY32W.szExeFile` / image basename). It fails as an isolation boundary for six structural reasons:

1. **Kernel-Enforced Process State:** When a user-mode debugger creates or attaches to a target (`CreateProcess` with `DEBUG_PROCESS`/`DEBUG_ONLY_THIS_PROCESS`, or `DebugActiveProcess` -> `NtDebugActiveProcess`), the Windows kernel creates a `DEBUG_OBJECT` and assigns `EPROCESS.DebugPort`. That kernel state is completely independent of the debugger's filename and immediately surfaces via `IsDebuggerPresent()`, `CheckRemoteDebuggerPresent()`, and `NtQueryInformationProcess` (`ProcessDebugPort`, `ProcessDebugObjectHandle`, `ProcessDebugFlags`).
2. **PEB & Process Heap Initialization:** During process startup (`ntdll!LdrpInitializeProcess`), the loader checks `PEB.BeingDebugged` and automatically populates `PEB.NtGlobalFlag` (`0x70`) and the default `ProcessHeap` debug flags (`HEAP_TAIL_CHECKING_ENABLED`, `HEAP_FREE_CHECKING_ENABLED`, `HEAP_VALIDATE_PARAMETERS_ENABLED`, `ForceFlags != 0`).
3. **PE Resource & Dependency Fingerprints:** `GetFileVersionInfoW` still reads the original `OriginalFilename` and `ProductName` from the PE `.rsrc` section, and the debugger process still loads its distinctive companion DLLs (`x64bridge.dll`, `TitanEngine.dll`, `dbgeng.dll`, `Qt5Widgets.dll`).
4. **GUI Framework & Window Hierarchy:** Window class names (`WinDbgFrameClass`, `Qt5QWindowIcon`) and child widget/caption strings remain discoverable via `EnumWindows` and UI Automation regardless of the `.exe` filename.
5. **Process Ancestry:** The renamed binary is still recorded as `InheritedFromUniqueProcessId` when spawning the target, violating parent-shell expectations unless attached post-launch.
6. **Exception & Timing Semantics:** First-chance exception routing (`NtClose` invalid-handle exceptions, `INT 3` / `#DB` dispatch) and instruction single-stepping latencies remain measurably altered whenever a user-mode debugger owns the debug port.

---

### 1.2 User-Mode & OS-Level Debugger Indicators

| Indicator | Mechanism / Offset / Class | Normal (Non-Debugged) Value | Debugged Value / Behavior |
| --- | --- | --- | --- |
| **`PEB.BeingDebugged`** | `GS:[0x60]` -> `PEB+0x02` (x64); also returned by `kernel32!IsDebuggerPresent()` | `0x00` | `0x01` while a user-mode debugger is attached. |
| **`PEB.NtGlobalFlag`** | `PEB+0xBC` (x64), `PEB+0x68` (x86) | `0x00000000` (unless Image File Execution Options sets global flags) | `0x70` (`FLG_HEAP_ENABLE_TAIL_CHECK` `0x10` \| `FLG_HEAP_ENABLE_FREE_CHECK` `0x20` \| `FLG_HEAP_VALIDATE_PARAMETERS` `0x40`) when **launched** under a debugger. |
| **Process Heap Flags** | `PEB->ProcessHeap` (`PEB+0x30` x64) -> `Flags` (`+0x70`), `ForceFlags` (`+0x74`) on Win10/11 x64 | `Flags == 0x00000002` (`HEAP_GROWABLE`), `ForceFlags == 0x00000000` | Additional debug heap bits set in `Flags` and non-zero `ForceFlags` when created under a debugger. |
| **`NtQueryInformationProcess(ProcessDebugPort)`** | Class `0x07` (`7`); also wrapped by `CheckRemoteDebuggerPresent()` | `STATUS_SUCCESS`, `DebugPort == 0` | `STATUS_SUCCESS`, `DebugPort == 0xFFFFFFFFFFFFFFFF` (`-1` on x64) when `EPROCESS.DebugPort != NULL`. |
| **`NtQueryInformationProcess(ProcessDebugObjectHandle)`** | Class `0x1E` (`30`) | `STATUS_PORT_NOT_SET` (`0xC0000353`), handle `NULL` | `STATUS_SUCCESS` (`0x00000000`) with a valid kernel `HANDLE` to the process's Debug Object. |
| **`NtQueryInformationProcess(ProcessDebugFlags)`** | Class `0x1F` (`31`) — returns `NoDebugInherit` | `STATUS_SUCCESS`, `NoDebugInherit == 1` | `STATUS_SUCCESS`, `NoDebugInherit == 0` (debug state active). |
| **`NtSetInformationThread(ThreadHideFromDebugger)`** | Class `0x11` (`17`), `ThreadInformation == NULL`, `Length == 0` | Sets `ETHREAD.HideFromDebugger = 1` silently (no user-visible effect when not debugged) | Detaches the thread from the debug object so breakpoints/exceptions on that thread are no longer forwarded to the debugger (can crash the target on unhandled breakpoints). Modern Windows also supports `NtQueryInformationThread(ThreadHideFromDebugger)` to verify whether the flag took effect. |
| **Hardware Debug Registers (`DR0`–`DR7`)** | `GetThreadContext(CONTEXT_DEBUG_REGISTERS)` or SEH/VEH `EXCEPTION_POINTERS->ContextRecord` | `DR0`–`DR3 == 0`; `DR7` enable bits `[7:0]` (`L0`–`G3`) all `0` | Non-zero `DR0`–`DR3` breakpoint addresses or enabled `DR7` control bits when a debugger sets hardware breakpoints/watchpoints. |
| **`KUSER_SHARED_DATA->KdDebuggerEnabled`** | Fixed user-mode read-only mapping `0x7FFE0000 + 0x2D4` (1 byte) | `0x00` (bit 0 = 0) | Bit 0 (`0x01`) set when kernel debugging (`bcdedit /debug on`) is enabled; bit 1 (`0x02`) reflects `KdDebuggerNotPresent`. Readable without any syscall. |
| **`NtClose` / `CloseHandle` Invalid-Handle Behavior** | Calling `NtClose((HANDLE)0xDEAD1234)` or closing a handle marked `HANDLE_FLAG_PROTECT_FROM_CLOSE` inside SEH (`__try`/`__except`) | Returns `STATUS_INVALID_HANDLE` (`0xC0000008`) without raising an exception | When `EPROCESS.DebugPort != NULL`, `ObCloseHandleTableEntry` raises `EXCEPTION_INVALID_HANDLE` (`0xC0000008`) / `STATUS_HANDLE_NOT_CLOSABLE` (`0xC0000235`) to the exception dispatcher, observable by SEH. |
| **Single-Step & Timing Deltas** | `RDTSC` / `QueryPerformanceCounter` / `GetTickCount64` brackets; manual `RFLAGS.TF` (`0x100`) trap-flag self-check | Microsecond-scale delta; self-armed `TF` delivers `EXCEPTION_SINGLE_STEP` (`0x80000004`) to the process's own SEH/VEH | Interactive stepping produces millisecond-to-second deltas; an attached debugger may consume the `#DB` trap before the process's own SEH/VEH executes. |

#### Analytical Comparison: Direct Syscalls vs. Hooked `ntdll.dll` Calls

Understanding why user-mode instrumentation struggles against hardened samples requires distinguishing two syscall invocation paths on Windows x64:

1. **Standard Win32 / NTDLL Export Path:**
   Application -> `kernel32.dll` / `kernelbase.dll` -> `ntdll!NtQueryInformationProcess` stub (`mov r10, rcx; mov eax, <SSN>; syscall; ret`).
   User-mode API hooks (used by dynamic analysis frameworks, sandboxes, EDRs, and user-mode debugger plugins) overwrite the prologue of the `ntdll.dll` stub with a `JMP` trampoline to intercept arguments or alter return values before transitioning to Ring 0.
2. **Direct (or Indirect) Syscall Path:**
   A binary resolves the System Service Number (SSN) dynamically (for example, by parsing a clean on-disk copy of `ntdll.dll` or sorting exported `Zw*` stubs by address) and executes the `syscall` instruction directly from its own code section (direct syscall) or jumps to a clean `syscall; ret` gadget inside `ntdll.dll` (indirect syscall).
   - **Architectural consequence:** Execution transitions straight to `ntoskrnl!KiSystemCall64`, completely bypassing any user-mode prologue hooks placed in `ntdll.dll`.
   - **Research implication:** Reliable observation of samples employing direct syscalls cannot depend solely on user-mode `ntdll.dll` hooks; it requires either kernel-level instrumentation (e.g., `KDNet` / ETW-Ti / kernel callbacks) or **out-of-guest hypervisor introspection**.

---

## 2. Comparison of Malware-Analysis Debugging Architectures

### 2.1 Standard In-Guest User-Mode Debuggers (`WinDbg` / `CDB` & `x64dbg`)

* **`WinDbg` / `CDB` (Windows Debugging Tools):** Microsoft's official user-mode and kernel-mode debugger suite (distributed via Windows SDK and Microsoft Store). Provides first-class PDB symbol resolution (`srv*`), scriptable CDB headless automation, and native `DbgEng` integration.
* **`x64dbg` (Official Upstream Source Build):** Open-source Windows x64/x86 user-mode debugger hosted at `https://github.com/x64dbg/x64dbg`.
  - **Official Upstream Build Requirements (`x64dbg/x64dbg`):**
    1. **Compiler:** Visual Studio 2019 or 2022 (*Desktop development with C++* + *C++ CMake tools for Windows*).
    2. **Build System:** CMake 3.15+ (project uses `cmkr` via top-level `cmake.toml` to generate `CMakeLists.txt`), Git with recursive submodules (`TitanEngine`, `GleeBug`, `btparser`, etc.), and optionally Ninja.
    3. **GUI Framework:** **Qt 5.15** MSVC prebuilt kit (specifically requiring the **`Widgets`** and **`WinExtras`** modules, plus `windeployqt` invoked by `cmake/deps.cmake` to bundle runtime DLLs and plugins).
    4. **Official Upstream Build Commands:**
       ```powershell
       git clone --recursive https://github.com/x64dbg/x64dbg.git
       cd x64dbg
       cmake -B build64 -A x64 -DCMAKE_PREFIX_PATH="C:/Qt/5.15.2/msvc2019_64"
       cmake --build build64 --config Release
       ```
  - **Live Host Environment Check (Verified on This Machine):**
    - Visual Studio Build Tools 2022 (`C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools`): **Present** — MSVC `14.44.35207` (`cl.exe` 19.44.35230.0), Windows SDK `10.0.22621.0` & `10.0.26100.0`, bundled CMake `3.31.6-msvc6`, and Ninja.
    - Qt 5.15 (`C:\Qt`, `qmake.exe`, `Qt5Widgets`, `Qt5WinExtras`): **NOT installed** on this host. Building `x64dbg` from upstream source locally requires installing a prebuilt Qt 5.15 MSVC kit first (or using official upstream release builds inside an isolated analysis VM).

### 2.2 Kernel Debugging (`KDNet` / `WinDbg`)

* **Architecture:** The guest OS boots with kernel debugging enabled (`bcdedit /debug on` and `bcdedit /dbgsettings net hostip:<host> port:<port> key:<k>`), loading `kdnet.dll` over a dedicated virtual NIC and communicating with `WinDbg` on the analyst host.
* **Strengths:** Full Windows kernel + user-mode process/thread awareness (`.process /i`, `!peb`, `!teb`), native Microsoft Symbol Server PDB resolution, kernel and user breakpoints, zero user-mode debugger GUI/process footprint inside the guest, and **does not set `PEB.BeingDebugged` or `EPROCESS.DebugPort`** on target user processes.
* **Guest-Visible Indicators:** Sets `KUSER_SHARED_DATA->KdDebuggerEnabled` (`0x7FFE02D4` bit 0), `NtQuerySystemInformation(SystemKernelDebuggerInformation)`, BCD boot flags, and loads `kdnet.dll` in kernel memory.

### 2.3 Out-of-Guest Hypervisor Debugging (`QEMU GDB Stub` & QMP)

Launching QEMU with `-gdb tcp:127.0.0.1:1234` (or `-s`, optionally `-S` to pause before firmware entry) and a QMP socket (`-qmp tcp:127.0.0.1:4444,server,nowait`) places the debugger **completely outside the guest OS**:
* **Zero in-guest OS debug indicators:** `PEB.BeingDebugged == 0`, `NtGlobalFlag == 0`, `ProcessDebugPort == 0`, `ProcessDebugObjectHandle == STATUS_PORT_NOT_SET`, `SharedUserData->KdDebuggerEnabled == 0x00`, zero debugger processes, zero debugger windows.
* **However**, on a Windows host running QEMU with the **WHPX** accelerator, the actual capabilities and bugs of QEMU's GDB stub are **materially different** from KVM or TCG. Section 3 documents the exact verified state of QEMU 11.1.3 WHPX from source.

### 2.4 Architectural Comparison Matrix

| Dimension | In-Guest User-Mode (`WinDbg` / `x64dbg`) | Kernel Debugging (`KDNet` + `WinDbg`) | Out-of-Guest QEMU 11.1.3 WHPX (`-gdb` + QMP) | WinDbg EXDI over QEMU GDB Stub |
| --- | --- | --- | --- | --- |
| **User-mode `PEB` / `DebugPort` / Heap flags** | **Triggered** | Clean (unless user debugger attached) | **Clean** | **Clean** |
| **Process / Window / Parent-PID footprint** | **Triggered** | Clean (host-side WinDbg) | **Clean** | **Clean** |
| **`SharedUserData->KdDebuggerEnabled`** | Clean | **Triggered (`0x7FFE02D4`)** | **Clean** | **Clean** |
| **Direct syscall visibility** | Bypassed if relying on `ntdll` hooks | Visible in Ring 0 | Visible via vCPU state / memory inspection | Visible via hypervisor stop / memory |
| **Windows OS & PDB Symbol Awareness** | Native (full process/thread/PDB) | Native (full kernel + user PDB) | **None** (vCPU-only; manual CR3/PE parsing) | **Full WinDbg PDB + kernel awareness** |
| **Software Breakpoints (`Z0`) under WHPX 11.1.3** | Full (`0xCC`) | Full (`kd` managed) | **BROKEN in stock 11.1.3** (see §3.2) | **Blocked by same WHPX `Z0` gap** unless patched or using TCG/KVM |
| **Hardware Breakpoints (`Z1` / `DR0`–`DR3`) under WHPX 11.1.3** | Full (visible via `GetThreadContext`) | Full | **Unsupported** (`DR0`–`DR7` skipped in WHPX) | **Unsupported** on WHPX 11.1.3 |
| **Memory & Register Read/Write + Dump** | Full | Full | **Working** (except `DR0`–`DR7`) + QMP `dump-guest-memory` | **Working** |

---

## 3. Source-Verified Audit: QEMU 11.1.3 WHPX GDB Stub

Inspected read-only against `work\qemu-11.1.3\` (`target\i386\whpx\whpx-all.c`, `accel\whpx\whpx-common.c`, `accel\whpx\whpx-accel-ops.c`, `accel\accel-common.c`, `gdbstub\system.c`, `gdbstub\gdbstub.c`).

### 3.1 What Actually Works Today in Stock QEMU 11.1.3 WHPX

1. **GDB Server Startup (`-gdb tcp:127.0.0.1:1234` / `-s` / `-S`):**
   - `target/i386/whpx/whpx-all.c:3402` sets `as->gdbstub.sstep_flags = SSTEP_ENABLE;`.
   - `accel/accel-common.c:73-76` checks `accel->gdbstub.sstep_flags & SSTEP_ENABLE` inside `accel_supports_guest_debug()`, so `gdbserver_start()` (`gdbstub/system.c:347`) succeeds under `-accel whpx`.
   - Only `SSTEP_ENABLE` is advertised (neither `SSTEP_NOIRQ` nor `SSTEP_NOTIMER` is exposed via GDB remote step flags).
2. **Pause/Resume, Register Read/Write, and Memory Inspection:**
   - Register synchronization (`whpx_cpu_synchronize_state` -> `whpx_get_registers(cpu, WHPX_LEVEL_FULL_STATE)` and `whpx_set_registers`) supports GPRs, `RIP`, `RFLAGS`, segment/table registers (`IDTR`/`GDTR`), control registers (`CR0`/`CR2`/`CR3`/`CR4`), XMM/FP/XSAVE, and selected MSRs (`EFER`, `KERNEL_GS_BASE`, `PAT`, `SYSENTER_*`, `STAR`/`LSTAR`/`CSTAR`/`SFMASK`).
   - Guest virtual and physical memory reads/writes work via `gdb_target_memory_rw_debug()` (`gdbstub/system.c:454-469`), including physical memory mode (`Qqemu.PhyMemMode`) and QMP/HMP inspection (`dump-guest-memory`, `human-monitor-command` `info registers`, `xp`, `gva2gpa`).
3. **Single-Stepping (`stepi` / `vCont;s`):**
   - `accel/whpx/whpx-common.c:234-237` wires `ac->pre_resume_vm = whpx_pre_resume_vm`, propagating `step_pending` from `vm_prepare_start()` (`system/cpus.c:791`) into `whpx_global.step_pending`.
   - When the first vCPU resumes (`whpx_first_vcpu_starting()`, `whpx-common.c:148-161`), `whpx->step_pending` sets `exception_mask = 1UL << WHPX_INTERCEPT_DEBUG_TRAPS` (`1UL << 1`, i.e., `WHvX64ExceptionTypeDebugTrapOrFault` / `#DB`) via `whpx_set_exception_exit_bitmap()` (`whpx-all.c:1501-1546`).
   - Inside `whpx_vcpu_run()` (`whpx-all.c:2291-2312`), `whpx_vcpu_configure_single_stepping()` (`whpx-all.c:1554-1671`) sets `RFLAGS.TF` (`TF_MASK`) and `WHvRegisterInterruptState.InterruptShadow = 1` before `WHvRunVirtualProcessor()`, then clears `TF_MASK`, `InterruptShadow`, and `WHvX64RegisterPendingDebugException.SingleStep` on exit, reporting `EXCP_DEBUG` to `cpu_handle_guest_debug()` (`whpx-accel-ops.c:50-52`).

### 3.2 Critical Upstream Finding: Software Breakpoints (`Z0`) Are Unwired in QEMU 11.1.3 WHPX

A direct source audit reveals an **upstream regression / missing wiring bug** in QEMU 11.1.3 WHPX:

* **No `whpx_insert_breakpoint` or `whpx_set_guest_debug` exists** in QEMU 11.1.3 (unlike KVM's `kvm_insert_gdbstub_breakpoint` / `kvm_update_guest_debug`).
* When GDB issues a breakpoint insert/remove packet (`Z0`–`Z4` / `z0`–`z4`), `gdbstub/gdbstub.c:1166-1212` calls `gdb_breakpoint_insert()` / `gdb_breakpoint_remove()` (`gdbstub/system.c:626-652`), which dispatches strictly through `AccelOpsClass`:
  ```c
  // gdbstub/system.c:626-634
  int gdb_breakpoint_insert(CPUState *cs, GdbBreakpointType type, vaddr addr, vaddr len) {
      const AccelOpsClass *ops = cpus_get_accel();
      if (ops->insert_gdbstub_breakpoint) {
          return ops->insert_gdbstub_breakpoint(cs, type, addr, len);
      }
      return -ENOSYS;
  }
  ```
* While TCG (`accel/tcg/tcg-accel-ops.c:221-223`), KVM (`accel/kvm/kvm-accel-ops.c:110-112`), and HVF (`accel/hvf/hvf-accel-ops.c:370-372`) all populate `ops->insert_gdbstub_breakpoint`, `ops->remove_gdbstub_breakpoint`, and `ops->remove_all_gdbstub_breakpoints`, **`accel/whpx/whpx-accel-ops.c:86-99` leaves all three function pointers `NULL`!**
* **Consequence 1 (Unreachable Legacy Engine):** WHPX still contains a complete legacy software-breakpoint translation and patching subsystem in `whpx-common.c:109-178` (`whpx_first_vcpu_starting`, `whpx_last_vcpu_stopping`) and `whpx-all.c:1679-1876` (`whpx_translate_cpu_breakpoints`, `whpx_apply_breakpoints`), which watches `cpu->breakpoints` and patches guest memory with **`whpx_breakpoint_instruction = 0xF1` (`INT1` / `ICEBP`)** instead of `0xCC` (`INT3`) so guest `INT3` exceptions remain untouched. However, because `whpx-accel-ops.c` never registers `insert_gdbstub_breakpoint` to call `cpu_breakpoint_insert()`, **nothing in WHPX ever inserts into `cpu->breakpoints` from GDB `Z0` packets in stock QEMU 11.1.3.**
* **Consequence 2 (Dangerous GDB Client Fallback):** Receiving `-ENOSYS` causes `handle_insert_bp()` (`gdbstub/gdbstub.c:1182-1184`) to reply with an empty packet `""` ("`Z0` unsupported"). Standard GDB clients react by falling back to **client-side memory-patched breakpoints**, writing `0xCC` (`INT3`) directly into guest RAM via `M`/`X` packets. Because `whpx->breakpoints.breakpoints->used == 0`, WHPX keeps `exception_mask = 0` (`whpx-common.c:159`) — and even when non-zero, WHPX only intercepts vector 1 (`#DB`), never vector 3 (`#BP`). As a result, hitting a fallback `0xCC` breakpoint **does not stop GDB; it delivers an unexpected `#BP` exception straight into the Windows guest (crashing user processes or bugchecking the kernel).**

### 3.3 Hardware Breakpoints, Watchpoints & Debug Registers (`DR0`–`DR7`)

* **Hardware breakpoints (`hbreak` / `Z1`) and watchpoints (`watch`/`rwatch`/`awatch` / `Z2`–`Z4`) are completely unimplemented in QEMU 11.1.3 WHPX.**
* In `target/i386/whpx/whpx-all.c:103-111`, `WHvX64RegisterDr0` through `WHvX64RegisterDr7` are commented out of `whpx_register_names[]`, and both `whpx_set_registers()` (`whpx-all.c:607`) and `whpx_get_registers()` (`whpx-all.c:943`) explicitly state `/* 8 Debug Registers - Skipped */`.
* `whpx-all.c:1682-1683` explicitly confirms: *"The WHPX QEMU backend implements breakpoints by writing the INT1 instruction into memory (ignoring the DRx registers)."*

### 3.4 Single-Stepping & Windows-Guest Caveats in QEMU 11.1.3 WHPX

Documented directly in `target/i386/whpx/whpx-all.c:193-267` and verified in the exit loop (`whpx-all.c:2693-2757`):

1. **`PUSHF`/`SAHF` & `POPF`/`LAHF` Flag Leakage:** Because WHPX single-steps by setting guest `RFLAGS.TF`, stepping across `PUSHF`/`SAHF` saves `TF=1` into guest memory/flags (potentially causing spurious `#DB` stops later), while stepping across `POPF`/`LAHF` overwrites `TF=0` and prematurely exits single-stepping.
2. **Faulting Instructions:** Stepping over an instruction that raises a guest exception (`INT`, `DIV`, `#PF`) steps *over* the guest exception handler rather than into it.
3. **Coexistence with In-Guest Debuggers (`whpx_inject_back_db`):** When `#DB` interception is active on the WHPX partition, guest-initiated `#DB` traps also exit to QEMU. QEMU 11.1.3 partially mitigates this in `whpx-all.c:2712-2716` by calling `whpx_inject_back_db()` (`whpx-all.c:1082-1105`) via `WHvRegisterPendingEvent` whenever `!cpu_single_stepping(cpu)`, **except** `ctx->ExceptionInfo.SoftwareException` is still unimplemented (`/* TODO */`, emits a warning and drops the injection).
4. **Windows Guest Specifics (KPTI, `CR3`, Paging, Symbols):**
   - QEMU's gdbstub exposes **vCPUs**, not Windows processes or threads. Virtual-address memory access (`cpu_memory_rw_debug`) resolves against whichever `CR3` is currently loaded on that vCPU — and Windows 10/11 with **KPTI** (Kernel Page Table Isolation) switches between separate kernel and user `CR3` roots on every ring transition.
   - Paged-out user-mode pages fail virtual translation until faulted in by the guest OS.
   - Even if `whpx-accel-ops.c` were patched to wire `Z0` -> `cpu_breakpoint_insert()` (re-enabling `whpx_translate_cpu_breakpoints` / `whpx_apply_breakpoints`), WHPX's `0xF1` mechanism patches guest RAM in place while running (`whpx_apply_breakpoints(..., true)`), which is visible to in-memory code-integrity/CRC checks and can collide across processes sharing the same virtual address if not gated by `CR3`.
   - Stock GDB lacks Windows PDB symbol resolution; for Windows-native out-of-guest debugging, analysts typically combine **QMP memory dumps** (`dump-guest-memory` + Volatility/WinDbg crashdump analysis), **KDNet** (when `KdDebuggerEnabled` is acceptable), or **Linux KVM / TCG + WinDbg EXDI** where `Z0`/`Z1` breakpoint ops are wired.

---

## 4. Read-Only Diagnostic Audit Tool (`debug-audit/build/anti-debug-audit.exe`)

To give analysts an objective, read-only baseline of what Windows debugger indicators are exposed inside a lab VM (or on a host), this repository includes a standalone C++20 diagnostic benchmark under `debug-audit/`:

* **Build System:** `debug-audit/CMakeLists.txt` + `debug-audit/build.ps1` (Windows PowerShell 5.1 compatible, discovers VS Build Tools 2022 `vcvars64.bat`, bundled CMake & Ninja).
* **Compilation Profile:** x64 C++20, **static CRT (`/MT`)**, zero warnings (`/W4 /WX /permissive-`), zero non-OS DLL dependencies (imports only `KERNEL32.dll` and `USER32.dll`, dynamically resolving `ntdll!NtQueryInformationProcess`).
* **13 Strictly Read-Only Checks Implemented:**
  - `DBG-01` `IsDebuggerPresent` (Win32 API)
  - `DBG-02` `CheckRemoteDebuggerPresent` (Win32 API)
  - `DBG-03` `PEB.BeingDebugged` (`GS:[0x60]` -> `PEB+0x02`)
  - `DBG-04` `PEB.NtGlobalFlag` (`PEB+0xBC`, mask `0x70`)
  - `DBG-05` `ProcessHeap.Flags/ForceFlags` (`PEB->ProcessHeap+0x70/+0x74`)
  - `DBG-06` `NtQueryInformationProcess(ProcessDebugPort = 0x07)`
  - `DBG-07` `NtQueryInformationProcess(ProcessDebugObjectHandle = 0x1E)`
  - `DBG-08` `NtQueryInformationProcess(ProcessDebugFlags = 0x1F)`
  - `DBG-09` Hardware Debug Registers `DR0`–`DR7` (`GetThreadContext(CONTEXT_DEBUG_REGISTERS)`)
  - `DBG-10` `KUSER_SHARED_DATA->KdDebuggerEnabled` (`0x7FFE02D4`)
  - `DBG-11` `CreateToolhelp32Snapshot` Common Debugger / Analysis Process Enumeration
  - `DBG-12` `EnumWindows` Common Debugger Window Class & Title Enumeration
  - `DBG-13` Parent Process Ancestry Lookup (`NtQueryInformationProcess(ProcessBasicInformation)` + Toolhelp32 + `QueryFullProcessImageNameW`)

### Live Host Verification (`anti-debug-audit.exe --json`)

Built cleanly with MSVC `19.44.35230.0` (`/W4 /WX /std:c++20 /MT`, `347,648` bytes) and executed live on the Windows x64 host:
* **Exit code:** `0` (`CLEAN_NO_DEBUGGER_INDICATORS`)
* **JSON validation:** Valid JSON (`ConvertFrom-Json` passed with 0 errors)
* **Result summary:** `total_checks=13`, `clear=13`, `info=0`, `warning=0`, `detected=0` (0 debugger processes across ~240 running processes, 0 debugger windows across ~190 top-level windows, `PEB.BeingDebugged=0x00`, `NtGlobalFlag=0x00000000`, `ProcessHeap Flags=0x00000002 / ForceFlags=0x00000000`, `ProcessDebugPort=0x0`, `ProcessDebugObjectHandle=STATUS_PORT_NOT_SET (0xC0000353)`, `ProcessDebugFlags NoDebugInherit=1`, `DR0-DR7=0`, `SharedUserData.KdDebuggerEnabled=0x00`, parent `powershell.exe`).

```powershell
# Build from scratch (PowerShell 5.1+):
.\debug-audit\build.ps1 -Clean

# Run human-readable table report:
.\debug-audit\build\anti-debug-audit.exe --verbose

# Run machine-readable JSON report (for automated lab VM auditing):
.\debug-audit\build\anti-debug-audit.exe --json
```

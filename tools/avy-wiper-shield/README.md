# AvyWiperShield v2.4 & AvySafeLaunch — Safe Dynamic Debugging for Wiper-Protected Loaders

Built for **AvyVM** (`C:\Users\Alex\Tools\AvyWiperShield\`) to safely run, inspect, and **dynamically debug** destructive anti-tamper / disk-wiper / VMProtect-packed malware in real time without losing Windows or leaking host/lab telemetry.

---

## 3-Layer Defense-in-Depth Architecture

| Layer | Mechanism | What It Stops |
|---|---|---|
| **Layer 1: OS / Token Containment (`AvySafeLaunch.exe`)** | **Default (Medium-IL):** `SAFER_LEVELID_NORMALUSER` + `SeShutdownPrivilege` removed.<br/>**`--admin` mode:** Permanently strips `SeShutdownPrivilege`, `SeLoadDriverPrivilege`, `SeBackupPrivilege`, `SeRestorePrivilege`, `SeManageVolumePrivilege`, and `SeTakeOwnershipPrivilege` (`SE_PRIVILEGE_REMOVED`) at the Windows kernel token boundary while keeping read-only `\\.\PhysicalDrive0` serial queries working. | Kernel-enforced block on `NtShutdownSystem`, `ExitWindowsEx`, BYOVD kernel driver loading (`iqvw64e.sys`, `amifldrv64.sys`), and raw volume management—**even if malware uses direct syscalls!** |
| **Layer 2: Early-Bird APC Defensive Hook Engine (`AvyWiperShield.dll` v2.4)** | Injected via `QueueUserAPC(LoadLibraryW)` into the `CREATE_SUSPENDED` target **before OEP/VMProtect runs**. Installs up to **45 hooks strictly inside Windows system DLLs** (`ntdll`, `kernelbase`, `user32`, `advapi32`, `winhttp`, `wininet`, `sspicli`). **Zero target `.exe` bytes modified (`vmp-crc` safe).** | 1. **Raw Disk Wiper:** Allows read-only `\\.\PhysicalDrive0` serial reads while blocking ALL write/wipe opens (`CreateFileA/W`, `NtCreateFile`), raw writes (`NtWriteFile`), and destructive disk IOCTLs (`FSCTL_LOCK_VOLUME`, `FSCTL_DISMOUNT_VOLUME`, `IOCTL_DISK_SET_DRIVE_LAYOUT*`).<br/>2. **Shutdown / BSOD:** Neutralizes `NtShutdownSystem`, `NtRaiseHardError`, `ExitWindowsEx`, `InitiateSystemShutdownExA/W`, and `shutdown.exe`/`bcdedit`/`vssadmin`/`diskpart`/`SHExitWindowsEx`.<br/>3. **Self-Destruct:** Blocks `NtSetInformationFile` (`EOF=0`, `Disposition`) and `CreateFile`/`NtCreateFile` overwrite on self.<br/>4. **Anti-Exfil & Plaintext HTTPS Capture:** Logs & dumps all decrypted HTTP/HTTPS across **WinHTTP + WinINet + Schannel (`libcurl` `EncryptMessage`/`DecryptMessage`)** to `shield_captures\`, while blocking `api.telegram.org`, `/sendPhoto`, and `geekfiles.to/ban/ban.php`.<br/>5. **VMP Anti-Anti-Debug (`--stealth` + `--freeze-time`):** Scrubs `PEB->BeingDebugged`, `NtGlobalFlag`, and ProcessHeap debug flags; masks `DR0`–`DR7` hardware breakpoints in `NtGetContextThread`; neutralizes `NtSetInformationThread(ThreadHideFromDebugger)`, `IsDebuggerPresent`, `NtQueryInformationProcess`, `NtQuerySystemInformation`, and `GetWindowTextA/W`; clamps debugger-pause timing jumps (>250ms -> 15ms) in `GetTickCount64` & `RtlQueryPerformanceCounter` to prevent `clock-jump` triggers.<br/>6. **IPC & DLL Tracing (`--trace-ipc`):** Logs `NtCreateSection`/`NtOpenSection`, `NtCreateMutant`/`NtOpenMutant`, `OutputDebugStringA/W`, and `LoadLibraryExW`. |
| **Layer 3: Hypervisor Safety Net (QEMU)** | Instant QEMU snapshot rollback (`vm_controller.py snapshot restore r2-ready`) + optional QEMU hypervisor `gdbstub` (`-gdb tcp::1234`) for samples using direct syscalls or Ring-0 drivers (e.g., `b7_515e`). | Recovers from any kernel/direct-syscall bypass in ~3 seconds; hypervisor breakpoints are 100% invisible to Ring-3 & Ring-0 anti-debug. |

---

## Quick Usage Inside AvyVM

### 1. Safe Interactive Debugging with `AvyHook` (`x64dbg`) or `WinDbg` / `cdb`
Run inside an **elevated Command Prompt / PowerShell in AvyVM's Desktop (Session 1)**:
```cmd
"C:\Users\Alex\Tools\AvyWiperShield\AvySafeLaunch.exe" --admin --stealth --freeze-time --pause "C:\Users\Alex\Desktop\B6L Loader [Luancher].exe"
```
1. `AvySafeLaunch` creates the process **SUSPENDED** with all 6 dangerous privileges stripped and queues `AvyWiperShield.dll` as an Early-Bird APC.
2. When it prints `[PAUSE] Attach AvyHook (x64dbg) or WinDbg to PID <PID> NOW`, attach **`AvyHook`** (`x64dbg`) or **`WinDbg`** to that PID.
3. **CRITICAL VMProtect Rule:**
   - **NEVER** place software `INT3` (`0xCC`) breakpoints inside the target `.exe` (`.text`/`.|WZ`) — VMProtect's `vmp-crc` self-check detects modified image bytes!
   - **ALWAYS** use **Hardware Breakpoints (`DR0`–`DR3`, max 4)** inside the target, OR normal breakpoints inside **Windows System DLLs** (`winhttp!WinHttpSendRequest`, `wininet!HttpSendRequestW`, `sspicli!EncryptMessage`, `kernelbase!CreateFileA`, `ntdll!NtWriteFile`).
4. Press `ENTER` in `AvySafeLaunch` to resume the target and debug live!

### 2. Automated Timed Telemetry & Plaintext HTTPS Capture (No Debugger Needed)
```cmd
"C:\Users\Alex\Tools\AvyWiperShield\AvySafeLaunch.exe" --admin --stealth --timeout 25 "C:\Users\Alex\Desktop\B6L Loader [Luancher].exe"
```
- Full event log: `C:\Users\Alex\Desktop\ai work\wiper_shield.log` (override with `AVY_SHIELD_LOG`)
- Decrypted HTTP/HTTPS request & response bodies: `C:\Users\Alex\Desktop\ai work\shield_captures\` (override with `AVY_SHIELD_CAPDIR`)

### 3. Safe Non-Admin Launch (for Payloads That Don't Need Disk Serial Reads)
Omit `--admin` to run in stripped **Medium-IL (`SAFER_LEVELID_NORMALUSER`)**:
```cmd
"C:\Users\Alex\Tools\AvyWiperShield\AvySafeLaunch.exe" --stealth --timeout 15 "C:\path\to\sample.exe"
```

### 4. Dynamic Analysis of DX12 / Internal DLLs (e.g., `Hydra MW3` `b2_81fd`)
Use **`AvyDllHarness.exe`** (deployed as `C:\Users\Alex\Desktop\ai work\b6l_unpacked\hydra_lab\cod.exe`) together with **`AvySafeLaunch.exe --trace-ipc`**:
- `--d3d12`: creates a real DirectX 12 WARP `ID3D12Device` + `ID3D12CommandQueue` + `IDXGISwapChain3` + dummy `CoD` window and pumps real `Present()` frames.
- `--trace-ipc` (`AvyWiperShield v2.3`, **42 hooks**): additionally logs `NtOpenSection`, `NtCreateSection`, `NtOpenMutant`, `NtCreateMutant`, `OutputDebugStringA/W`, and `LoadLibraryExW` to trace shared-memory IPC (`CHALLENGE`/`RESPONSE`), mutexes, debug output, and dynamic DLL loads from inside virtualized code.
- **One-click interactive debugging inside AvyVM:** double-click `C:\Users\Alex\Desktop\ai work\b6l_unpacked\hydra_lab\Debug_Hydra_MW3.bat`, attach **`AvyHook` (`x64dbg`)** or **`WinDbg`** at the `[PAUSE]` prompt (right before `LoadLibraryW`), enable Break-on-DLL-Load or set breakpoints on `ntdll!NtOpenSection` / `wininet!HttpOpenRequestW` / `DllMain` (`+0xA14B8`) / `PresentImpl_hk`, and press `ENTER`.

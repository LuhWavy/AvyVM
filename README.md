# AvyVM — Undetected QEMU/WHPX Malware Lab & AVYHOOK Suite

**AvyVM** is a long-term Windows 10 IoT Enterprise LTSC 2021 malware-analysis and reverse-engineering lab running on a custom-patched **QEMU 11.1.3 (WHPX + SDL2 + slirp)** runtime on Windows hosts, paired with the **AvyVM Control Center** desktop UI, **AVYHOOK** debugger-stealth toolchain, zero-SPICE instant copy/paste + drag-and-drop bridge, offline synced QCOW2 + UEFI snapshots, and a 24-tool MCP server (`avyvm-control`).

> **Scope & Honesty:** All heuristic benchmark scores below (`Al-Khaser v0.82`, `VMAware v2.8.2`, `vm-audit.exe`, `anti-debug-audit.exe`) reflect open-source heuristic checks inside an isolated Windows host (WHPX) setup—not empirical testing against commercial Ring-0 kernel anti-cheats or commercial VMProtect/Themida binaries. Windows Code Integrity remains clean (`testsigning off`; no unsigned kernel drivers).

---

## Key Capabilities

### 1. Custom QEMU 11.1.3 WHPX Runtime (`windows-host/qemu-native/`)
- **Hardware & Firmware Stealth:** `-accel whpx,hyperv=off`, `-cpu qemu64,+aes,hypervisor=off,model-id="Intel(R) Core(TM) i7-9750H CPU @ 2.60GHz"`, patched `hw/smbios/smbios.c` DMTF ordering + Type 4 L1/L2/L3 cache handles, 37 injected OEM SMBIOS tables (48 total `RSMB` structures), `FACP Preferred_PM_Profile = 2` (Mobile), custom `ssdt-thermal.aml` (`PNP0C0B` Fan + `TZ00` ThermalZone), Intel MAC `3c:fd:fe:9a:41:28`, and Intel ICH9 USB 2.0 (`usb-tablet` smooth absolute pointer).
- **`AvyVM` SDL2 UX Patches (`ui/sdl2.c`):**
  - Window titled **`AvyVM - Press K+L (or Ctrl-Alt-G) to unlock mouse`**.
  - **`K+L` Mouse Unlock:** Frees relative & `usb-tablet` grab cleanly without auto re-grabbing on hover until you click back inside the VM window or press `K+L` again.
  - **Direct `SDL_DROPFILE` Capture:** Dropping host files directly onto the QEMU window triggers zero SPICE/vdagent drivers—instead QEMU writes dropped paths to `QEMU_DROP_QUEUE`.

### 2. Zero-Detection Instant Copy/Paste & Drag-and-Drop (`deskbridge` + `auto_sync.py`)
- **`windows-host/qemu/deskbridge/deskbridge.cpp`:** Static Win32 Session 1 helper (`AddClipboardFormatListener` + named pipe `\\.\pipe\AlexDeskBridge`, scheduled at logon via `\UserDeskBridge`, zero VM/SPICE/QEMU strings).
- **`windows-host/qemu/auto_sync.py`:** Automatically launches hidden alongside QEMU (`launch.py`, exiting when QEMU closes via `--watch-pid`).
  - Instant bidirectional Host ↔ VM **text** and **file (`CF_HDROP`)** sync over a persistent SSH relay.
  - Files dropped onto the **AvyVM window** stream directly (`<= 32 MiB` over the open pipe in `256 KiB` frames; `> 32 MiB` / folders via SFTP) onto **`C:\Users\Alex\Desktop`** and stage for `Ctrl+V`.
  - Files copied via host `Ctrl+C`, dropped into `Desktop\VM-Drop`, or dropped onto the Control Center window land in **`C:\Users\Alex\Desktop\ai work\Inbox`** (`Ctrl+V` ready).

### 3. `AVYHOOK` Hardened Debugging & RE Suite (`windows-host/qemu/avyhook/`)
Deployed under `C:\Users\Alex\Tools\AVYHOOK\` inside the guest (with raw `x64dbg` / `DIE` / `PE-bear` / `Procmon` / `ProcessExplorer` / `TCPView` folders removed from disk):
- **`avyhook_scrub.exe`:** Replaces PE `RT_VERSION` (`VS_VERSION_INFO`) across all analysis binaries (`AVYHOOK.exe`, `AVYHOOK_cli.exe`, `AVYHOOK32.exe`, `AVYHOOK_die.exe`, `AVYHOOK_pe.exe`, `AVYHOOK_mon.exe`, `AVYHOOK_exp.exe`, `AVYHOOK_net.exe`) with neutral metadata (`ProductName="AVYHOOK"`, `CompanyName="AvyVM"`, `OriginalFilename="AVYHOOK*.exe"`), clears stale Authenticode security directory entries, and updates PE checksums.
- **`AVYHOOK.dp64` & `AVYHOOK.dp32`:** Native x64dbg/x32dbg plugins that scrub debugger window captions to `AVYHOOK` and perform belt-and-suspenders `PEB.BeingDebugged`, `PEB.NtGlobalFlag`, and `ProcessHeap.Flags`/`ForceFlags` cleanup on `CB_CREATEPROCESS` and `CB_SYSTEMBREAKPOINT`.
- **Session 1 Caption Guard (`deskbridge.exe`):** 500ms `EnumWindows` watcher rewrites visible `AVYHOOK_*` tool captions (Monitor, Explorer, DIE, PE-bear, Net) to `AVYHOOK`.
- **`AVYHOOK_run.exe` + ScyllaHide `[AVYHOOK]`:** Job-breakaway launcher plus tuned `scylla_hide.ini` (`CurrentProfile=AVYHOOK`, `WindowTitle=AVYHOOK`, `NtYieldExecutionHook=0`, `AutostartServer=0`, `IgnoreRange` exceptions).

### 4. Native Rust Host Core & Animated Control Center (`rust-host/` & `control-center/`)
- **`rust-host/crates/avyvm-core`:** Zero-Python native Rust core implementing QMP TCP control + fast pure-Rust PPM-to-PNG screendump encoding, hidden-console OpenSSH/SCP guest orchestration, offline QCOW2 + UEFI snapshot management, Win32 native clipboard/VM-Drop sync daemon (~2 MB RAM), and millisecond PE/entropy/SHA-256 triage.
- **`rust-host/crates/avyvm-cli` (`avyvm.exe`, `1.57 MB`):** Unified native CLI, background `sync` daemon, and JSON-RPC 2.0 stdio **MCP server** (`avyvm mcp`).
- **`rust-host/crates/avyvm-ui` (`avyvm-control-center.exe`, `3.20 MB`):** Multi-threaded async **Axum + Tokio** Control Center desktop app (`X-Control-Token` auth, 30+ API endpoints, 256 MiB drag-and-drop upload, live QMP framebuffer viewer, ScyllaHide configurator, benchmarks, process inspector, RAM dumper, and snapshot manager).
- **Animated Obsidian Glass UI (`control-center/ui/motion.css` & `motion.js`):** 60fps GPU-accelerated ambient aurora & drifting micro-grid, cursor-tracking specular spotlight borders, spring-physics sliding sidebar active pill, staggered card cascades, sonar telemetry pulse rings, live topbar ECG waveform + `RUST CORE v2.0` badge, click ripple bursts, framebuffer capture scanner sweep, holographic drop overlay, and spring countdown toasts.

### 5. `AvyWiperShield v2.4` Safe Dynamic Debugging Suite (`tools/avy-wiper-shield/`)
Built for safely analyzing and dynamically debugging **wiper-protected & VMProtect-packed malware** in real time without modifying a single target image byte (`vmp-crc` safe):
- **`AvySafeLaunch.exe`:** Launches targets `CREATE_SUSPENDED` in Medium-IL (`SAFER_LEVELID_NORMALUSER`) or privilege-stripped `--admin` mode (permanently removing `SeShutdownPrivilege`, `SeLoadDriverPrivilege`, `SeBackupPrivilege`, `SeRestorePrivilege`, `SeManageVolumePrivilege`, `SeTakeOwnershipPrivilege`), injects `AvyWiperShield.dll` via Early-Bird APC before OEP, and supports `--pause` for `AVYHOOK`/`WinDbg` attach.
- **`AvyWiperShield.dll` (up to 45 System-DLL Hooks):** Allows read-only `\\.\PhysicalDrive0` serial queries while blocking all raw disk writes & destructive disk IOCTLs; neutralizes `NtShutdownSystem`, `NtRaiseHardError`, `ExitWindowsEx`, `InitiateSystemShutdownEx`, self-truncation, and Telegram/ban exfiltration; captures plaintext HTTP/HTTPS across **WinHTTP + WinINet + Schannel (`libcurl`)**; scrubs `PEB->BeingDebugged`/`NtGlobalFlag`/heap flags; masks `DR0`–`DR7` in `NtGetContextThread`; clamps debugger-pause timing deltas (`--freeze-time`) in `GetTickCount64` & `RtlQueryPerformanceCounter`; and traces named sections/mutexes/debug strings (`--trace-ipc`).
- **`AvyDllHarness.exe`:** DirectX 12 WARP (`ID3D12Device` + `IDXGISwapChain3`) host harness for safely analyzing internal DX12 DLLs without needing the target game installed. See [tools/avy-wiper-shield/README.md](tools/avy-wiper-shield/README.md).

---

## Verified Benchmark Summary

| Suite | Scope / State | Verified Result | Source / Report |
| :--- | :--- | :--- | :--- |
| **Al-Khaser v0.82 (`--sleep 1`)** | Round 2 hardened QEMU 11.1.3 WHPX (`stealth-mode on`) | **`337 / 345` (`97.68%` clean)**; QEMU `10/10`, VBox `52/52`, VMware `39/39`, WMI SMBIOS/Sensors `14/14` | [docs/08-alkhaser-benchmark-report.md](docs/08-alkhaser-benchmark-report.md) |
| **Al-Khaser (`ANALYSIS_TOOLS` + `QEMU`)** | With `deskbridge.exe` + `AVYHOOK` deployed | **`58 / 58` (`100.0%` clean, `0` bad)** | Live run (`al-khaser.exe`) |
| **Al-Khaser Active Debugging** | `AVYHOOK_cli.exe` + `AVYHOOK.dp64` + ScyllaHide `[AVYHOOK]` (`DEBUG + INJECTION + ANALYSIS_TOOLS`) | **`92 / 95` clean** (3 remaining: `ThreadHideFromDebugger` anti-hook meta-check, `NtYieldExecution`, SSH `ProcessJob`) | Live run + [docs/09-debugging-stealth-and-ai-toolkit.md](docs/09-debugging-stealth-and-ai-toolkit.md) |
| **`anti-debug-audit.exe --json`** | Idle stealth mode (`testsigning off`) | **`0 / 13` detected (`CLEAN_NO_DEBUGGER_INDICATORS`)** | Native audit |
| **`vm-audit.exe --json`** | Native 24-check QEMU WHPX guest audit | **`6 / 24` hard detects** (unchanged across `deskbridge` & `AVYHOOK`) | [verification/](verification/) |

---

## Repository Structure

```text
AvyVM/
├── README.md
├── .gitignore
├── ai-control/                  # VMController, MCP server (avyvm-control), profiles (keys/ gitignored)
├── control-center/              # Loopback HTTP server, chromeless desktop launcher, minimalist dark UI
├── debug-audit/                 # Native anti-debug-audit diagnostic binary source
├── docs/                        # Research, bypass matrix, WHPX analysis & empirical benchmark reports (01..09)
├── guest-hardening/             # Win10 PS 5.1 hardening, optimization & rollback modules
├── kvm-qemu/                    # Experimental Linux 6.x KVM/OVMF/VFIO patchers & XML templates
├── rust-host/                   # Native Rust workspace (avyvm-core, avyvm CLI/MCP/sync, avyvm-control-center Axum UI)
├── tools/avy-wiper-shield/      # AvyWiperShield v2.4, AvySafeLaunch & AvyDllHarness (safe wiper/VMP dynamic debugging)
├── verification/                # Native C++20 24-check vm-audit suite & Python regression tests
└── windows-host/                # QEMU WHPX launcher, snapshot_manager, avyhook/, deskbridge/, auto_sync.py, VBox/VMware/Hyper-V tools
```

---

## Quick Usage (Windows Host)

- **Launch Control Center UI (Rust Core):** Double-click **`AvyVM.lnk`** on Desktop (launches `rust-host\target\release\avyvm-control-center.exe`).
- **Build Rust Host Suite (`avyvm.exe` & `avyvm-control-center.exe`):**
  ```powershell
  cd rust-host; cargo build --release
  ```
- **Start / Stop VM from Desktop:** **`Start AvyVM.bat`** / **`Stop AvyVM.bat`** (`launch.py --stealth --debug-port 5005` auto-starts `auto_sync.py`).
- **Snapshots (VM must be stopped):**
  ```powershell
  python windows-host\qemu\snapshot_manager.py list
  python windows-host\qemu\snapshot_manager.py restore avyvm-ready-avyhook
  ```
- **Shortcuts Inside VM:**
  - Unlock grabbed cursor: **`K+L`** (or `Ctrl+Alt+G`).
  - Drop host files onto the **AvyVM** window -> lands on VM `Desktop` + staged for `Ctrl+V`.
  - Clean snapshot with Brave + Microsoft runtimes + instant sync + `AVYHOOK`: **`avyvm-ready-avyhook`**.

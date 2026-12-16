# AvyVM — Undetected QEMU/WHPX Malware Lab & AVYHOOK Suite

**AvyVM** is a long-term Windows 10 IoT Enterprise LTSC 2021 malware-analysis and reverse-engineering lab running on a custom-patched **QEMU 11.1.3 (WHPX + SDL2 + slirp)** runtime on Windows hosts, paired with the **AvyVM Control Center** desktop UI, **AVYHOOK** debugger-stealth toolchain, zero-SPICE instant copy/paste + drag-and-drop bridge, offline synced QCOW2 + UEFI snapshots, and a 24-tool MCP server (`avyvm-control`).

> **Scope & Honesty:** All heuristic benchmark scores below (`Al-Khaser v0.82`, `VMAware v2.8.2`, `vm-audit.exe`, `anti-debug-audit.exe`) reflect open-source heuristic checks inside an isolated Windows host (WHPX) setup—not empirical testing against commercial Ring-0 kernel anti-cheats or commercial VMProtect/Themida binaries. Windows Code Integrity remains clean (`testsigning off`; no unsigned kernel drivers).

---

## Key Capabilities

### 1. Custom QEMU 11.1.3 WHPX Runtime + Stealth OVMF (`windows-host/qemu-native/`)
- **Hardware & Firmware Stealth + Performance (Round 3 Max-Stealth):** `-accel whpx,hyperv=off`, `-cpu Skylake-Client-noTSX-IBRS,-arat,hypervisor=off,vmx=off,mpx=off,intel-pt=off,level=0x14,family=6,model=158,stepping=10,model-id="Intel(R) Core(TM) i7-9750H CPU @ 2.60GHz"` (full AVX2/FMA/SSE4.2/AES-NI/BMI2/PCID/INVPCID), `-m 8192` (8 GiB), `-smp 12,sockets=1,cores=6,threads=2`, QCOW2 `cache=writeback,discard=unmap,detect-zeroes=unmap,l2-cache-size=16M`, `vgamem_mb=128`, host `ABOVE_NORMAL_PRIORITY_CLASS`, patched `hw/smbios/smbios.c` DMTF ordering + Type 4 clocks/BGA1440/L1-L3 cache handles, 37 injected OEM SMBIOS tables (48 total `RSMB` structures), `FACP Preferred_PM_Profile = 2` (Mobile) + OEM C2/C3 latencies (`101`/`1001`), custom `ssdt-thermal.aml` (`PNP0C0B` Fan + `TZ00` ThermalZone), zero QEMU DSDT/MADT artifacts (`0x0402` removed, `PNP0A06` -> `PNP0C02`, numeric `_UID`s, `DRAC` -> `PDRC`, `PRTP`/`PRTA` -> `PR00`/`AR00`, `LNK`/`GSI` -> `PIR`/`API`, `PHPR` -> `PCHP`, OEM `HPET._STA`, SCI-only MADT IRQ 9 override), Intel MAC `3c:fd:fe:9a:41:28`, Chicony USB HID (`04f2:b604` `usb-tablet`), and paired Intel UHD 630 PCI VGA (`8086:3e9b`) across QEMU `vga-pci.c` and patched OVMF `edk2-x86_64-code.fd` (`patch_ovmf_stealth.py`: `INSYDE` vendor, `ACRSYS` BGRT, matte-graphite `LogoDxe` palette).
- **`AvyVM` SDL2 UX & 144 Hz Display Pacing (`ui/sdl2.c`, `include/ui/console.h`, `hw/display/edid-generate.c`):**
  - Window titled **`AvyVM - Press K+L (or Ctrl-Alt-G) to unlock mouse`**.
  - **144 Hz Host Frame Pacing + 144 Hz EDID:** Lowered QEMU's display refresh interval from `30 ms` (`33 Hz`) / `10 ms` (`100 Hz`) down to **`7 ms` (`~144 Hz`)** and raised `AUO B156HAN08.2` EDID refresh timing to `144 Hz` (`165 Hz` max) for silky-smooth host SDL2 cursor & window updates on high-refresh monitors *(note: Windows `BasicDisplay.sys` internally reports `64 Hz` without physical GPU passthrough, while the host SDL2 window presents up to ~144 Hz)*.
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
- **Monochrome Interactive UI (`control-center/ui/motion.css` & `motion.js`):** Strict matte-graphite monochrome industrial palette (zero neon/AI gradients, zero click-ripple bursts) with a 60fps cursor-reactive physics dot-matrix `<canvas id="bg-field">`, sliding sidebar indicator, smooth framebuffer capture feedback, drag-and-drop overlay, and clean countdown toasts.

### 5. `AvyWiperShield v2.4` Safe Dynamic Debugging Suite (`tools/avy-wiper-shield/`)
Built for safely analyzing and dynamically debugging **wiper-protected & VMProtect-packed malware** in real time without modifying a single target image byte (`vmp-crc` safe):
- **`AvySafeLaunch.exe`:** Launches targets `CREATE_SUSPENDED` in Medium-IL (`SAFER_LEVELID_NORMALUSER`) or privilege-stripped `--admin` mode (permanently removing `SeShutdownPrivilege`, `SeLoadDriverPrivilege`, `SeBackupPrivilege`, `SeRestorePrivilege`, `SeManageVolumePrivilege`, `SeTakeOwnershipPrivilege`), injects `AvyWiperShield.dll` via Early-Bird APC before OEP, and supports `--pause` for `AVYHOOK`/`WinDbg` attach.
- **`AvyWiperShield.dll` (up to 45 System-DLL Hooks):** Allows read-only `\\.\PhysicalDrive0` serial queries while blocking all raw disk writes & destructive disk IOCTLs; neutralizes `NtShutdownSystem`, `NtRaiseHardError`, `ExitWindowsEx`, `InitiateSystemShutdownEx`, self-truncation, and Telegram/ban exfiltration; captures plaintext HTTP/HTTPS across **WinHTTP + WinINet + Schannel (`libcurl`)**; scrubs `PEB->BeingDebugged`/`NtGlobalFlag`/heap flags; masks `DR0`–`DR7` in `NtGetContextThread`; clamps debugger-pause timing deltas (`--freeze-time`) in `GetTickCount64` & `RtlQueryPerformanceCounter`; and traces named sections/mutexes/debug strings (`--trace-ipc`).
- **`AvyDllHarness.exe`:** DirectX 12 WARP (`ID3D12Device` + `IDXGISwapChain3`) host harness for safely analyzing internal DX12 DLLs without needing the target game installed. See [tools/avy-wiper-shield/README.md](tools/avy-wiper-shield/README.md).

---

## Verified Benchmark Summary

| Suite | Scope / State | Verified Result | Source / Report |
| :--- | :--- | :--- | :--- |
| **Al-Khaser v0.82 (`--sleep 1`)** | Round 3 max-stealth QEMU 11.1.3 WHPX + Stealth OVMF (`stealth-mode on`) | **`337 / 345` (`97.68%` clean)**; QEMU `10/10`, VBox `52/52`, VMware `39/39`, WMI SMBIOS/Sensors `14/14`, Tools `48/48` | [docs/08-alkhaser-benchmark-report.md](docs/08-alkhaser-benchmark-report.md) |
| **VMAware v2.8.2** | Official 84-check cross-platform VM fingerprinter | **`4 / 84` (`80 / 84` = `95.24%` clean; `VM brand: Unknown`, `VM type: Unknown`)** — zero QEMU/OVMF/ACPI/device/logo/thread detections | [docs/08-alkhaser-benchmark-report.md](docs/08-alkhaser-benchmark-report.md) |
| **`vm-audit.exe --json`** | Native 24-check QEMU WHPX guest audit | **`3 / 24` hard detects (`19 / 24 PASS`)** — `7/7` CPUID, `6/6` Firmware, `HW-01/02/03`, `OS-01/02` all PASS; only WHPX timing & no-VFIO GPU remain | [verification/](verification/) |
| **Al-Khaser Active Debugging** | `AVYHOOK_cli.exe` + `AVYHOOK.dp64` + ScyllaHide `[AVYHOOK]` (`DEBUG + INJECTION + ANALYSIS_TOOLS`) | **`92 / 95` clean** (3 remaining: `ThreadHideFromDebugger` anti-hook meta-check, `NtYieldExecution`, SSH `ProcessJob`) | Live run + [docs/09-debugging-stealth-and-ai-toolkit.md](docs/09-debugging-stealth-and-ai-toolkit.md) |
| **`anti-debug-audit.exe --json`** | Idle stealth mode (`testsigning off`) | **`0 / 13` detected (`CLEAN_NO_DEBUGGER_INDICATORS`)** | Native audit |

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

## One-Click Fresh Windows Setup (Bring Only Your Win10 LTSC ISO)

Setting up AvyVM on a **brand-new Windows 10/11 PC or laptop** requires **no manual compilation** (QEMU 11.1.3 WHPX, stealth OVMF, Rust Control Center/CLI, `deskbridge`, `AVYHOOK`, `AvyWiperShield`, and audit binaries are auto-downloaded and SHA-256 verified from GitHub Releases `LuhWavy/AvyVM` `v1.0.0-runtime`).

1. Clone this repository:
   ```powershell
   git clone https://github.com/LuhWavy/AvyVM.git
   cd AvyVM
   ```
2. Bring your **Windows 10 IoT Enterprise LTSC 2021 x64 `.iso`** and either:
   - **Double-click `Install-AvyVM.bat`** (opens a file picker for your `.iso`, or drag-and-drop the `.iso` directly onto `Install-AvyVM.bat`), **or**
   - Run from PowerShell:
     ```powershell
     powershell -ExecutionPolicy Bypass -File .\Setup-AvyVM.ps1 -IsoPath "C:\path\to\Win10_IoT_LTSC_2021.iso"
     ```
3. **What happens automatically:**
   - Enables **Windows Hypervisor Platform (WHPX)** (prompts for 1 reboot if newly enabled) and installs **Python 3** / **OpenSSH Client** / **GitHub CLI** if missing.
   - Downloads & verifies `avyvm-runtime-win64.zip` from `LuhWavy/AvyVM` Releases.
   - Generates a fresh device-unique Ed25519 SSH keypair & random guest admin password.
   - Unattendedly installs Windows 10 IoT Enterprise LTSC 2021 into a fresh thin-provisioned QCOW2 disk on custom stealth QEMU 11.1.3, provisions OpenSSH, `guest-hardening`, `deskbridge` (`\UserDeskBridge`), `AVYHOOK` (x64dbg + ScyllaHide `[AVYHOOK]` + DIE + PE-bear + Sysinternals, all PE-scrubbed), `AvyWiperShield v2.4`, and audit tools — with **zero malware (`B6L.exe`-free)**.
   - Shuts down cleanly and captures **one ready, synced snapshot (`avyvm-clean-max`)** with matching UEFI variables, then installs **`Desktop\AvyVM.exe`** + **`Desktop\AvyVM\`**.

---

## Quick Usage & Multi-Device Portability (PC / Smaller Laptop)

- **Launch Control Center UI (Native Rust GUI):** Double-click **`Desktop\AvyVM.exe`** (zero console window flash, embedded icon, single-instance reuse).
- **Desktop Layout:** Only **`Desktop\AvyVM.exe`** + **`Desktop\AvyVM\`** (`VM-Drop`, `VM-Downloads`, `Project`, `Scripts`).
- **Auto-Adaptive Hardware Scaling (`launch.py`):** Automatically scales guest RAM (`12 GiB` on >=28 GiB PCs, `8 GiB` on 16 GiB, `6 GiB` on 12 GiB, `4 GiB` on 8 GiB laptops), matches authentic Intel CPU SKU & thread count (`i7-9750H` 12T / `i5-9300H` 8T / `i5-7300HQ` 4T -> zero `VMAware THREAD_MISMATCH`), regenerates matching SMBIOS Type 7/20 tables, and adapts WHPX CPU flags for both **Intel and AMD Ryzen** hosts.
- **Move to Another PC or Smaller Laptop:**
  1. Power off AvyVM and export the complete self-contained bundle (repo + QEMU 11.1.3 + QCOW2 disks + SSH keys + Rust binaries) onto a USB SSD or shared folder:
     ```powershell
     .\Export-Portable-Bundle.ps1 -Destination "E:\AvyVM-Portable"
     ```
  2. Copy that folder onto your other PC or laptop and run once:
     ```powershell
     powershell -ExecutionPolicy Bypass -File .\Setup-AvyVM.ps1
     ```
     *(Checks WHPX/Python/OpenSSH, locks SSH key ACLs to the new Windows user, verifies relative QCOW2 backing path, generates device-matched SMBIOS tables, and installs `Desktop\AvyVM.exe` + `Desktop\AvyVM\`.)*
- **Build Rust Host Suite (`avyvm.exe` & `avyvm-control-center.exe`):**
  ```powershell
  cd rust-host; cargo build --release
  ```
- **Snapshots (VM must be stopped):**
  ```powershell
  rust-host\target\release\avyvm.exe snapshot list
  rust-host\target\release\avyvm.exe snapshot restore avyvm-clean-max
  ```
- **Shortcuts Inside VM:**
  - Unlock grabbed cursor: **`K+L`** (or `Ctrl+Alt+G`).
  - Drop host files onto the **AvyVM** window -> lands on VM `Desktop` + staged for `Ctrl+V`.
  - Clean B6L-free max-stealth + performance snapshot: **`avyvm-clean-max`**.

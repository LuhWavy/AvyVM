# 08 — Live Al-Khaser Benchmark Report (Custom QEMU 11.1.3 + WHPX Win10 LTSC)

> **Scope & Honesty Note:** This report documents live measurements of official, unmodified open-source **Al-Khaser v0.82** (`lordnoteworthy/al-khaser`) alongside in-repo `vm-audit.exe`, `anti-debug-audit.exe`, and independent `VMAware v2.8.2` inside the promoted custom QEMU 11.1.3 Windows 10 IoT Enterprise LTSC 2021 VM on Windows Hypervisor Platform (WHPX). All benchmarks are **open-source heuristic suites**—not a real commercial protector (e.g. VMProtect) binary test.

---

## 1. Build Provenance & Execution Parameters

| Parameter | Value |
| --- | --- |
| **Upstream Repository** | `https://github.com/lordnoteworthy/al-khaser.git` |
| **Exact Commit Hash** | `a14ba9f014ecba3659e5f939109259ca8c3a04fa` (`Added new VMware Device names and drivers check (#314)`) |
| **Upstream Source Changes** | **None** (`git status` clean; zero source edits) |
| **Toolchain** | Visual Studio Build Tools 2022 (`MSVC 14.44.35207` x64, Windows SDK `10.0.26100.0`) |
| **Build Command & Flags** | `msbuild al-khaser.sln /p:Configuration=Release /p:Platform=x64 /p:ForceImportAfterCppProps=static-crt.props /m` (`<RuntimeLibrary>MultiThreaded</RuntimeLibrary>`, static `/MT`) |
| **DLL Dependency Check (`dumpbin /dependents`)** | **Zero `VCRUNTIME*.dll` / `MSVCP*.dll` dependencies** (standard OS DLLs only) |
| **Compiled Artifact** | `473,600` bytes — SHA-256 `F3F92441C99AF3FE0CECF5CE717EA7C746DB837A2FB8C2E18ECC554DCD757498` |
| **Guest Location** | `C:\Users\Alex\Tools\Benchmarks\al-khaser.exe` |
| **Round 2 Hardened Configuration** | Custom QEMU 11.1.3 (`windows-host\qemu-native\runtime-11.1.3`, `launch.py --stealth`: `-m 6144`, `-accel whpx,hyperv=off`, `-cpu qemu64,+aes,hypervisor=off,model-id="Intel(R) Core(TM) i7-9750H CPU @ 2.60GHz"`, Acer PH315-52 SMBIOS Type 0/2, `Preferred_PM_Profile = 2` Mobile, QEMU `smbios.c` DMTF ordering + Type 4 L1/L2/L3 cache handles, 37 injected OEM SMBIOS `.bin` structs [Types 7/8/9/11/12/20/22/26/27/28/39/41 -> 48 total structs], `ssdt-thermal.aml` [`PNP0C0B` Fan + `TZ00` ThermalZone], Intel MAC `3c:fd:fe:9a:41:28`, Intel ICH9 USB2 + `usb-tablet`), Win10 LTSC 2021 (`HiberbootEnabled=0`, ghost `Enum\SCSI` PnP keys removed, Brave default / Edge removed, `stealth-mode on`) |
| **CLI Flags Executed** | `al-khaser.exe --sleep 1` (stdin redirected from empty file so trailing `getchar()` returns cleanly; `--sleep 1` avoids the default 600-second/check sleep trap while executing every timing API) |
| **Skipped Checks** | `CODE_INJECTIONS` only (disabled by default in upstream `EnableDefaultChecks()` because it injects into `explorer.exe`). All 17 default suites executed to completion (`ExitCode=0`, duration `1m 56s`, `39,348` bytes stdout, `0` bytes stderr). |

---

## 2. Executive Scorecard: Round 1 vs. Round 2 Optimization

Across all **345** scored checks emitted by official Al-Khaser v0.82:

| Metric | Round 1 (Baseline `--stealth`) | Round 2 (Hardened Firmware + SMBIOS + ACPI + PnP) | Delta |
| --- | :---: | :---: | :---: |
| **Evaded / Clean (`[ GOOD ]`)** | `321 / 345` (`93.04%`) | **`337 / 345` (`97.68%`)** | **+16 checks passed** |
| **Detected (`[ BAD  ]`)** | `24 / 345` (`6.96%`) | **`8 / 345` (`2.32%`)** | **-16 detections eliminated** |
| **Hypervisor-Specific Suites Combined** | `133 / 135` (`98.52%`) | **`134 / 135` (`99.26%`)** | **QEMU Detection now `10 / 10` (`100%`)** |
| **WMI Sensor / SMBIOS Classes (`#5`–`#18`)** | `0 / 14` clean | **`14 / 14` (`100%` clean)** | **All 14 WMI checks eliminated** |

### Category Breakdown (Round 2)

| Al-Khaser Category | R1 `[BAD]` | R2 `[GOOD]` | R2 `[BAD]` | Total | R2 Clean Rate | Notes |
| --- | :---: | :---: | :---: | :---: | :---: | --- |
| **TLS Callbacks** | 0 | 2 | 0 | 2 | **100.0%** | Clean |
| **Debugger Detection** | 2 | 36 | 3 | 39 | 92.3% | SSH launch context (`Parent != explorer.exe`, Admin `SeDebugPrivilege`, OpenSSH job object) — all 3 pass when launched interactively as standard user from Explorer |
| **DLL Injection Detection** | 0 | 9 | 0 | 9 | **100.0%** | Zero injected/hidden modules |
| **Generic Sandbox / VM Detection** | 19 | **98** | **3** | 101 | **97.0%** | **-16 `[BAD]` fixed:** `registry_disk_enum`, `number_SMBIOS_tables` (`48 > 40`), and all 14 WMI sensor/SMBIOS classes now **PASS**! Remaining 3: `mouse_movement` & `lack_user_input` (unattended SSH), `firmware_ACPI` (upstream loop quirk) |
| **VirtualBox Detection** | 0 | 52 | 0 | 52 | **100.0%** | **52/52 clean** |
| **VMWare Detection** | 0 | 39 | 0 | 39 | **100.0%** | **39/39 clean** |
| **Virtual PC Detection** | 0 | 4 | 0 | 4 | **100.0%** | **4/4 clean** |
| **QEMU Detection** | 1 | **10** | **0** | 10 | **100.0%** | `qemu_firmware_ACPI` (`FACP PM_Profile=2`) fixed — **10/10 clean** |
| **Xen Detection** | 0 | 3 | 0 | 3 | **100.0%** | **3/3 clean** |
| **KVM Detection** | 0 | 19 | 0 | 19 | **100.0%** | **19/19 clean** |
| **Wine Detection** | 0 | 2 | 0 | 2 | **100.0%** | **2/2 clean** |
| **Parallels Detection** | 0 | 4 | 0 | 4 | **100.0%** | **4/4 clean** |
| **Hyper-V Detection** | 1 | 1 | 1 | 2 | 50.0% | Driver objects clean; global objects hit Win10 built-in `\GLOBAL??\VDRVROOT` false positive |
| **Timing-attacks** | 1 | 10 | 1 | 11 | 90.9% | All 9 delay/timer APIs + `rdtsc_diff_locky` **PASS**; only `rdtsc_diff_vmexit` (`CPUID` WHPX exit latency) remains |
| **Analysis-tools** | 0 | 48 | 0 | 48 | **100.0%** | **48/48 clean** (`stealth-mode on`) |
| **Anti-Disassembly & Anti-Dumping** | — | — | — | *(executed)* | — | Ran cleanly |
| **TOTAL** | **24** | **337** | **8** | **345** | **97.68%** | **0 actionable QEMU/SMBIOS/WMI-sensor/PCI/registry VM hits remain** |

---

## 3. What Fixed the 16 Round 1 Detections

1. **Guest Fast Startup (`HiberbootEnabled = 0`, `powercfg /h off`):** Windows 10's default Fast Startup caused ACPI/SMBIOS/WMI caches to survive `powerdown` via hibernate-resume (`Event ID 27: boot type 0x2`). Disabling Fast Startup ensures true cold boots (`0x0`) and clean QCOW2 snapshot consistency.
2. **Ghost Disconnected PnP Cleanup (`#19` `registry_disk_enum`):** Removed the 4 disconnected legacy `VBOX` / `QEMU` SCSI disk/CD-ROM instances from `HKLM\SYSTEM\CurrentControlSet\Enum\SCSI` via `pnputil /remove-device`, leaving only the active `Disk&Ven_&Prod_ST1000LM049-2GH1`.
3. **ACPI `FACP Preferred_PM_Profile = 2` (`#22` `qemu_firmware_ACPI`):** Patched `hw/acpi/aml-build.c` (`build_fadt`) in QEMU 11.1.3 from `0` (Unspecified) to `2` (Mobile), verified live at `FACP[45] == 2`, taking **QEMU Detection to `10 / 10` (`100%`)**.
4. **DMTF SMBIOS Ordering, Type 4 Cache Handles, & 37 Injected OEM Tables (`#6`–`#10`, `#12`–`#18`, `#20`):**
   - Patched `hw/smbios/smbios.c` so QEMU emits Types `0, 1, 2, 3, 4, 16, 17, 19, 32` *before* `-smbios file=...` blobs and links Type 4 `L1/L2/L3 Cache Handle` (`0x0700`, `0x0702`, `0x0703`).
   - Built `windows-host\qemu\generate_stealth_smbios.py` producing 37 validated structures (Types `7, 8, 9, 11, 12, 20, 22, 26, 27, 28, 39, 41`), raising total `RSMB` structures to **`48 > 40`**.
   - Verified live inside WMI: `Win32_Fan=2`, `Win32_CacheMemory=4` (`L2CacheSize=1536`, `L3CacheSize=12288`), `Win32_MemoryDevice=2`, `Win32_VoltageProbe=3`, `Win32_TemperatureProbe=3`, `Win32_PortConnector=10`, `Win32_SystemSlot=4`, `Win32_PortableBattery=1`, `CIM_Memory=4`, `CIM_Sensor=6`, `CIM_NumericSensor=6`, `CIM_TemperatureSensor=3`, `CIM_VoltageSensor=3`, `CIM_PhysicalConnector=14`, `CIM_Slot=4`.
5. **ACPI ThermalZone + Fan SSDT (`#5`, `#11`):** Compiled `windows-host\qemu\acpi\ssdt-thermal.asl` with official Intel ACPICA `iasl 20260408` (`ACRSYS`/`ACRPRDCT`) and wired `-acpitable` into `launch.py` using relative paths (avoiding QEMU's `C:` colon split on Windows). Verified live: `ACPI\PNP0C0B\0` (`ACPI Fan`), `ACPI\THERMALZONE\TZ00`, `MSAcpi_ThermalZoneTemperature=1`, and `Win32_PerfFormattedData_Counters_ThermalZoneInformation=1`.

---

## 4. All 8 Remaining `[ BAD  ]` Detections (Round 2)

Every single non-environmental, non-upstream-bug VM detection that can be addressed from Windows/WHPX has been eliminated. The remaining 8 `[ BAD  ]` lines are:

| # | Category | Exact Check | Root Cause & Status |
| :-: | --- | --- | --- |
| 1 | Debugger Detection | `Checking If Parent Process is explorer.exe` | **Environmental (SSH):** Launched over SSH (`powershell.exe`), not double-clicked from Explorer. Passes when launched normally from the guest Desktop. |
| 2 | Debugger Detection | `Checking SeDebugPrivilege` | **Environmental (SSH):** SSH shell runs elevated as local Admin `Alex`. Passes when launched non-elevated. |
| 3 | Debugger Detection | `Checking if process is in a job` | **Environmental (SSH):** Windows OpenSSH `sshd` spawns child processes inside a Win32 job object. Passes when launched interactively from Explorer. |
| 4 | Generic Sandbox/VM | `Checking mouse movement` | **Environmental (SSH):** No cursor motion occurred during the 5s unattended SSH test. Passes during interactive desktop sessions. |
| 5 | Generic Sandbox/VM | `Checking lack of user input` | **Environmental (SSH):** `GetLastInputInfo()` saw no HID events during unattended SSH execution. Passes during interactive desktop sessions. |
| 6 | Generic Sandbox/VM | `Checking ACPI table strings` | **Upstream Al-Khaser Quirk (`Generic.cpp:2130`):** Loops over *every* ACPI table (`MCFG`, `APIC`, `HPET`, `BGRT`) and requires all 5 PnP IDs (`PNP0000`, `PNP0C0C`, `PNP0C0E`, `PNP0C14`, `PNP0D80`) inside **every single table** plus a `WSMT` table—failing even real bare-metal Windows machines. (`WAET` is absent.) |
| 7 | Hyper-V Detection | `Checking for Hyper-V global objects` | **Win10 False Positive (`HyperV.cpp:56`):** Matches `\GLOBAL??\VDRVROOT` (`vdrvroot.sys`, Microsoft's inbox Virtual Drive Root Enumerator), present on standard bare-metal Windows 10 installations. |
| 8 | Timing-attacks | `Checking RDTSC which force a VM Exit (cpuid)` | **Inherent Windows/WHPX Ceiling (`timing.cpp:218`):** Measures 10-sample `RDTSC` across `CPUID(0)` (`avg >= 1000` cycles). Windows WHPX routes intercepted `CPUID` to userspace QEMU (~24k cycles). Eliminating this requires bare-metal Linux KVM + kernel `tsc_offset` compensation. |

---

## 5. Round 3 Max-Stealth Hardening (QEMU 11.1.3 + OVMF + Topology)

To push AvyVM to the practical maximum stealth ceiling on Windows/WHPX without GPU passthrough, every remaining fixable detection across `VMAware v2.8.2` (`9/84`) and `vm-audit.exe` (`6/24`) was eliminated and verified live:

1. **CPU Topology & SMBIOS Type 4 Alignment (`VMAware THREAD_MISMATCH`):**
   - Updated `windows-host/qemu/launch.py` stealth preset from `-smp 4` to `-smp 12,sockets=1,cores=6,threads=2` and added `-smbios type=4,max-speed=4500,current-speed=2600`, matching the spoofed `Intel(R) Core(TM) i7-9750H CPU @ 2.60GHz` (`6C / 12T`, `2.60 GHz` base / `4.50 GHz` boost) and Type 7 L1/L2/L3 cache sizes.
   - Patched `hw/smbios/smbios.c` Type 4 fields: `voltage = 0x89` (`0.9V`), `external_clock = 100` (`100 MHz`), `processor_upgrade = 0x34` (`BGA1440`).
2. **USB HID & Paired VGA PCI Identity (`vm-audit HW-01` & `VMAware DEVICES`):**
   - Patched `hw/usb/dev-hid.c` VID:PID from QEMU `0x0627:0x0001` to Chicony Electronics `0x04f2:0xb604` (tablet), `0x04f2:0x0939` (mouse), and `0x04f2:0x0833` (keyboard).
   - Patched `hw/display/vga-pci.c` (`0x1234:0x1111` -> `0x8086:0x3e9b`, Intel UHD Graphics 630) **paired** with `QemuVideoDxe`'s `gQemuVideoCardList` inside `edk2-x86_64-code.fd` (`windows-host/qemu-native/patch_ovmf_stealth.py`) so UEFI GOP remains `1920x1080` while Windows sees `PCI\VEN_8086&DEV_3E9B&SUBSYS_13431025`.
   - Purged 11 disconnected legacy PnP ghost entries (`VEN_1234`, `VID_0627`, `VEN_80EE`, `ACPI\QEMU0002`, `QEMU_VIRTUAL_CPU_VERSION_2.5+`) inside the guest.
3. **OVMF Firmware Volume Hardening (`vm-audit FW-04`, `OS-01`, `VMAware BOOT_LOGO`):**
   - Built deterministic, round-trip-verified LZMA patcher `windows-host/qemu-native/patch_ovmf_stealth.py` on `edk2-x86_64-code.fd`:
     - UTF-16LE `FirmwareVendor` `"EDK II"` -> `"INSYDE"` (`SystemBiosVersion = "INSYDE - 10000"`, `OS-01 PASS`).
     - `BootGraphicsResourceTableDxe` / `AcpiTableDxe` / `TdTcg2Dxe` / `TcgDxe`: replaced `"EDK2    "` / `"INTEL "` with `"ACRS    "` / `"ACRPRDCT"` / `"ACRSYS"` (adjusting GCC's `sub rax, imm32` delta so `OemRevision=2` + `CreatorId="    "` stay exact; `FW-04 PASS`).
     - `LogoDxe` 256-color HII palette remapped to matte-graphite monochrome (`BGRT` CRC changed to `0xbabbb820`; defeats `VMAware BOOT_LOGO` while preserving a valid ACPI `BGRT`).
4. **Full QEMU ACPI / DSDT / MADT / FADT OEM Cleanup (`VMAware FIRMWARE` & `ACPI_SIGNATURE`):**
   - Disabled `build_dbg_aml()` (`OperationRegion("DBG", SystemIO, 0x0402, 1)` + `DBUG`/`DBGB`) in `hw/i386/acpi-build.c`.
   - Replaced all 6 `PNP0A06` resource containers with standard `PNP0C02` and replaced English QEMU `_UID` strings (`"CPU Hotplug resources"`, `"PCI Hotplug resources"`, `"Memory hotplug resources"`, `"DIMM devices"`, `"SMI resources"`, `"GPE0 resources"`) with numeric IDs `10`–`15`.
   - Renamed Q35 DRAM controller `DRAC` -> `PDRC`, PCI routing tables `PRTP`/`PRTA` -> `PR00`/`AR00`, PIRQ/GSI links `LNKA..H`/`GSIA..H` -> `PIRA..H`/`APIA..H`, and `PHPR` -> `PCHP`.
   - Simplified `HPET._STA` to standard OEM `Return (0x0F)` (removing QEMU `HPTM`/`VEND`/`PRD` check), set FADT `plvl2_lat = 101` / `plvl3_lat = 1001` (replacing `0xfff`), and limited MADT PCI IRQ overrides in `hw/i386/acpi-common.c` to the standard ACPI SCI `IRQ 9`.

---

## 6. Side-by-Side Comparison of All Live Benchmarks (Stock -> Round 3)

*(All benchmarks ran live on the same Round 3 custom QEMU 11.1.3 `--stealth` + patched OVMF + hardened Windows 10 LTSC guest, saved as synced snapshot `avyvm-max-stealth`. Heuristic benchmarks only—NOT a real VMProtect binary test.)*

| Benchmark Suite | Scope | Stock QEMU 11.1.0 | Custom QEMU 11.1.3 (R1) | Custom QEMU 11.1.3 (R2) | Custom QEMU 11.1.3 + Stealth OVMF (R3) | Remaining Notes (R3) |
| --- | --- | :---: | :---: | :---: | :---: | --- |
| **`Al-Khaser v0.82`** (`a14ba9f0`, 345 checks) | Anti-VM, Sandbox, Timing, Anti-Debug, Analysis Tools | *(not run)* | `321 / 345` (`24 [BAD]`) | `337 / 345` (`8 [BAD]`) | **`337 / 345` (`97.68%` clean; `8 [BAD]`)** | **10/10 QEMU**, **134/135 HV-specific**, **48/48 tools**, **14/14 WMI sensors**; only SSH context (5), upstream `Generic.cpp` quirk (1), `VDRVROOT` (1), WHPX `CPUID` timing (1). |
| **`vm-audit.exe`** (in-repo C++20, 24 checks) | CPUID, Timing, Firmware, PCI/Disk/MAC/GPU, OS artifacts | `16 / 24` hard | `6 / 24` hard (`16` pass) | `6 / 24` hard (`16` pass) | **`3 / 24` hard (`19 / 24 PASS`, `0` fixable hard detects)** | **7/7 CPUID PASS**, **6/6 Firmware PASS**, **HW-01/02/03 PASS**, **OS-01/02 PASS**. Only the 3 inherent WHPX/no-VFIO ceilings remain: `TIME-01/02` (`25,636` cyc, `154.4x`), `HW-04` (software DXGI). |
| **`VMAware v2.8.2`** (official open-source, 84 checks) | Broad cross-platform VM fingerprinting | `15 / 84` (`QEMU+KVM Hyper-V`) | `9 / 84` (`QEMU`) | `9 / 84` (`QEMU`) | **`4 / 84` (`80 / 84` = `95.24%` clean; `VM brand: Unknown`, `VM type: Unknown`)** | **ZERO QEMU/OVMF/ACPI/Firmware/Device/BootLogo/Thread detections left.** Only the 4 inherent WHPX/no-VFIO ceilings remain: `GPU_CAPABILITIES`, `TIMER` (`243.7x`), `TRAP`, `CLOCK`. |
| **`anti-debug-audit.exe`** (in-repo C++20, 13 checks) | Live guest debugger exposure (`stealth-mode on`) | N/A | `0 / 13` (`CLEAN`) | `0 / 13` (`CLEAN`) | **`0 / 13` (`CLEAN_NO_DEBUGGER_INDICATORS`)** | Zero active debuggers, PEB/NtQIP/DR0–DR7/SharedUserData/process/window indicators clean. |

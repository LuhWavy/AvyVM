# VMProtect (3.x – 3.10.x) Anti-VM & Virtualization Detection Deep Dive

**Owner:** `res-vmp` (VMProtect Anti-VM Specialist)  
**Target Scope:** VMProtect 3.3.x through 3.8.x / 3.9.x / 3.10.x (`Virtualization Tools` loader check & `VMProtectIsVirtualMachinePresent`), VM-exit timing side channels used by VMP and VMP-protected applications, comparative analysis against Themida / WinLicense 3.x, and actionable engineering requirements for full evasion.

---

## 1. Architectural Overview & Version Evolution

### 1.1 Entry Surfaces in VMProtect
VMProtect exposes virtualization detection through two primary runtime paths (plus a closely related hardware-fingerprinting path):

1. **Packer / Loader Pre-OEP Check (`Virtualization Tools` protection option):**
   - Implemented in VMProtect's runtime loader stub (`runtime/loader.cc` in VMP 3.x architecture).
   - Executes **before** control reaches the Original Entry Point (OEP).
   - When triggered, displays the configurable error message (default: `"Virtualization Tools Found"`) or terminates/aborts execution depending on build configuration.
2. **SDK Runtime API (`VMProtectIsVirtualMachinePresent()`):**
   - Exported via `VMProtectSDK32.dll` / `VMProtectSDK64.dll` and routed internally to `Core::IsVirtualMachinePresent()` / `ExportedIsVirtualMachinePresent` (`runtime/core.cc`).
   - Signature: `bool VMProtectIsVirtualMachinePresent(void);`
   - Returns `true` if a supported hypervisor, virtual machine, or sandbox (explicitly documented by VMPSoft as VMware, Virtual PC, VirtualBox, Sandboxie, plus KVM/QEMU/Parallels/Xen/Hyper-V guest checks) is detected; returns `false` otherwise so the protected application can implement custom responses (silent crash, telemetry, corrupted state, or graceful exit).
3. **Hardware ID Fingerprinting (`VMProtectGetCurrentHWID()`):**
   - Not strictly an anti-VM check, but queries overlapping hardware sources (`CPUID` processor signature, SMBIOS/motherboard identifiers, disk serial numbers, and NIC MAC addresses via `GetAdaptersInfo`). Inconsistent or generic virtual hardware values can expose VM cloning or trigger license-binding anomalies.

### 1.2 Anti-Hook & Stealth Execution Mechanics (VMP 3.6+)
As documented in reverse-engineering analyses of VMProtect 3.6+ (e.g., Hendrik Eckardt / *cyber.wtf*, *"Defeating VMProtect's Latest Tricks"*), VMProtect does **not** trust user-mode Win32 wrappers or potentially hooked `ntdll.dll` exports:

- **Fresh Disk Mapping of `ntdll.dll`:** VMProtect maps an unhooked copy of `ntdll.dll` directly from disk using the native sequence:
  1. `NtQueryVirtualMemory` (locate image path)
  2. `NtOpenFile` (open `\SystemRoot\System32\ntdll.dll`)
  3. `NtCreateSection` (with `SEC_IMAGE_NO_EXECUTE` to avoid standard image-load callbacks / execution hooks)
  4. `NtMapViewOfSection`
- **Direct Syscall Number (SSN) Extraction:** VMProtect parses the freshly mapped disk image of `ntdll.dll` to extract raw syscall numbers (matching the `mov eax, <SSN>` stub pattern) and executes native syscalls directly (e.g., `NtQuerySystemInformation` class `0x4C` instead of calling `kernel32!GetSystemFirmwareTable`).
- **Bytecode Virtualization:** Both the check logic and its string comparisons are compiled into VMProtect's custom stack-based virtual machine bytecode (`.vmp` sections), defeating naive static string scanning and simple IAT hooks.
- **Implication for Stealth Engineering:** Ring-3 API hooking (MinHook, Frida, ScyllaHide on `GetSystemFirmwareTable`) is fragile and bypassed by VMP 3.6+ direct syscalls. True, durable stealth **must** sanitize data at the **hypervisor, firmware (OVMF/SMBIOS/ACPI), and kernel** layers so the OS itself reports authentic bare-metal values to every syscall.

### 1.3 Version Evolution (VMP 3.3 – 3.10.x)
Verified across VMP 3.5.1 runtime analysis, *cyber.wtf* (3.6+), and Ivan Kozlovsky's *KozVM* version-profiled research (profiles `331`, `340`, `350`, `360`, `380`, `394`, `3101`):

| VMP Version Range | Key Anti-VM Behavior & Changes |
| :--- | :--- |
| **3.3.x – 3.5.x** | Core `CPUID` leaf `0x1` (`ECX[31]`) + `0x40000000` hypervisor vendor checks; Hyper-V root partition exemption via `0x40000003` (`CreatePartitions`); `SbieDll.dll` Sandboxie check; basic firmware/registry/driver checks. |
| **3.6.x – 3.8.x** | Expanded raw firmware scanning via direct syscall `NtQuerySystemInformation(SystemFirmwareTableInformation)` for `'RSMB'` and `'FIRM'` (`0xC0000` / `0xE0000`); fresh `ntdll.dll` disk mapping (`SEC_IMAGE_NO_EXECUTE`); Trap Flag (`EFLAGS.TF`) + `CPUID`/`RDTSC` exception-EIP check (catching VirtualBox `< 7.0.4`). Notably, in 3.6.0–3.8.0, satisfying the Hyper-V root-partition `CPUID` path could bypass secondary firmware scans. |
| **3.9.x – 3.10.x** | Hardened independent execution: the firmware scanner (`RSMB`/`FIRM`/`ACPI`) and `SbieDll.dll` checks execute **independently** even if the `CPUID` check clears or reports a Hyper-V root partition. Anti-debug/timing routines received incremental refinements (e.g., 3.9.1 `"Improved antidebug"`). |

### 1.4 Rigorous Fact vs. Myth Separation
To prevent wasted engineering effort or false confidence, distinguish **native VMProtect checks** from **ecosystem checks** frequently bundled in VMP-protected software:
- **Verified Native to VMProtect (`loader.cc` / `core.cc`):** `CPUID` hypervisor bit + `0x40000000` vendor string + `0x40000003` Hyper-V root partition check; `NtQuerySystemInformation(0x4C)` raw firmware scans (`RSMB`, `FIRM`, `ACPI`); `SbieDll.dll` module check; Trap Flag + `CPUID`/`RDTSC` single-step EIP check; `RDTSC` timing deltas (anti-debug / emulation slowdown); common VMware/VBox guest driver/device markers.
- **Not Native to VMP's `IsVirtualMachinePresent` (but common in VMP-protected apps, anti-cheats, VMAware, Al-Khaser, and Themida):** `FYL2X`/`F2XM1`-vs-`CPUID` timing ratio tests, `APERF`/`MPERF` drift checks, WMI thermal zone/fan absence probes, PCI Vendor ID enumeration (`0x1AF4`, `0x1B36`, `0x15AD`, `0x80EE`), and VMware I/O backdoor port `0x5658`. A Tier-1 undetected VM must defeat **both** native VMP checks and the surrounding anti-VM ecosystem.

---

## 2. CPUID Detection Vectors

### 2.1 Leaf `0x00000001` — Hypervisor Present Bit
- **Instruction:** `CPUID` with `EAX = 0x00000001`.
- **Target Bit:** `ECX` Bit 31 (`0x80000000`).
- **Architectural Meaning:** Reserved as `0` on all bare-metal Intel and AMD processors; set to `1` by hypervisors to advertise virtualization presence to guest operating systems.
- **VMP Logic:** Tests `ECX & 0x80000000`. If `0`, VMP proceeds to firmware and artifact checks (especially in VMP 3.9+ where firmware checks always run). If `1`, VMP immediately inspects the `0x40000000` hypervisor range.

### 2.2 Hypervisor Reserved Range (`0x40000000` – `0x400000FF`)
Both Intel and AMD reserve `0x40000000`–`0x400000FF` exclusively for software/hypervisor interfaces.

- **Leaf `0x40000000` (Hypervisor Vendor Signature):**
  - `EAX`: Maximum supported hypervisor CPUID leaf (e.g., `0x40000001` for basic KVM, `0x40000006`+ for Hyper-V).
  - **`EBX:ECX:EDX`** (12-byte ASCII vendor string — **note register order is `EBX`, `ECX`, `EDX`**, unlike Leaf `0x0` which uses `EBX`, `EDX`, `ECX`).

| Hypervisor | Exact 12-Byte ASCII Signature (`EBX:ECX:EDX`) | Little-Endian Hex (`EBX`, `ECX`, `EDX`) |
| :--- | :--- | :--- |
| **Microsoft Hyper-V** | `"Microsoft Hv"` | `0x7263694D`, `0x666F736F`, `0x76482074` |
| **VMware** | `"VMwareVMware"` | `0x61774D56`, `0x4D566572`, `0x65726177` |
| **Oracle VirtualBox** | `"VBoxVBoxVBox"` | `0x786F4256`, `0x786F4256`, `0x786F4256` |
| **Linux KVM** | `"KVMKVMKVM\0\0\0"` | `0x4B4D564B`, `0x564B4D56`, `0x0000004D` |
| **Xen** | `"XenVMMXenVMM"` | `0x566E6558`, `0x65584D4D`, `0x4D4D566E` |
| **Parallels** | `"prl hyperv  "` (or `" lrpepyh vr "`) | `0x206C7270`, `0x65707968`, `0x20207672` |
| **QEMU TCG** | `"TCGTCGTCGTCG"` | `0x54474354`, `0x43544743`, `0x47435447` |
| **FreeBSD bhyve** | `"bhyve bhyve "` | `0x76796862`, `0x68622065`, `0x20657679` |
| **ACRN** | `"ACRNACRNACRN"` | `0x4E524341`, `0x4E524341`, `0x4E524341` |

- **Leaf `0x40000001` (Hypervisor Interface Identification):**
  - On Hyper-V / KVM-with-Hyper-V-enlightenments, `EAX` returns `0x31237648` (`"Hv#1"`). Enabling Hyper-V enlightenments (`<hyperv>`) in KVM without hiding them exposes both `0x40000000` (`"Microsoft Hv"` or custom vendor_id) and `0x40000001` (`"Hv#1"`).

### 2.3 VMP's Critical Hyper-V Root Partition Exemption (`CPUID` Leaf `0x40000003`)
Modern Windows 10/11 bare-metal hosts routinely enable **VBS (Virtualization-Based Security), HVCI (Memory Integrity), Hyper-V, or WSL2**. When active, the physical host OS itself runs inside the Hyper-V **root (parent) partition**, causing `CPUID[1].ECX[31] == 1` and `CPUID[0x40000000] == "Microsoft Hv"` on bare metal.

To avoid massive false positives on legitimate Windows machines, VMProtect implements a specific Hyper-V privilege check per the **Microsoft Hypervisor Top-Level Functional Specification (TLFS)**:
1. Confirm `CPUID[1].ECX[31] == 1`.
2. Confirm `CPUID[0x40000000]` returns `"Microsoft Hv"`.
3. Execute `CPUID` with `EAX = 0x40000003` (Hypervisor Feature Identification), where `EAX` = `HV_PARTITION_PRIVILEGE_MASK[31:0]` and `EBX` = `HV_PARTITION_PRIVILEGE_MASK[63:32]`:
   - **`EBX` Bit 0 (`CreatePartitions`, Bit 32 of mask):** Set (`1`) **only** in the Hyper-V root partition (or nested virtualization host with partition creation privileges); cleared (`0`) in standard Hyper-V child guest VMs.
   - **`EBX` Bit 12 (`CpuManagement`, Bit 44 of mask):** Set (`1`) for root partition CPU management hypercalls (`HvGetLogicalProcessorRunTime`, etc.); cleared (`0`) in child VMs.
4. **VMP Decision:**
   - If `"Microsoft Hv"` AND `EBX & 0x1` (`CreatePartitions == 1`): VMP treats the CPUID check as a physical host running Hyper-V/VBS (`is_vm = false` for the CPUID stage).
   - If `"Microsoft Hv"` AND `CreatePartitions == 0`: VMP flags the environment as a Hyper-V child VM (`is_vm = true`).
   - **Warning for Stealth Builders:** Do **not** rely on spoofing `"Microsoft Hv"` + `CreatePartitions=1` as a primary evasion strategy! In VMP 3.9.4/3.10.1, firmware scanning still runs independently, and advanced anti-VM detectors (`VMAware`, anti-cheats) cross-check Hyper-V synthetic MSRs (`0x40000000`+) and timing behavior. Clearing `ECX[31]` and fully hiding the `0x40000000` range is strictly cleaner and universally accepted as bare metal.

### 2.4 Undocumented / Invalid Leaf Behavior (Intel vs. AMD Semantics)
Advanced detectors (and hardened checks in VMP-protected software) probe out-of-range leaves (`0x40000000`–`0x400000FF`, or `MaxBasicLeaf + 1`) even when `CPUID[1].ECX[31] == 0`. Bare-metal Intel and AMD CPUs behave **differently**:

- **Intel Bare-Metal Semantics (Intel SDM Vol. 2A, `CPUID`):**
  > *"If a value entered for CPUID.EAX is higher than the maximum input value for basic or extended function for that processor then the data for the **highest basic information leaf** is returned."*
  - Specifically, querying `EAX = 0x40000000` on an unvirtualized Intel CPU returns the exact register values of `CPUID[MaxBasicLeaf]` (where `MaxBasicLeaf = CPUID[0].EAX`, e.g., `0x16`, `0x1F`, or `0x20`) — **NOT all zeros** and **NOT Leaf `0x0`**.
- **AMD Bare-Metal Semantics (AMD APM Vol. 3, `CPUID`):**
  - Querying unimplemented/reserved leaves in `0x40000000`–`0x400000FF` or beyond `MaxExtendedLeaf` returns **all zeros** (`EAX = EBX = ECX = EDX = 0`).
- **Detection Trap:** A hypervisor hiding `ECX[31]` on an Intel guest that naively zeros out `0x40000000` (instead of returning `CPUID[MaxBasicLeaf]` with `ECX=0`) violates Intel architectural semantics and is caught by invalid-leaf comparison (`CPUID(0x40000000) != CPUID(MaxBasicLeaf)`).

### 2.5 Vendor, Brand String, and Topology Consistency Checks
- **Leaf `0x00000000`:** Basic vendor ID (`"GenuineIntel"` or `"AuthenticAMD"` in `EBX:EDX:ECX`). Must match the physical host silicon.
- **Leaves `0x80000002` – `0x80000004` (Processor Brand String):** Must report an authentic CPU model (e.g., `13th Gen Intel(R) Core(TM) i7-...` or `AMD Ryzen 9 ...`). Default QEMU/KVM strings (`"QEMU Virtual CPU version ..."`, `"Common KVM processor"`, `"Common 32-bit KVM processor"`) are immediate triggers.
- **Topology & Cache Leaves:**
  - Intel: Leaf `0x0B` / `0x1F` (Extended Topology Enumeration), Leaf `0x04` (Deterministic Cache Parameters).
  - AMD: Leaf `0x80000008` (Core count), Leaf `0x8000001E` (`topoext` topology), Leaf `0x8000001D` (Cache topology).
  - **Consistency Requirement:** Odd vCPU counts (e.g., 1, 3, 5, 7 cores), mismatched thread-per-core ratios, or zeroed cache descriptors raise heuristic flags in VMP-protected apps and VMAware. Always expose realistic topology (e.g., 1 socket, 4–8 physical cores, 2 threads/core) matching SMBIOS Type 4.

### 2.6 Trap Flag (`EFLAGS.TF`) + Forced VM-Exit Exception `EIP`/`RIP` Check
Documented by *cyber.wtf* (VMProtect 3.6+) and Palo Alto Unit 42:
1. VMP pushes `EFLAGS`, sets the **Trap Flag (TF, Bit 8 / `0x100`)**, and pops it via `popfd`/`popfq`.
2. Immediately executes an instruction that triggers an unconditional VM-exit (`CPUID` or `RDTSC`), followed by a known instruction (e.g., `nop`).
3. On bare metal, the CPU raises `STATUS_SINGLE_STEP` (`0x80000004`) **after** completing `CPUID`/`RDTSC`, with the exception context `EIP`/`RIP` pointing precisely to the following `nop`.
4. Hypervisors with defective `#DB` pending-exception injection across VM-exits (famously **Oracle VirtualBox prior to v7.0.4**) deliver the exception with `EIP`/`RIP` pointing to the wrong instruction, immediately exposing the hypervisor to VMP.
5. **Requirement:** Use modern Linux KVM (kernel 6.x) or VirtualBox >= 7.0.4 / VMware 17.x where single-step `#DB` injection across `CPUID` VM-exits accurately advances `RIP` before injecting the exception.

---

## 3. System Firmware Table Checks (`RSMB`, `FIRM`, `ACPI`)

### 3.1 Native Query Interface
VMProtect 3.6+ bypasses `kernel32!GetSystemFirmwareTable` and invokes `NtQuerySystemInformation` directly (via extracted SSN from freshly mapped `ntdll.dll`) with information class **`SystemFirmwareTableInformation` (`0x4C` / decimal `76`)**:

```c
typedef enum _SYSTEM_FIRMWARE_TABLE_ACTION {
    SystemFirmwareTable_Enumerate = 0,
    SystemFirmwareTable_Get       = 1
} SYSTEM_FIRMWARE_TABLE_ACTION;

typedef struct _SYSTEM_FIRMWARE_TABLE_INFORMATION {
    ULONG                        ProviderSignature; // 'RSMB', 'FIRM', 'ACPI'
    SYSTEM_FIRMWARE_TABLE_ACTION Action;            // 0 = Enum, 1 = Get
    ULONG                        TableID;           // 0 for RSMB; 0xC0000/0xE0000 for FIRM; reversed 4CC for ACPI
    ULONG                        TableBufferLength;
    UCHAR                        TableBuffer[1];
} SYSTEM_FIRMWARE_TABLE_INFORMATION;
```

*(Note: Under Win32 `GetSystemFirmwareTable`, provider signatures are passed in big-endian multi-character literal form `'RSMB'` = `0x52534D42`, `'FIRM'` = `0x4649524D`, `'ACPI'` = `0x41435049`, while ACPI `TableID` is passed in little-endian byte order, e.g., `FACP` as `0x50434146`.)*

### 3.2 `'RSMB'` — Raw SMBIOS Table Checks
Querying `'RSMB'` returns the `RawSMBIOSData` header followed by the complete packed array of SMBIOS structures (DMTF DSP0134). VMProtect scans the raw SMBIOS byte stream for blacklisted vendor substrings, while deeper checkers (VMP-protected apps, VMAware, Al-Khaser) validate individual structure types and bit flags:

| SMBIOS Type | Structure Name | Critical Fields Inspected | VM Artifacts / Traps to Eliminate |
| :--- | :--- | :--- | :--- |
| **Type 0** | BIOS Information | Vendor, Version, Release Date, **BIOS Characteristics Extension Byte 2 (Offset `0x13`)** | Strings: `SeaBIOS`, `EDK II`, `OVMF`, `QEMU`, `Bochs`, `innotek GmbH`, `VirtualBox`, `Phoenix`/`VMware`. **CRITICAL BIT:** Offset `0x13` **Bit 4 (`0x10`)** is the official DMTF **"Virtual Machine"** flag (SMBIOS 2.8+). QEMU/OVMF/VMware often set Bit 4 = `1`; it **MUST be cleared to `0`**! |
| **Type 1** | System Information | Manufacturer, Product Name, Version, Serial Number, UUID, SKU, Family | **Hard VM-vendor blacklist:** `QEMU`, `Standard PC (Q35 + ICH9, 2009)`, `Standard PC (i440FX + PIIX, 1996)`, `VMware, Inc.`, `VMware Virtual Platform`, `VMware20,1`, `VirtualBox`, `innotek GmbH`, `Red Hat`, `KVM`, `Virtual Machine`, `Parallels`, `Xen`. **Soft placeholder hygiene warnings (non-fatal):** `Default string`, `To be filled by O.E.M.` / `To be filled by OEM`, all-zero or sequential serials — real bare-metal AMI/ASUS/Insyde boards commonly ship with these placeholders, so VMP does **not** hard-flag them; replace with authentic cloned OEM strings for maximum stealth, but Wave 2's C++ verifier MUST treat them as soft warnings rather than hard VM detections to avoid bare-metal false positives. |
| **Type 2** | Baseboard Information | Manufacturer, Product, Version, Serial Number, Asset Tag | Often omitted completely by default QEMU/VBox, or populated with `Intel Corporation` / `440FX` / `Q35` / `VirtualBox` / `VMware`. Must be populated with realistic OEM motherboard strings (e.g., ASUS, Gigabyte, MSI, Dell) consistent with Type 1. |
| **Type 3** | System Enclosure / Chassis | Manufacturer, **Chassis Type (Offset `0x05`)**, Version, Serial Number | Default QEMU sets Chassis Type = `0x01` (`Other`) and Manufacturer = `QEMU`! Real desktops use `0x03` (`Desktop`) or `0x07` (`Tower`); laptops use `0x09`/`0x0A`. |
| **Type 4** | Processor Information | Socket Designation, Manufacturer, Version, Max Speed, Current Speed, Core Count, Thread Count | Default QEMU writes `QEMU` / `pc-q35-...` / `Not Specified` / `2000 MHz`. Must match actual passed-through CPU vendor, model, speed, and core/thread topology from CPUID. |
| **Type 11** | OEM Strings | Arbitrary OEM string array | VirtualBox injects `vboxVer_x.y.z` and `vboxRev_xxxxx`; VMware injects `Welcome to the Virtual Machine` (disabled via `SMBIOS.noOEMStrings = "TRUE"`). Must be stripped or replaced with authentic OEM strings. |
| **Type 17** | Memory Device | Size, Form Factor, Device Locator, Bank Locator, Manufacturer, Serial Number, Asset Tag, Part Number, Speed | Default QEMU writes `QEMU` as Manufacturer and `0` or generic values for Speed/Part Number/Serial. Must populate realistic DIMM modules (e.g., Corsair/Crucial/Samsung/Kingston, valid DDR4/DDR5 speed, realistic part & serial numbers). |

### 3.3 `'FIRM'` — Raw Legacy Physical Firmware Checks (`0xC0000` / `0xE0000`)
- On legacy BIOS (CSM) Windows installations, `'FIRM'` exposes two 128 KB physical memory regions (`TableID = 0xC0000` and `TableID = 0xE0000`) containing VGA/storage Option ROMs and BIOS banner code.
- **VMProtect 3.6+ Behavior:** Explicitly queries `'FIRM'` via `NtQuerySystemInformation(0x4C)` and scans the returned buffers for hypervisor strings (`VMware`, `VirtualBox`, `VBOX`, `QEMU`, `BOCHS`, `SeaBIOS`, `Plex86`, `Parallels`).
- **Critical Engineering Advantage of Pure UEFI (OVMF without CSM):** On native **UEFI** Windows systems (both bare-metal and OVMF without CSM), the `'FIRM'` provider is **not populated** (`EnumSystemFirmwareTables('FIRM', ...)` returns `0` / `STATUS_NOT_IMPLEMENTED` or `ERROR_INVALID_FUNCTION`), cleanly eliminating legacy Option ROM leakage from `0xC0000`/`0xE0000`! (Legacy SeaBIOS VMs must manually scrub VGA/BIOS ROM strings in `0xC0000`–`0xFFFFF`.)

### 3.4 `'ACPI'` — Advanced Configuration and Power Interface Table Checks
Every standard ACPI table (except RSDP and FACS) begins with a **36-byte `DESCRIPTION_HEADER`**:

| Offset | Size (Bytes) | Field | Strict Engineering Constraint |
| :--- | :--- | :--- | :--- |
| `0x00` | **4** | `Signature` | 4-byte ASCII table tag (e.g., `FACP`, `DSDT`, `SSDT`, `MCFG`, `APIC`, `WAET`) |
| `0x04` | **4** | `Length` | Total table length in bytes (header + payload) |
| `0x08` | **1** | `Revision` | ACPI table revision |
| `0x09` | **1** | `Checksum` | **Sum of all bytes in the table MUST equal `0` (mod 256)** |
| `0x0A` | **6** | `OEMID` | **EXACTLY 6 bytes** (space-padded if shorter, e.g., `"ALASKA"`, `"ASUS  "`, `"DELL  "`). Default QEMU/VBox: `"BOCHS "`, `"VBOX  "`, `"VMWARE"`. |
| `0x10` | **8** | `OEMTableID` | **EXACTLY 8 bytes** (space-padded, e.g., `"A M I   "`). Default QEMU/VBox: `"BXPC    "`, `"BXPCFACP"`, `"BXPCDSDT"`, `"VBOXFACP"`, `"VBOXDSDT"`. |
| `0x18` | **4** | `OEMRevision` | 4-byte OEM revision integer |
| `0x1C` | **4** | `CreatorID` | **EXACTLY 4 bytes** (e.g., `"AMI "`, `"INTL"`, `"MSFT"`). Default QEMU: `"BXPC"`, `"QEMU"`. |
| `0x20` | **4** | `CreatorRevision` | 4-byte compiler/creator revision |

**Specific ACPI Tables Targeted by VMProtect, VMAware, and Anti-Cheats:**
- **`FACP` (`FADT` — Fixed ACPI Description Table):** Checked for `OEMID`, `OEMTableID`, `CreatorID`, plus QEMU/Bochs-specific hardcoded C2/C3 latency values (`P_LVL2_LAT` / `P_LVL3_LAT`) and PM profile fields.
- **`DSDT` (Differentiated System Description Table):** Header OEM/Creator IDs **and** AML bytecode payload (device names/strings like `QEMU`, `BOCHS`, `VBOX`, `VMW`, `FWCF` / `QEMU0002` fw_cfg device). Windows also mirrors `DSDT` in the registry at `HKLM\HARDWARE\ACPI\DSDT\<OEMID>\<OEMTableID>\<OEMRevision>` — so an unpatched `OEMID` leaks into **both** firmware tables and the registry simultaneously!
- **`SSDT` (Secondary System Description Tables):** Checked for virtual device declarations, `OEMID`/`OEMTableID`, and QEMU/VBox/VMware CPU/PCI hotplug tables.
- **`MCFG` (PCI Express Memory Mapped Configuration Table):** Checked for `OEMID`/`OEMTableID`/`CreatorID` (`BOCHS`, `BXPC`, `VBOX`, `VMWARE`).
- **`WAET` (Windows ACPI Emulated Devices Table):** **High-confidence VM indicator.** Microsoft created `WAET` specifically for hypervisors (QEMU, VMware, Hyper-V, AWS, GCP) to tell Windows that the RTC/ACPI PM Timer is emulated and safe from bare-metal errata. **Physical consumer motherboards do not expose a `WAET` table.** Its mere presence in `EnumSystemFirmwareTables('ACPI', ...)` or `HKLM\HARDWARE\ACPI\WAET` flags a VM in modern detectors. **Requirement:** Strip/disable `WAET` generation in QEMU (`hw/i386/acpi-build.c`).
- **`APIC` (`MADT`), `HPET`, `BGRT`, `TPM2`, `SLIC`/`MSDM`:** All must carry consistent bare-metal 6-byte `OEMID`, 8-byte `OEMTableID`, and 4-byte `CreatorID` (and `BGRT` must not show a TianoCore/EDK2/QEMU boot logo).

### 3.5 Consolidated Firmware Substring Blacklist
Across VMProtect 3.5–3.10.x (`RSMB`/`FIRM`/`ACPI`) and complementary scanners (`VMAware`, `Al-Khaser`, `Pafish`), **zero occurrences** (case-insensitive) of any of the following substrings may appear in SMBIOS, ACPI headers/AML, or Option ROMs:

| Category | Forbidden Substrings / Identifiers |
| :--- | :--- |
| **QEMU / KVM / Bochs** | `QEMU`, `BOCHS`, `BXPC`, `KVM`, `KVMKVMKVM`, `Red Hat`, `RHEV`, `RHEL`, `VirtIO`, `QXL`, `SeaBIOS`, `Plex86`, `QEMU0002`, `FWCF` |
| **EDK2 / OVMF** | `EDK II`, `EDK2`, `OVMF`, `TianoCore`, `EFI Development Kit` |
| **VMware** | `VMware`, `VMWARE`, `VMW`, `Welcome to the Virtual Machine`, `VMware Virtual Platform` |
| **VirtualBox** | `VirtualBox`, `VBOX`, `innotek`, `InnoTek`, `Oracle`, `VBoxVer`, `VBoxRev`, `VirtualBox Graphics` |
| **Hyper-V / VPC / Other** | `Virtual Machine`, `Virtual PC`, `VRTUAL`, `WAET`, `Parallels`, `PRL`, `Xen`, `XenVMM`, `bhyve`, `BHYVE`, `OpenVZ`, `Bochs` |

---

## 4. Timing & VM-Exit Side-Channel Checks

### 4.1 Why Simple Hypervisor-Bit Hiding Fails
Clearing `CPUID[1].ECX[31]` and scrubbing SMBIOS/ACPI defeats static signature checks, **but does not prevent hardware VM-exits**. Under both Intel VT-x (Intel SDM Vol. 3C §25.1.2, *"Instructions That Cause VM Exits Unconditionally"*) and AMD-V (SVM `CPUID` intercept), **`CPUID` always triggers a VM-exit** so the hypervisor can mediate reported CPU features.

Even on a fast bare-metal host with pinned vCPUs, a full guest $\rightarrow$ KVM host $\rightarrow$ guest world switch adds **~800 to 2,500+ CPU clock cycles** per `CPUID` execution. Without hypervisor-level TSC compensation, any timing check measuring `CPUID` latency instantly detects virtualization.

### 4.2 Classic `RDTSC` / `RDTSCP` Bracketing of `CPUID`
Used in anti-debug/anti-emulation routines within VMProtect-protected binaries, `Pafish`, `Al-Khaser`, `VMAware`, BattlEye, and EAC:

```asm
; Serialized RDTSC-CPUID-RDTSC timing probe
xor eax, eax
rdtscp                  ; Serialize + read start TSC into EDX:EAX (or LFENCE; RDTSC)
shl rdx, 32
or  rax, rdx
mov r8, rax             ; t0

xor eax, eax            ; Leaf 0 (or Leaf 1)
cpuid                   ; UNCONDITIONAL VM-EXIT inside hypervisor!

rdtscp                  ; Serialize + read end TSC
shl rdx, 32
or  rax, rdx
sub rax, r8             ; delta = t1 - t0
```

- **Empirical Cycle Profiles:**
  - **Bare Metal (Modern Intel Core / AMD Ryzen):** `~50 – 250 cycles` (typically `~100 – 180 cycles` depending on leaf and microarchitecture).
  - **Unmitigated KVM / VMware / VirtualBox:** `~1,000 – 3,000+ cycles` (often higher under host contention or nested virtualization / WHPX).
- **Statistical Filtering:** Real detectors run `N` iterations (typically `10` to `1,000` samples), discard top/bottom outliers (context switches, SMIs, IRQs), and evaluate the **median or trimmed mean** against a cutoff (commonly **`500 – 1,000 cycles`**; e.g., `Pafish` historically used `750` / `1000` cycles, while stricter anti-cheats flag anything consistently above `~350 – 500` cycles).
- **VMProtect-Specific Note:** VMProtect's own `RDTSC` checks are heavily interleaved with its anti-debug and single-step detection (plus the `EFLAGS.TF` + `RDTSC`/`CPUID` exception check), whereas strict sub-500-cycle `CPUID` thresholds are enforced primarily by VMP-protected games/apps and anti-cheat modules.

### 4.3 Differential Ratio Checks: `FYL2X` / `FYL2XP1` / `F2XM1` vs. `CPUID`
Published extensively by *secret.club* (*"How anti-cheats detect system emulation"*, *"BattlEye hypervisor detection"*), *back.engineering*, and `VMAware`:

- **Why Ratios Beat Absolute Thresholds:** Fixed cycle thresholds risk false positives across varied CPU generations and frequency states, and can be tricked by naive constant-factor TSC scaling (dividing all TSC readings by a fixed multiplier).
- **Mechanism:** The detector compares the execution time of an **unconditionally VM-exiting instruction (`CPUID`)** against a **heavy, purely in-pipeline non-exiting reference instruction** (typically x87 transcendental instructions `FYL2X`, `FYL2XP1`, or `F2XM1`, or a serialized `PAUSE`/`ADD` loop):
  1. Measure $T_{\text{ref}} = \text{median}(\text{RDTSC} \rightarrow \text{FYL2X} \rightarrow \text{RDTSC})$
     - `FYL2X` ($y \cdot \log_2 x$) and `F2XM1` ($2^x - 1$) execute natively in silicon microcode (**~40–110 cycles**, **zero VM-exits**).
  2. Measure $T_{\text{exit}} = \text{median}(\text{RDTSC} \rightarrow \text{CPUID} \rightarrow \text{RDTSC})$
     - `CPUID` triggers an unconditional VM-exit in a VM (**~1,200–2,500+ cycles**).
  3. Compute the ratio:
     $$R = \frac{T_{\text{exit}}}{T_{\text{ref}}}$$
- **Bare-Metal vs. VM Ratio Divergence:**
  - **Bare Metal:** $T_{\text{exit}} \approx 100\text{–}220$ cycles, $T_{\text{ref}} \approx 55\text{–}100$ cycles $\implies R \approx \mathbf{1.0\text{x} \text{ to } 3.0\text{x}}$.
  - **Uncompensated VM:** $T_{\text{exit}} \approx 1,200\text{–}2,500$ cycles, $T_{\text{ref}} \approx 55\text{–}100$ cycles $\implies R \approx \mathbf{12\text{x} \text{ to } 40\text{x}+}$.
- **Why Constant-Factor TSC Scaling Fails:** Scaling the entire TSC clock by $0.1\times$ shrinks *both* $T_{\text{exit}}$ and $T_{\text{ref}}$ proportionally, leaving the ratio $R$ **completely unchanged**!
- **Required Mitigation:** The hypervisor (e.g., patched Linux KVM `vmx.c` / `svm.c`) must intercept `RDTSC`/`RDTSCP` or adjust the hardware VMCS/VMCB **`tsc_offset`** specifically around VM-exit handlers (`handle_cpuid`, etc.) to **subtract only the VM-exit overhead cycles** so $T_{\text{exit}}$ drops to bare-metal range (~120–200 cycles) while $T_{\text{ref}}$ remains untouched!
- **Cross-Clock Boundary (Honest Limitation):** Aggressive TSC offset subtraction across millions of VM-exits can cause gradual TSC drift relative to wall-clock timers (`QueryPerformanceCounter`/HPET/ACPI PM Timer, `KUSER_SHARED_DATA.InterruptTime`, or `IA32_APERF`/`IA32_MPERF`). High-precision KVM timing patches must balance subtraction tightly (only subtracting actual VM-exit delta or clamping synthetic `CPUID` cost) to avoid OS time drift or BSODs, which is sufficient to defeat VMP, VMAware, Pafish, and Al-Khaser while acknowledging that kernel anti-cheats (Vanguard/EAC/BattlEye) can still correlate TSC against external network/hardware timers.

---

## 5. OS, Module, Registry, Device, Driver, MAC, PCI & WMI Checks

### 5.1 Native VMProtect Artifact Checks
1. **Sandboxie Detection:** Scans loaded process modules (`PEB->Ldr`) and/or calls `GetModuleHandle`/`LdrGetDllHandle` for **`SbieDll.dll`** (`sbiedll.dll`). Confirmed across VMP 3.5 through 3.10.1.
2. **Guest Additions Drivers & Devices:** Scans for classic VMware and VirtualBox guest-tools drivers/devices:
   - VMware: `vmmouse`, `vmhgfs`, `vmci`, `vmusb`, `vm3dmp`, `vmxnet`, `\\.\HGFS`, `\\.\vmci`.
   - VirtualBox: `VBoxGuest`, `VBoxMouse`, `VBoxSF`, `VBoxVideo`, `VBoxWddm`, `\\.\VBoxMiniRdrDN`, `\\.\VBoxGuest`, `\\.\VBoxTrayIPC`.
3. **BIOS/ACPI Registry Mirrors:**
   - `HKLM\HARDWARE\DESCRIPTION\System\BIOS` (`BIOSVendor`, `BIOSVersion`, `SystemManufacturer`, `SystemProductName`, `BaseBoardManufacturer`, `BaseBoardProduct`) — populated automatically by Windows from SMBIOS (`RSMB`).
   - `HKLM\HARDWARE\ACPI\DSDT\*`, `HKLM\HARDWARE\ACPI\FADT\*`, `HKLM\HARDWARE\ACPI\RSDT\*`, `HKLM\HARDWARE\ACPI\WAET` — populated automatically by Windows from ACPI tables.
   - *(Key Engineering Insight: Fixing SMBIOS and ACPI at the firmware/hypervisor layer automatically cleans all `HKLM\HARDWARE\DESCRIPTION\System\BIOS` and `HKLM\HARDWARE\ACPI\*` registry keys at boot without brittle post-boot registry hacking!)*

### 5.2 Extended Ecosystem Checks (VMP-Protected Apps, Themida, VMAware, Al-Khaser)
To guarantee stealth against real-world VMP-protected targets (which routinely layer their own checks or anti-cheat routines atop VMP), the following OS/hardware artifacts must also be sanitized:

- **PCI Vendor & Device IDs (`HKLM\SYSTEM\CurrentControlSet\Enum\PCI` & SetupAPI):**
  - `VEN_1AF4` — Red Hat / VirtIO (virtio-blk, virtio-scsi, virtio-net, virtio-balloon, virtio-gpu, virtio-serial, virtio-input).
  - `VEN_1B36` — Red Hat / QEMU PCIe root ports, XHCI, NVMe, bridges.
  - `VEN_1234` — Bochs / QEMU Standard VGA (`DEV_1111`).
  - `VEN_15AD` — VMware (SVGA II `0405`, VMXNET3 `07B0`, PVSCSI `07C0`, VMCI `0740`).
  - `VEN_80EE` — InnoTek / Oracle VirtualBox (Graphics `BEEF`, Guest Service `CAFE`).
  - `VEN_1414` — Microsoft Hyper-V synthetic/emulated devices.
- **Storage & Peripheral Strings (`Enum\SCSI`, `Enum\IDE`, `Enum\NVME`, `Enum\USB`):**
  - Default strings: `QEMU HARDDISK`, `QEMU DVD-ROM`, `QEMU QEMU HARDDISK`, `QEMU USB TABLET`, `QEMU USB MOUSE`, `QEMU USB KEYBOARD`, `VBOX HARDDISK`, `VMware Virtual NVMe Disk`, `VMware, VMware Virtual S`, `Msft Virtual Disk`.
- **Network Adapter MAC OUI Prefixes (`GetAdaptersInfo` / `Win32_NetworkAdapterConfiguration`):**
  - Forbidden virtual OUIs: `52:54:00` (QEMU/KVM), `00:05:69` / `00:0C:29` / `00:1C:14` / `00:50:56` (VMware), `08:00:27` / `0A:00:27` (VirtualBox), `00:15:5D` (Hyper-V), `00:1C:42` (Parallels), `00:16:3E` (Xen).
  - Use a legitimate consumer NIC OUI (e.g., Intel `00:1B:21` / `A4:BF:01`, Realtek `00:E0:4C`, ASUS/MSI motherboard OUI) paired with an `e1000e` or passed-through physical NIC.
- **WMI Queries (`ROOT\CIMV2` & `ROOT\WMI`):**
  - `Win32_ComputerSystem` (`Manufacturer`, `Model`), `Win32_BIOS`, `Win32_BaseBoard`, `Win32_DiskDrive` (`Model`, `SerialNumber`), `Win32_VideoController` (`Name`, `AdapterCompatibility`, `PNPDeviceID`), `Win32_PnPEntity`.
  - Hardware sensor presence heuristics: `MSAcpi_ThermalZoneTemperature` (`ROOT\WMI`), `Win32_Fan`, `Win32_TemperatureProbe`, `Win32_CacheMemory` (often absent in VMs unless ACPI thermal zone / sensor stubs or passed-through hardware exist).

---

## 6. Comparative Analysis: VMProtect (3.x – 3.10.x) vs. Themida / WinLicense 3.x

Both VMProtect (VMPSoft) and Themida / WinLicense (Oreans Technologies, sharing the `SecureEngine` core) are commercial x86/x64 protectors, but their anti-VM philosophies differ sharply:

| Dimension | VMProtect (3.5 – 3.10.x) | Themida / WinLicense 3.x (`SecureEngine`) |
| :--- | :--- | :--- |
| **Overall Philosophy** | Streamlined, stable, low false-positive rate; designed to run reliably on modern Windows hosts (including Hyper-V/VBS). | Paranoid, aggressive, broad-spectrum environment hostility; prioritizes blocking analysts over compatibility. |
| **CPUID Checks** | `CPUID[1].ECX[31]`, `0x40000000` signatures, **`0x40000003` Hyper-V root partition exemption** (`CreatePartitions` bit 0 of `EBX`). | `CPUID[1].ECX[31]`, `0x40000000` signatures, extended/non-standard leaf checks; less forgiving of Hyper-V/VBS edge cases. |
| **Legacy Hypervisor Backdoors** | Minimal/deprecated focus on legacy I/O backdoors in modern x64 builds. | Actively probes **VMware I/O backdoor port `0x5658`** (`IN EAX, DX` with magic `EAX = 0x564D5868` `"VMXh"`) and **VirtualPC illegal opcode `0x0F 0x3F`** (caught via SEH/VEH). |
| **Firmware (`RSMB`/`FIRM`/`ACPI`)** | Direct syscall `NtQuerySystemInformation(0x4C)` scanning `'RSMB'`, `'FIRM'` (`0xC0000`/`0xE0000`), and `'ACPI'` (independent of CPUID in 3.9.4+). | Scans SMBIOS/ACPI tables plus `HKLM\HARDWARE\DESCRIPTION\System\BIOS` and ACPI registry subkeys for VMware/VBox/VPC/QEMU/KVM tokens. |
| **Timing & Exception Traps** | `RDTSC` delta checks + **Trap Flag (`EFLAGS.TF`) + `CPUID`/`RDTSC` EIP validation** (catches VBox `< 7.0.4`). | Aggressive `RDTSC` deltas + multi-threaded heartbeat monitors comparing wall-clock time against cycle counts. |
| **OS / Registry / Tool Scans** | Targeted: `SbieDll.dll`, core VMware/VBox guest drivers/devices. | Exhaustive: guest drivers/services/files, registry keys, MAC OUIs, display drivers, window classes, and active monitor tools (ProcMon, Wireshark, Process Hacker, x64dbg). |
| **Anti-Hook Architecture** | Maps fresh `ntdll.dll` from disk (`SEC_IMAGE_NO_EXECUTE`) and extracts direct syscall numbers; verifies `.text` CRC against disk. | **API Wrapping** + continuous prologue byte verification on `ntdll.dll`, `kernel32.dll`, `kernelbase.dll`; TLS callbacks pre-OEP; optional kernel-mode driver (`SecureEngine`). |
| **Internal Code VM** | Single standardized stack-based VM architecture (`Mutation`, `Virtualization`, `Ultra`). | Multiple randomized VM flavors (**Tiger, Fish, Mosquito, Eagle**) with varying dispatchers and randomized `VM_CONTEXT` layouts. |

**Strategic Engineering Conclusion:** Defeating **VMProtect 3.9+/3.10+** requires rock-solid **CPUID + Firmware (`RSMB`/`ACPI`, pure UEFI) + Timing (`RDTSC`/`CPUID`) + Sandbox/Driver cleanliness**. Adding **PCI/Device/MAC/Backdoor-port isolation** (no VirtIO/QEMU/VMware/VBox devices, no port `0x5658` response, no guest additions) simultaneously defeats **Themida / WinLicense 3.x** as well.

---

## 7. Actionable Engineering Requirements Matrix (For Wave 2 Builders)

This matrix maps every detection vector to the exact layer where it must be engineered, concrete acceptance criteria, and automated verification checks for Wave 2.

| # | Detection Vector | Required Engineering Layer | Concrete Acceptance Criteria | Verification Method (Guest C++ / PS Test) |
| :--- | :--- | :--- | :--- | :--- |
| **1** | `CPUID[1].ECX[31]` (Hypervisor Bit) | **Hypervisor Config** (`libvirt` XML / `.vmx` / `VBoxManage`) | Bit 31 of `ECX` MUST be `0`. (`hypervisor` feature disabled, `<kvm><hidden state='on'/></kvm>`, Hyper-V enlightenments disabled or fully masked). | `__cpuid(regs, 1); assert((regs[2] & (1u << 31)) == 0);` |
| **2** | `CPUID[0x40000000–0x400000FF]` Vendor & Interface Leaves | **Hypervisor Config + Kernel Patch** (`arch/x86/kvm/cpuid.c`) | No hypervisor signature (`KVMKVMKVM`, `Microsoft Hv`, `VMwareVMware`, `VBoxVBoxVBox`, `Hv#1`). **Intel guests:** `0x40000000` MUST return exact `CPUID[MaxBasicLeaf]` values. **AMD guests:** `0x40000000` MUST return all zeros. | Compare `__cpuid(regs, 0x40000000)` against `__cpuid(max, max_basic)` (Intel) or `{0,0,0,0}` (AMD); verify zero known signatures. |
| **3** | `CPUID` Vendor, Brand String & Topology | **Hypervisor Config** (`host-passthrough`, `migratable='off'`; `topoext` **AMD-only** — do NOT enable on Intel hosts such as the user's Core i7-9750H) | Exact host vendor (`GenuineIntel`/`AuthenticAMD`), authentic host brand string (`0x80000002–04`), realistic core/thread topology (`0x0B`/`0x1F` on Intel or `0x8000001E` on AMD), even core count. | Read brand string + topology leaves; assert no `QEMU`/`KVM`/`Virtual` tokens and core count matches SMBIOS Type 4. |
| **4** | `EFLAGS.TF` + `CPUID`/`RDTSC` Single-Step EIP Check | **Hypervisor Engine** (Linux KVM 6.x / VMware 17.x / VBox >= 7.0.4) | Setting `TF=1` before `CPUID`/`RDTSC` must deliver `STATUS_SINGLE_STEP` with `RIP` pointing precisely to the next instruction (`nop`). | VEH handler checking `ExceptionRecord->ExceptionAddress == &post_cpuid_nop`. |
| **5** | `'RSMB'` SMBIOS Type 0 Bit 4 (VM Bit) | **QEMU Source / OVMF Patch** (`hw/smbios/smbios.c` / `OvmfPkg`) | Type 0 BIOS Characteristics Extension Byte 2 (**offset `0x13`**, **bit 4 / `0x10`**) MUST be `0`. | Parse `GetSystemFirmwareTable('RSMB', 0, ...)` Type 0 header; assert `(type0[0x13] & 0x10) == 0`. |
| **6** | `'RSMB'` SMBIOS Types 0, 1, 2, 3, 4, 11, 17 Strings & Fields | **QEMU Source Patch + Libvirt `<sysinfo>`** (cloned from real OEM) | **Hard VM-vendor blacklist (FAIL if present):** zero occurrences of `QEMU`, `BOCHS`, `EDK II`, `OVMF`, `SeaBIOS`, `Red Hat`, `KVM`, `VMware`, `VirtualBox`, `VBOX`, `innotek`, `Parallels`, `Xen`, `Virtual Machine`. **Soft placeholder hygiene (WARN only, not hard VMP trigger):** avoid `Default string`, `To be filled by O.E.M.`, and all-zero serials in hardened VMs, while keeping Wave 2's verifier free of false positives on real AMI/ASUS bare-metal boards. Type 2 & Type 17 populated; Type 3 chassis = `0x03`/`0x07`/`0x0A` (not `0x01`); Type 4 matches CPUID; Type 11 stripped of VM strings. | Dump raw `'RSMB'` via `NtQuerySystemInformation(0x4C)`; fail on hard VM-vendor blacklist scan (case-insensitive) + Type 0/2/3/4/11/17 structural validation; emit soft warning only for OEM placeholder strings. |
| **7** | `'FIRM'` Raw Physical BIOS (`0xC0000`/`0xE0000`) | **Firmware Architecture** (Pure UEFI OVMF **without CSM**) | Boot guest in pure UEFI mode (OVMF) so `'FIRM'` provider is empty/unsupported (`GetSystemFirmwareTable('FIRM', ...)` fails with `ERROR_INVALID_FUNCTION`), eliminating Option ROM string leaks. | Call `EnumSystemFirmwareTables('FIRM', ...)` and confirm 0 bytes / unsupported (or zero blacklisted strings if legacy BIOS). |
| **8** | `'ACPI'` Headers (`FACP`, `DSDT`, `SSDT`, `MCFG`, `APIC`, `HPET`) | **QEMU Source Patch + OVMF Patch** (`hw/acpi/`, `hw/i386/acpi-build.c`, `OvmfPkg`) | All tables use realistic bare-metal **6-byte `OEMID`**, **8-byte `OEMTableID`**, **4-byte `CreatorID`**, valid byte-sum checksum (`sum % 256 == 0`), and clean DSDT/SSDT AML (no `QEMU`, `BOCHS`, `BXPC`, `VBOX`, `VMWARE`, `QEMU0002`). | Enumerate all tables via `NtQuerySystemInformation(0x4C, 'ACPI')`; verify every header OEM/Creator ID, checksum, and full AML string scan + `HKLM\HARDWARE\ACPI\*` keys. |
| **9** | `'ACPI'` `WAET` Table Presence | **QEMU Source Patch** (`hw/i386/acpi-build.c` — omit `build_waet`) | `WAET` table MUST NOT exist in ACPI enumeration or `HKLM\HARDWARE\ACPI\WAET`. | Assert `'TEAW'` / `WAET` is absent from `EnumSystemFirmwareTables('ACPI', ...)`. |
| **10** | `RDTSC`/`RDTSCP` + `CPUID` & `FYL2X`/`F2XM1` Timing Ratio | **Host Linux Kernel KVM Patch** (`arch/x86/kvm/vmx/vmx.c`, `svm/svm.c`) + CPU pinning (`isolcpus`/`nohz_full`, `invtsc`) | Median `RDTSCP`–`CPUID`–`RDTSCP` delta **< 250 cycles** (target ~120–200 cycles); `T(CPUID) / T(FYL2X)` ratio **< 3.5x**; no backwards TSC (`t1 > t0` always); minimal wall-clock drift. | 1,000-iteration trimmed-median C++ benchmark measuring raw `CPUID` cycles, `FYL2X` cycles, ratio, and monotonic TSC stability. |
| **11** | PCI Vendor/Device IDs, Disk & Peripheral Strings | **VFIO Passthrough** (GPU + NVMe + USB) + **QEMU Source Patch** (for remaining emulated devices: SATA/NVMe/e1000e) | Zero `VEN_1AF4` (VirtIO), `VEN_1B36` (QEMU/Red Hat), `VEN_1234` (Bochs VGA), `VEN_15AD` (VMware), `VEN_80EE` (VBox). Realistic disk models/serials and HID names; no VirtIO/QXL/Guest Additions drivers installed. | Enumerate `HKLM\SYSTEM\CurrentControlSet\Enum\PCI`, `Win32_DiskDrive`, `Win32_VideoController`, `Win32_PnPEntity` for banned VIDs/strings. |
| **12** | Network MAC OUI, Guest Tools & Sandboxie Artifacts | **Libvirt/Hypervisor NIC Config + Guest OS Hygiene** | Static MAC using real OEM OUI (Intel/Realtek/ASUS); no `SbieDll.dll`; no VMware Tools / VBox Guest Additions / QEMU Guest Agent / Spice VDAGENT services, processes, or drivers. | Check `GetAdaptersInfo` OUI, `GetModuleHandle("SbieDll.dll") == NULL`, and service/driver list cleanliness. |
| **13** | Legacy Backdoors (Themida/WinLicense Compatibility) | **Hypervisor Config** (`vmport='off'` in QEMU/libvirt; `restrict_backdoor` in VMware) | Executing `IN EAX, 0x5658` (magic `0x564D5868`) MUST raise `#GP` (`STATUS_PRIVILEGED_INSTRUCTION`), NOT return VMware version/magic; `0x0F 0x3F` MUST raise `#UD` (`STATUS_ILLEGAL_INSTRUCTION`). | Structured exception test verifying `#GP` on port `0x5658` and `#UD` on `0x0F 0x3F`. |

---

## 8. Technical References & Primary Sources

1. **Intel® 64 and IA-32 Architectures Software Developer's Manual (SDM)** — Vol. 2A (`CPUID` instruction specification & highest-basic-leaf fallback rule for out-of-range leaves) and Vol. 3C §25.1.2 (*Instructions That Cause VM Exits Unconditionally*).
2. **AMD64 Architecture Programmer's Manual (APM)** — Vol. 3 (`CPUID` reserved/unimplemented leaf zero-return semantics) and Vol. 2 (SVM intercepts & `TSC_OFFSET`).
3. **Microsoft Hypervisor Top-Level Functional Specification (TLFS)** — CPUID Leaf `0x40000000` (`"Microsoft Hv"`), Leaf `0x40000001` (`"Hv#1"`), Leaf `0x40000003` (`HV_PARTITION_PRIVILEGE_MASK`, `CreatePartitions` EBX bit 0, `CpuManagement` EBX bit 12).
4. **DMTF System Management BIOS (SMBIOS) Reference Specification (DSP0134)** — Type 0 BIOS Characteristics Extension Byte 2 (offset `0x13`, Bit 4 = Virtual Machine bit), Types 1/2/3/4/11/17 structures.
5. **UEFI / ACPI Specification & Microsoft WAET Specification** — 36-byte `DESCRIPTION_HEADER` layout (`OEMID` 6 bytes, `OEMTableID` 8 bytes, `CreatorID` 4 bytes, byte-sum checksum) and Windows ACPI Emulated Devices Table (`WAET`).
6. **Hendrik Eckardt (*cyber.wtf*)** — *"Defeating VMProtect's Latest Tricks"*: VMProtect 3.6+ `ntdll.dll` disk remapping (`SEC_IMAGE_NO_EXECUTE`), direct syscall extraction, `NtQuerySystemInformation(SystemFirmwareTableInformation / 0x4C)` `'RSMB'`/`'FIRM'` (`0xC0000`/`0xE0000`) queries, `SbieDll.dll`, and `EFLAGS.TF` + `CPUID`/`RDTSC` EIP detection.
7. **Ivan Kozlovsky (*ivankozlovsky.com* / `ivanpotatoes/KozVM`)** — Version-profiled analysis of VMProtect 3.3.1 through 3.10.1 anti-VM evolution (`0x40000003` `CreatePartitions` path vs. independent firmware scanner & `SbieDll.dll` checks in 3.9.4 and 3.10.1).
8. **secret.club (*daax, iPower, ajkhoury, drew*)** — *"How anti-cheats detect system emulation"* and *"BattlEye hypervisor detection"*: `RDTSC`–`CPUID`–`RDTSC` VM-exit latency and `FYL2X`/`FYL2XP1` vs. `CPUID` timing ratio checks.
9. **VMPSoft Official Documentation & Changelogs (`vmpsoft.com`)** — `VMProtectIsVirtualMachinePresent`, `Virtualization Tools` protection option, and v3.5–v3.9 release notes.
10. **Open-Source Detection Benchmarks** — **VMAware** (`kernelwernel/VMAware`), **Al-Khaser** (`LordNoteworthy/al-khaser`), and **Pafish** (`a0rtega/pafish`) for cross-verification of ACPI/SMBIOS/timing/OS detection signatures.
11. **Oreans Technologies (`oreans.com`) & Themida 3.x Reverse Engineering Literature** — `SecureEngine` VM flavors (Tiger/Fish/Mosquito/Eagle), API wrapping, VMware `0x5658` backdoor, and VirtualPC `0x0F 0x3F` checks.

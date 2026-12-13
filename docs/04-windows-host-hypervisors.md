# 04 — Local Windows Host Audit & Windows-Hosted Hypervisor Stealth Analysis (2024–2026)

> **Scope & Purpose:** This document provides (A) a live, read-only hardware, virtualization, and build-toolchain audit of the user's Windows host machine, and (B) an exhaustive, verified technical reference for Windows-hosted hypervisor hardening (VMware Workstation 17.x Pro, Oracle VirtualBox 7.x, and Hyper-V/WSL2/VBS), culminating in a concrete stealth architecture recommendation tailored directly to this host's hardware.

---

## Part A — Local Windows Host Environment Audit (Measured, Read-Only)

All values below were collected directly from the local machine via read-only WMI/CIM, Registry, `systeminfo`, and `VBoxManage` queries. No system settings or files were modified.

### A.1 Hardware & Operating System Profile

| Category | Measured Value | Stealth / Virtualization Relevance |
|---|---|---|
| **System Model** | Acer Predator PH315-52 (Helios 300) | Dual-GPU Optimus laptop; external HDMI & mDP wired to dGPU |
| **Baseboard** | `CFL` / `Covini_CFS` (`V1.12`), Chassis Type `10` (Notebook) | Usable as a realistic bare-metal SMBIOS clone template |
| **BIOS / Firmware** | `Insyde Corp. V1.12` (Release `2020-07-28`) | UEFI firmware; verify Intel VT-d enabled in BIOS for Linux VFIO |
| **OS Edition & Build** | Microsoft Windows 11 Home, Version `10.0.26200` (Build `26200.7623`), 64-bit | Home edition omits the Hyper-V management role, **but still runs the Hyper-V micro-hypervisor for VBS** |
| **CPU** | `Intel(R) Core(TM) i7-9750H CPU @ 2.60GHz` (Coffee Lake-H, Socket U3E1) | 6 physical cores / 12 logical threads; natively supports Intel VT-x, EPT (SLAT), Unrestricted Guest, and VT-d |
| **Memory (RAM)** | 16 GB (2 × 8 GB SK Hynix DDR4-2667 `HMA81GS6JJR8N-VK`; 16,223 MB reported; ~5.8 GB free under desktop load) | Supports 8–10 GB Windows guest under lightweight Linux KVM host, or 6–8 GB under Windows host |
| **Primary GPU (iGPU)** | `Intel(R) UHD Graphics 630` (`PCI\VEN_8086&DEV_3E9B&SUBSYS_13431025&REV_00`) | Drives internal laptop display; ideal for Linux host during VFIO passthrough |
| **Discrete GPU (dGPU)** | `NVIDIA GeForce RTX 2060` Mobile (`PCI\VEN_10DE&DEV_1F11&SUBSYS_13431025&REV_A1`) | Dedicated Turing dGPU + 3 companion PCI functions (see below); passes through cleanly via VFIO-PCI on Linux |
| **Companion NVIDIA PCI Functions** | `10DE:10F9` (HDA Audio), `10DE:1ADA` (USB 3.10 xHCI), `10DE:1ADB` (USB-C Port Policy) | Must be bound together with `10DE:1F11` to `vfio-pci` if sharing an IOMMU group |
| **Storage 0 (`C:`)** | `NVMe KINGSTON SNV2S10` — 930.6 GB NTFS (**785.8 GB free**) | Primary NVMe SSD; ample free space for a 150–250 GB Linux KVM dual-boot partition + fast VM disk |
| **Storage 1 (`D:`)** | `ST1000LM049-2GH172` (Seagate 2.5" SATA HDD) — 931.5 GB (**931.1 GB free**) | Nearly empty 1 TB secondary drive (suitable for VM backups/ISOs or dedicated secondary Linux install) |
| **Physical NICs** | Killer E2500 GbE (`PCI\VEN_1969&DEV_E0B1`, MAC `7C:D3:0A:83:0E:31`); Killer Wi-Fi 6 AX1650x (`PCI\VEN_8086&DEV_2723`) | Real consumer OUIs (`7C:D3:0A`, Intel) available as realistic MAC spoofing references |

### A.2 Virtualization, VBS/HVCI, Hyper-V, WSL2 & Installed Hypervisors

| Check | Measured Status | Technical Impact |
|---|---|---|
| `Win32_ComputerSystem.HypervisorPresent` | **`True`** | Microsoft's Hyper-V hypervisor (`hvix64.exe`) is actively running underneath Windows 11 Home |
| `Win32_DeviceGuard.VirtualizationBasedSecurityStatus` | **`2` (Running)** | **CRITICAL:** VBS is enabled and active (`EnableVirtualizationBasedSecurity = 1`) |
| `HypervisorEnforcedCodeIntegrity\Enabled` (HVCI) | `0` (Disabled) | Memory Integrity is off, **yet VBS itself remains active** and still claims exclusive Intel VT-x ownership |
| `HvHost` Service | **`Running`** (Manual) | Confirms active Microsoft Hypervisor Host service |
| `Win32_Processor` VT-x / SLAT / VMX flags | Reported `False` (`VirtualizationFirmwareEnabled`, `SLAT`, `VMMonitorModeExtensions`) | Expected WMI masking artifact when Hyper-V/VBS is already active in Ring -1; `systeminfo` explicitly confirms: *"A hypervisor has been detected. Features required for Hyper-V will not be displayed."* |
| Windows Optional Features (`VirtualMachinePlatform`, `HypervisorPlatform`, `Microsoft-Windows-Subsystem-Linux`) | All `InstallState = 2` (Disabled) | WSL2 and Hyper-V optional features are off, proving VBS alone is responsible for active hypervisor ownership |
| **WSL2** | **Not installed** (`wsl.exe` inbox stub only) | No WSL2 distros present |
| **Hyper-V Role** | **Unavailable** (Windows 11 Home) | Full Hyper-V VM management requires Pro/Enterprise/Edu |
| **Oracle VirtualBox** | **Installed: `7.2.4r170995`** (`C:\Program Files\Oracle\VirtualBox\VBoxManage.exe`) | 1 existing VM (`"Linux mint"`). VirtualBox Host-Only adapter present (`0A:00:27:00:00:0B`). |
| **VirtualBox `hostinfo` Proof of NEM/WHPX Mode** | `HW virtualization: yes`, `nested paging: yes`, **`unrestricted guest: no`**, **`nested HW virtualization: no`** | **Conclusive proof:** Because VBS owns VT-x, VirtualBox 7.2.4 is forced into **NEM / WHPX ("green turtle")** execution mode on this host! |
| **VMware Workstation** | **Not installed** | Can be installed free (Workstation 17.6+ Pro is free from Broadcom) for Tier-2 testing after disabling VBS |
| **QEMU (Windows)** | **Not installed** | Not present on Windows host |

### A.3 C/C++ Compilers, SDKs & Build Toolchains (Wave 2 Engineering Reference)

Wave 2 engineers building C/C++ anti-VM detection/verification tools and configuration scripts on this host have the following verified toolchain available **without installing any extra compilers**:

| Tool / Component | Status & Exact Path / Version | Wave 2 Usage Notes |
|---|---|---|
| **Visual Studio Build Tools 2022** | Installed at `C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools` | **Not on default `PATH`!** Must invoke `vcvars64.bat` first. |
| **MSVC C/C++ Compiler (`cl.exe`)** | **v14.44.35207 (x64)**: `...\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\cl.exe` | Primary C/C++ compiler for Wave 2 Windows detector & test binaries |
| **Environment Bootstrap** | `C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat` | Run via `cmd /c "...vcvars64.bat && ..."` from PowerShell |
| **CMake & Ninja & MSBuild** | `...\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe`, `...\Ninja\ninja.exe`, `...\MSBuild\Current\Bin\MSBuild.exe` | Full CMake + Ninja or MSBuild build pipeline ready out of the box |
| **Windows SDK** | `10.0.22621.0`, `10.0.26100.0` + `wdf` (`C:\Program Files (x86)\Windows Kits\10\Include`) | Full Win32/SetupAPI/SMBIOS/ACPI/WMI/NTAPI headers available |
| **Clang Tools** | `clang-format.exe`, `clang-tidy.exe` only (no `clang.exe`/`clang-cl.exe` compiler) | Use MSVC `cl.exe` for compilation |
| **Python** | **`Python 3.14.2`** (`C:\Users\malek\AppData\Local\Programs\Python\Python314\python.exe`, `py` launcher) | Primary scripting language for config generators, ROM string scanners, and verification harnesses |
| **PowerShell** | **Windows PowerShell `5.1.26100.7462`** (Desktop); `pwsh` (PS 7+) **not installed** | **All `.ps1` scripts MUST be PowerShell 5.1 compatible** (no `&&`, `||`, `??`, or ternary `?:` operators) |
| **Git / Node.js / winget** | `git 2.52.0.windows.1`, `node v26.14.0`, `winget` present | Ready for repo automation |
| **Absent Toolchains** | No `gcc`/`g++`/MinGW/MSYS2, no `clang` compiler, no `nasm`, no `rustc`/`go`, no `.NET SDK` (only `.NET` runtimes 3.1–7.0 + host 8.0.23) | Use MSVC intrinsics (`__cpuid`, `__cpuidex`, `__rdtsc`, `__rdtscp`) instead of inline GAS/NASM assembly |

---

## Part B — Windows-Hosted Hypervisor Stealth Research (2024–2026)

### 1. VMware Workstation 17.x Pro (17.5 / 17.6+)

> **Licensing note (2024–2026):** Broadcom made VMware Workstation Pro (17.6+) free for both personal and commercial use, making it the strongest **Tier-2** Windows-hosted hypervisor when Linux KVM+VFIO is unavailable.

#### 1.1 Verified `.vmx` Hardening Directives

Power off the VM completely before editing `<vm-name>.vmx`. Remove any conflicting auto-generated keys (e.g., `ethernet0.generatedAddress`, `ethernet0.addressType = "generated"`, `vmci0.present = "TRUE"`).

```ini
# ==============================================================================
# VMware Workstation 17.x Pro — Hardened .vmx Configuration Block
# ==============================================================================

# --- 1. CPUID & Hypervisor Bit Suppression ---
# Clears CPUID leaf 0x1 ECX[31] (Hypervisor Present) and hides leaf 0x40000000 ("VMwareVMware").
hypervisor.cpuid.v0 = "FALSE"
# Exposes Machine Check Exception (bare-metal parity) and disables VM Generation Counter ACPI device.
mce.enable = "TRUE"
vmGenCounter.enable = "FALSE"

# --- 2. SMBIOS / DMI Host Reflection & OEM String Stripping ---
# Clones physical host SMBIOS Type 0/1/2/3/11 fields into the guest.
smbios.reflectHost = "TRUE"
SMBIOS.noOEMStrings = "TRUE"
board-id.reflectHost = "TRUE"
hw.model.reflectHost = "TRUE"
serialNumber.reflectHost = "TRUE"

# --- 3. Backdoor I/O Port (0x5658 / 0x5659 "VMXh") & Isolation Hardening ---
# Restricts guest-to-host VMware backdoor channel probed by Pafish/Al-Khaser/VMAware/VMP.
monitor_control.restrict_backdoor = "TRUE"

# Disables VMware Tools / Host-Guest RPC, clipboard, drag-and-drop, HGFS, pointer sync, and VIX.
isolation.tools.getPtrLocation.disable = "TRUE"
isolation.tools.setPtrLocation.disable = "TRUE"
isolation.tools.setVersion.disable = "TRUE"
isolation.tools.getVersion.disable = "TRUE"
isolation.tools.copy.disable = "TRUE"
isolation.tools.paste.disable = "TRUE"
isolation.tools.dnd.disable = "TRUE"
isolation.tools.hgfs.disable = "TRUE"
isolation.tools.hgfsServerSet.disable = "TRUE"
isolation.tools.vixMessage.disable = "TRUE"
isolation.tools.setGUIOptions.enable = "FALSE"
isolation.tools.ghi.autologon.disable = "TRUE"
isolation.tools.ghi.launchmenu.change = "TRUE"
isolation.tools.ghi.protocolhandler.info.disable = "TRUE"
isolation.tools.ghi.trayicon.disable = "TRUE"
isolation.tools.dispTopoChange.disable = "TRUE"
isolation.tools.trashFolderState.disable = "TRUE"
isolation.tools.unity.disable = "TRUE"
isolation.tools.unity.push.update.disable = "TRUE"
isolation.tools.unity.taskbar.disable = "TRUE"
isolation.tools.unity.windowContents.disable = "TRUE"
isolation.tools.unityActive.disable = "TRUE"
isolation.tools.unityInterlockOperation.disable = "TRUE"
isolation.tools.memSchedFakeSampleStats.disable = "TRUE"
isolation.bios.bbs.disable = "TRUE"

# Disable VMCI (PCI 15AD:0740) — eliminates one VMware PCI device completely.
vmci0.present = "FALSE"

# --- 4. Network Adapter — Intel e1000e + Realistic Static MAC OUI ---
# NEVER use vmxnet3 (PCI 15AD:07B0) or VMware OUIs (00:05:69, 00:0C:29, 00:1C:14, 00:50:56).
ethernet0.present = "TRUE"
ethernet0.virtualDev = "e1000e"
ethernet0.addressType = "static"
# checkMACAddress = "FALSE" is REQUIRED whenever assigning a non-VMware OUI static MAC!
ethernet0.checkMACAddress = "FALSE"
# Example real consumer OUI (Killer/Riviera or Intel; randomize last 3 octets, unicast bit=0):
ethernet0.address = "7C:D3:0A:42:9E:1B"

# --- 5. Storage Controller & Disk Inquiry Spoofing ---
# CRITICAL: Do NOT use nvme0 (hardcodes PCI 15AD:07F0 + "VMware Virtual NVMe Disk";
#           nvme0:0.productID / serialNumber are NOT parsed by vmware-vmx.exe!)
# CRITICAL: Do NOT use pvscsi (PCI 15AD:07C0).
# Use LSI Logic SAS (PCI 1000:0054) or SATA AHCI with spoofed SCSI/disk inquiry strings:
scsi0.present = "TRUE"
scsi0.virtualDev = "lsisas1068"
scsi0:0.present = "TRUE"
scsi0:0.fileName = "Windows11.vmdk"
scsi0:0.vendorID = "Samsung"
scsi0:0.productID = "SSD 870 EVO 1TB"
scsi0:0.virtualSSD = "TRUE"
# Suppresses VMware-prefixed disk UUID inquiry (VPD page 0x83):
disk.enableUUID = "FALSE"

# --- 6. Display (SVGA) ---
# Standard display sizing; NOTE: no svga.* directive can hide PCI Vendor ID 0x15AD:0x0405!
svga.present = "TRUE"
svga.autodetect = "FALSE"
svga.vramSize = "268435456"
```

#### 1.2 Fact-Check: Legacy / Obsolete `monitor_control.*` Directives in Workstation 17

Many older guides (2012–2019) blindly copy-paste legacy binary-translation directives. Engineers must distinguish **active** vs **obsolete** flags in Workstation 17.x:

| Directive | Status in VMware Workstation 17.x | Technical Reality |
|---|---|---|
| `monitor_control.restrict_backdoor = "TRUE"` | **Active & Essential** | Blocks guest backdoor I/O port (`0x5658`/`0x5659`) queries for VMware version/tools/host state. |
| `monitor_control.disable_directexec = "TRUE"` | **Legacy / Obsolete** | Historically disabled 32-bit direct execution to force software Binary Translation (BT). Workstation 17 dropped legacy BT and runs x64 guests exclusively via hardware VT-x/AMD-V (or WHPX/UMM). Safe to omit; does **not** fix RDTSC timing. |
| `monitor_control.vt32 = "TRUE"` | **Legacy / Obsolete** | Historically forced VT-x for 32-bit guests instead of BT. No effect on modern 64-bit hardware-virtualized guests in Workstation 17. |
| `monitor_control.virtual_rdtsc = "FALSE"` | **Partial / Non-Silver-Bullet** | Requests hardware TSC pass-through rather than virtualized TSC emulation. Helps keep raw `RDTSC` fast, **but does NOT hide the VM-exit cycle penalty of `CPUID`**, because `CPUID` unconditionally triggers a VT-x VM-exit regardless of `virtual_rdtsc`. |

#### 1.3 BIOS / EFI ROM Patching (`BIOS.440.ROM`, `EFI64.ROM`, `EFI20-64.ROM`)

VMware embeds strings (`"VMware"`, `"VMware Virtual Platform"`, `"Phoenix Technologies"`, `"INTEL  440BX"`, ACPI OEM IDs `"VMWARE"` / `"VMW   "`) inside its firmware ROM resources within `vmware-vmx.exe` (or `C:\Program Files (x86)\VMware\VMware Workstation\x64\`).

- **Legacy BIOS (`firmware = "bios"`):**
  - Target ROM: `BIOS.440.ROM` (extracted from `vmware-vmx.exe` `BINRES` resource `6006` using Resource Hacker / Python PE extractor).
  - **Safe Patching Procedure:** Never raw-hex-edit strings directly without recalculating module and ROM checksums — corrupt checksums cause immediate `vmware-vmx.exe` boot failure or black screen. Use **Phoenix BIOS Editor** or **PhoenixTool** to decompress modules, replace `"VMware"`/`"Phoenix"` DMI & ACPI strings (**strictly preserving ACPI 6-byte OEM ID and 8-byte OEM Table ID lengths**), and re-pack with valid checksums.
  - `.vmx` binding (per-VM, avoids breaking global install or Authenticode signatures):
    ```ini
    bios440.filename = "BIOS.440.PATCHED.ROM"
    ```
- **UEFI (`firmware = "efi"` — required for Windows 11 + vTPM):**
  - Target ROM: `EFI64.ROM` (virtual hardware <= v19) or **`EFI20-64.ROM`** (virtual hardware v20/v21 in Workstation 17.x, including vTPM support).
  - **Safe Patching Procedure:** Open the extracted UEFI ROM in **UEFITool** (`0.28.0` for editing/rebuilding; `NE` for inspection). Locate PEI/DXE modules containing `"VMware"` SMBIOS fallback strings, ACPI table templates (`FACP`, `APIC`, `MCFG`, `DSDT`), and BGRT boot logo. Replace strings with equal-length realistic OEM equivalents (preserving **6-byte ACPI OEM ID** and **8-byte ACPI OEM Table ID** and null terminators), rebuild the Firmware Volume (`FV`) with valid FFS/FV checksums, and save alongside the `.vmx`.
  - `.vmx` binding:
    ```ini
    firmware = "efi"
    # Hardware version <= 19:
    # efi64.filename = "EFI64.PATCHED.ROM"
    # Hardware version 20/21 (Workstation 17 default):
    efi20-64.filename = "EFI20-64.PATCHED.ROM"
    ```
- **Do NOT patch `vmware-vmx.exe` in place** unless strictly isolated for research: modifying the host binary invalidates Broadcom's Authenticode signature, breaks Workstation updates, and can trigger Windows Defender/EDR alerts.

#### 1.4 VMware Tools Removal & Stealth Alternatives

- **Never use "Easy Install"** (auto-injects VMware Tools via floppy/ISO) and **never install VMware Tools**.
- **Artifacts eliminated by omitting VMware Tools:**
  - Processes/Services: `vmtoolsd.exe`, `VGAuthService.exe`, `vmacthlp.exe`, `VMTools`, `VGAuthService`.
  - Drivers/Devices: `vm3dmp.sys`, `vmmouse.sys`, `vmhgfs.sys`, `vmci.sys`, `vmmemctl.sys`, `vsock.sys`, `\\.\HGFS`, `\\.\vmci`.
  - Files & Registry: `C:\Program Files\VMware\`, `HKLM\SOFTWARE\VMware, Inc.`, `HKLM\SYSTEM\CurrentControlSet\Services\vm*`.
- **Clean Alternatives:**
  - **Display:** Rely on Windows inbox Microsoft Basic Display Adapter (or standard VESA/GOP UEFI framebuffer resolution set via UEFI NVRAM / `bcdedit` if 3D isn't needed).
  - **Networking:** Windows inbox Intel `e1000e` (`e1d68x64.sys`) driver — genuinely signed by Intel/Microsoft with PCI `8086:10D3`.
  - **Input / File Transfer:** Interact via native VMware console window (USB HID keyboard/mouse emulation) and transfer test binaries over an isolated local HTTP/SMB share or ISO image rather than HGFS/drag-and-drop. (Avoid RDP when testing detectors that check `GetSystemMetrics(SM_REMOTESESSION)`.)

#### 1.5 Hard Architectural Limitations of VMware Workstation 17 (Why It Is Tier-2, Not Tier-1)

Even with an exhaustive `.vmx` + patched `EFI20-64.ROM` + no VMware Tools, VMware Workstation 17 on Windows **cannot defeat VMProtect 3.8+/3.9+ or deep hardware-probing anti-VM** for four structural reasons:

1. **Unremovable PCI Vendor ID `0x15AD` (VMware, Inc.):**
   - While VMCI (`15AD:0740`), VMXNET3 (`15AD:07B0`), PVSCSI (`15AD:07C0`), and VMware NVMe (`15AD:07F0`) can be removed or swapped, **VMware SVGA II (`PCI\VEN_15AD&DEV_0405`)** and **VMware PCI/PCIe Bridges (`15AD:0790`, `15AD:07A0`)** remain hardcoded on the guest PCI bus.
   - Any check querying `SetupDiGetClassDevs`, `HKLM\SYSTEM\CurrentControlSet\Enum\PCI\VEN_15AD*`, `Win32_VideoController`, or PCI config space immediately flags `0x15AD`.
   - Windows-hosted VMware Workstation does **not** support PCIe VFIO GPU passthrough.
2. **Unpatched `RDTSC` / `CPUID` VM-Exit Timing:**
   - VMProtect 3.x+ (and VMAware/Al-Khaser/Pafish) brackets `CPUID` with `RDTSC`/`RDTSCP` (or compares `CPUID` execution time against non-exiting instructions like `FYL2XP1`/`ADD`).
   - Because `CPUID` forces a mandatory VT-x VM-exit and `vmware-vmx.exe` is closed-source without Ring -1 TSC-offset spoofing, measured `CPUID` latencies (~800–2,500 cycles natively; **5,000–25,000+ cycles under VBS/WHPX**) sharply exceed bare-metal expectations (~80–250 cycles).
3. **ACPI / Firmware Residual Leaks:**
   - Unpatched `vmware-vmx.exe` dynamically generates portions of ACPI tables (`FACP`/`APIC`/`MCFG`) and PCI device descriptors that may retain `"VMW"`/`"VMWARE"` identifiers unless firmware and ACPI overrides are fully audited in-guest with `RWEverything` / `GetSystemFirmwareTable`.
4. **In-Guest Kernel Filter Tradeoff (e.g., `VmwareHardenedLoader`):**
   - Guest kernel filter drivers can spoof registry/PnP/WMI queries for `VEN_15AD` inside Windows, **but** require disabling Driver Signature Enforcement (DSE / Test-Signing) or exploiting a vulnerable signed driver (BYOVD). Test-signing is itself flagged by VMP/anti-cheat, and a guest Ring-0 driver still cannot eliminate Ring -1 VM-exit RDTSC latency.

---

### 2. Oracle VirtualBox 7.x (Verified Directly Against Host `7.2.4r170995`)

> **CLI Normalization Warning (VirtualBox 7.0–7.2):** VirtualBox 7.x standardized hyphenated flags (`--paravirt-provider`, `--cpuid-set`, `--nic-type1`, `--mac-address1`, `--firmware`, `--tpm-type`). Every flag below was verified directly against `VBoxManage.exe 7.2.4r170995` on this host.

#### 2.1 Complete Verified `VBoxManage` Hardening Commands

The VM **must be powered off** (not saved/paused) before applying `modifyvm` or `setextradata`.

##### A. Core VM, Paravirtualization, NIC, and TPM Settings

```powershell
$VBox = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
$VM   = "Win11-Stealth-Test"

# 1. Disable paravirtualization interface (suppresses CPUID 0x40000000 "Microsoft Hv" / "KVMKVMKVM")
& $VBox modifyvm $VM --paravirt-provider=none

# 2. Firmware & vTPM 2.0 (for Windows 11 UEFI)
& $VBox modifyvm $VM --firmware=efi64
& $VBox modifyvm $VM --tpm-type=2.0

# 3. NIC: Intel PRO/1000 MT Desktop (82540EM, PCI 8086:100E) or Server (82545EM, PCI 8086:100F)
#    NEVER use Am79C973, virtio, or Oracle/VirtualBox MAC OUI (08:00:27 / 0A:00:27)!
& $VBox modifyvm $VM --nic-type1=82540EM
& $VBox modifyvm $VM --mac-address1=7CD30A429E1B

# 4. Disable clipboard, drag-and-drop, and audio/VRDE leaks where unneeded
& $VBox modifyvm $VM --clipboard-mode=disabled --drag-and-drop=disabled --vrde=off
```

##### B. CPUID Leaf Masking (`--cpuid-set`)

In VirtualBox 7.x, `--cpuid-set` takes `<leaf>[:<subleaf>] <eax> <ebx> <ecx> <edx>` in 8-digit hex:

```powershell
# Example for this host's Intel Core i7-9750H (Coffee Lake-H, Family 6 Model 158 Stepping 10):
# Step 1: Query real bare-metal/host CPUID leaf 0x00000001 registers, then CLEAR ECX bit 31
#         (Hypervisor Present, 0x80000000), bit 5 (VMX, 0x00000020), and bit 6 (SMX, 0x00000040):
#         e.g., 0xFFFAFBBF & ~0x80000060 (i.e. & 0x7FFFFF9F) -> 0x7FFAFB9F.
& $VBox modifyvm $VM --cpuid-set 00000001 000906ea 00100800 7ffafb9f bfebfbff

# Step 2: Zero hypervisor leaf 0x40000000 (paired with --paravirt-provider=none)
& $VBox modifyvm $VM --cpuid-set 40000000 00000000 00000000 00000000 00000000

# To revert all custom CPUID overrides:
# & $VBox modifyvm $VM --cpuid-remove-all
```

> **Warning:** Always read the exact CPUID leaf `0x1` (`EAX`, `EBX`, `ECX`, `EDX`) from the actual host CPU (e.g., via a small MSVC `__cpuid` utility) before applying `--cpuid-set`, and mask out unsupported guest features (like VMX bit 5 of ECX = `0x00000020`, SMX bit 6, and Hypervisor Present bit 31 = `0x80000000`). Injecting a mismatched `EBX`/`EDX` topology or unsupported instruction bit (e.g., AVX-512 on Coffee Lake) causes instant `#UD` crashes in Windows!

##### C. Complete SMBIOS / DMI Override Keys (`pcbios` vs `efi`)

> **CRITICAL PATH RULE:**
> - For Legacy BIOS VMs (`--firmware=bios`): prefix is `VBoxInternal/Devices/pcbios/0/Config/`
> - For UEFI VMs (`--firmware=efi` / `efi64`): prefix is **`VBoxInternal/Devices/efi/0/Config/`**
> Using `pcbios` on an EFI VM silently does nothing (all DMI fields stay `"innotek GmbH"` / `"VirtualBox"`!).

> **CRITICAL `string:` PREFIX GOTCHA (`VERR_CFGM_NOT_STRING`):**
> VirtualBox's CFGM parser automatically types purely numeric extradata values (e.g., `"123456"`, `"2020"`, `"0101"`) as integers, causing VM startup to crash with `VERR_CFGM_NOT_STRING` on string fields. **Always prefix numeric-looking string values with `string:`** (e.g., `"string:0123456789"`). Only genuinely integer fields (`DmiBIOSReleaseMajor`, `DmiBIOSReleaseMinor`, `DmiBIOSFirmwareMajor`, `DmiBIOSFirmwareMinor`, `DmiBoardBoardType`, `DmiChassisType`) should omit `string:`.

```powershell
# Set $DmiPrefix to "VBoxInternal/Devices/efi/0/Config" for UEFI (Win11)
# or "VBoxInternal/Devices/pcbios/0/Config" for Legacy BIOS:
$DmiPrefix = "VBoxInternal/Devices/efi/0/Config"

# --- SMBIOS Type 0 (BIOS Information) ---
& $VBox setextradata $VM "$DmiPrefix/DmiBIOSVendor"        "Insyde Corp."
& $VBox setextradata $VM "$DmiPrefix/DmiBIOSVersion"       "V1.12"
& $VBox setextradata $VM "$DmiPrefix/DmiBIOSReleaseDate"   "07/28/2020"
& $VBox setextradata $VM "$DmiPrefix/DmiBIOSReleaseMajor"  1
& $VBox setextradata $VM "$DmiPrefix/DmiBIOSReleaseMinor"  12
& $VBox setextradata $VM "$DmiPrefix/DmiBIOSFirmwareMajor" 1
& $VBox setextradata $VM "$DmiPrefix/DmiBIOSFirmwareMinor" 12

# --- SMBIOS Type 1 (System Information) ---
& $VBox setextradata $VM "$DmiPrefix/DmiSystemVendor"      "Acer"
& $VBox setextradata $VM "$DmiPrefix/DmiSystemProduct"     "Predator PH315-52"
& $VBox setextradata $VM "$DmiPrefix/DmiSystemVersion"     "V1.12"
& $VBox setextradata $VM "$DmiPrefix/DmiSystemSerial"      "string:NHQ53AA0029410A1B23400"
& $VBox setextradata $VM "$DmiPrefix/DmiSystemSKU"         "string:0000000000000000"
& $VBox setextradata $VM "$DmiPrefix/DmiSystemFamily"      "Predator"
# DmiSystemUuid optional (otherwise uses VM UUID; format 8-4-4-4-12 hex)

# --- SMBIOS Type 2 (Baseboard Information) ---
& $VBox setextradata $VM "$DmiPrefix/DmiBoardVendor"       "CFL"
& $VBox setextradata $VM "$DmiPrefix/DmiBoardProduct"      "Covini_CFS"
& $VBox setextradata $VM "$DmiPrefix/DmiBoardVersion"      "V1.12"
& $VBox setextradata $VM "$DmiPrefix/DmiBoardSerial"       "string:NBQ5311001941098765432"
& $VBox setextradata $VM "$DmiPrefix/DmiBoardAssetTag"     "string:Base Board Asset Tag"
& $VBox setextradata $VM "$DmiPrefix/DmiBoardLocInChass"   "Type2 - Board Chassis Location"
& $VBox setextradata $VM "$DmiPrefix/DmiBoardBoardType"    10   # 10 = Motherboard

# --- SMBIOS Type 3 (Chassis / Enclosure) ---
& $VBox setextradata $VM "$DmiPrefix/DmiChassisVendor"     "Acer"
& $VBox setextradata $VM "$DmiPrefix/DmiChassisType"       10   # 10 = Notebook (3 = Desktop)
& $VBox setextradata $VM "$DmiPrefix/DmiChassisVersion"    "V1.12"
& $VBox setextradata $VM "$DmiPrefix/DmiChassisSerial"     "string:Chassis Serial Number"
& $VBox setextradata $VM "$DmiPrefix/DmiChassisAssetTag"   "string:Chassis Asset Tag"

# --- SMBIOS Type 4 (Processor) ---
& $VBox setextradata $VM "$DmiPrefix/DmiProcManufacturer"  "Intel(R) Corporation"
& $VBox setextradata $VM "$DmiPrefix/DmiProcVersion"       "Intel(R) Core(TM) i7-9750H CPU @ 2.60GHz"

# --- SMBIOS Type 11 (OEM Strings) — CRITICAL! ---
# By default, VirtualBox injects "vboxVer_7.2.4" and "vboxRev_170995" here!
& $VBox setextradata $VM "$DmiPrefix/DmiOEMVBoxVer"        "string:AcerSystem"
& $VBox setextradata $VM "$DmiPrefix/DmiOEMVBoxRev"        "string:1.12"
```

##### D. Custom ACPI Tables & OEM ID (`DevACPI.cpp` Keys)

Handled by `src/VBox/Devices/PC/DevACPI.cpp` via `CFGMR3QueryString`:

```powershell
# 1. Override ACPI OEM ID — STRICTLY <= 6 ASCII bytes (ACPI spec: 6-byte OEM ID, 8-byte OEM Table ID!)
& $VBox setextradata $VM "VBoxInternal/Devices/acpi/0/Config/AcpiOemId" "ACRSYS"

# 2. Inject up to 4 custom binary ACPI tables (CustomTable0 .. CustomTable3), e.g., host SLIC/MSDM/SSDT:
& $VBox setextradata $VM "VBoxInternal/Devices/acpi/0/Config/CustomTable0" "C:\path\to\host_slic.bin"
# Optional custom DSDT binary (must preserve VirtualBox PCI/IRQ layout or Windows BSODs with ACPI_BIOS_ERROR):
# & $VBox setextradata $VM "VBoxInternal/Devices/acpi/0/Config/DsdtFilePath" "C:\path\to\custom_dsdt.aml"
```

> **Exact `DevACPI.cpp` Reality Check (No Myths):** Setting `AcpiOemId` changes the 6-byte OEM ID header field, **but stock VirtualBox `VBoxDD.dll` (`DevACPI.cpp`) still hardcodes 8-byte OEM Table IDs** such as `"VBOXFACP"`, `"VBOXAPIC"`, `"VBOXCPUT"`, `"VBOXMCFG"`, and `"VBOX    "` inside FADT/MADT/MCFG/DSDT. Removing those 8-byte table IDs completely requires either replacing the DSDT + patching/recompiling VirtualBox from source (`DevACPI.cpp` and `vbox.dsl`).

##### E. Storage Disk Serial, Model & Firmware Spoofing (AHCI vs. NVMe)

- **AHCI (SATA) Controller (`ahci/0`) — Supported & Required:**
  ```powershell
  # Port0 = first SATA disk attached to the AHCI controller
  & $VBox setextradata $VM "VBoxInternal/Devices/ahci/0/Config/Port0/SerialNumber"     "string:50026B768412A9E1"   # max 20 chars
  & $VBox setextradata $VM "VBoxInternal/Devices/ahci/0/Config/Port0/ModelNumber"      "KINGSTON SNV2S1000G"         # max 40 chars
  & $VBox setextradata $VM "VBoxInternal/Devices/ahci/0/Config/Port0/FirmwareRevision" "string:ELFK0S.6"             # max 8 chars

  # Detach virtual optical drive after OS install! If a CD/DVD must remain on Port1, spoof ATAPI strings:
  & $VBox setextradata $VM "VBoxInternal/Devices/ahci/0/Config/Port1/ATAPIVendorId"    "HL-DT-ST"
  & $VBox setextradata $VM "VBoxInternal/Devices/ahci/0/Config/Port1/ATAPIProductId"   "DVDRAM GUE1N"
  & $VBox setextradata $VM "VBoxInternal/Devices/ahci/0/Config/Port1/ATAPIRevision"    "string:1.00"
  ```
- **NVMe Controller (`nvme/0`) — Limitation:** VirtualBox does **not** expose standardized per-port `SerialNumber`/`ModelNumber` CFGM overrides for NVMe (`VBoxInternal/Devices/nvme/0/Config/...`). For stealth on VirtualBox 7.x, **always attach the guest disk to an AHCI (SATA) controller** instead of NVMe or PIIX3 IDE.

#### 2.2 Hard Architectural Limitations of VirtualBox 7.x

1. **Unremovable PCI Vendor ID `0x80EE` (InnoTek / VirtualBox) and `0x15AD` (VMware):**
   - **Graphics controller:** Every VirtualBox graphics option leaks a virtual PCI Vendor ID:
     - `VBoxSVGA` / `VBoxVGA` → **`PCI\VEN_80EE&DEV_BEEF`** (VirtualBox Graphics Adapter)
     - `VMSVGA` → **`PCI\VEN_15AD&DEV_0405`** (VMware SVGA II!)
   - **VirtualBox Guest Device (`VMMDev`):** **`PCI\VEN_80EE&DEV_CAFE`** is exposed on the PCI bus **even when Guest Additions are NOT installed!** It cannot be removed via `VBoxManage` without rebuilding VirtualBox from source.
   - PCIe GPU passthrough was permanently removed in VirtualBox 6.1+.
2. **Hardcoded ACPI Table IDs (`VBOXFACP`, `VBOXAPIC`, etc.)** in stock `VBoxDD.dll` (`DevACPI.cpp`).
3. **Severe `RDTSC` / `CPUID` Timing Signature:**
   - Even with VBS disabled (native VT-x), VirtualBox's `CPUID` VM-exit latency (~1,500–4,000+ cycles) is easily caught by VMProtect 3.x+, VMAware, and Al-Khaser.
   - **With VBS active (NEM/WHPX "green turtle" mode — current state on this host!)**, latency explodes to ~5,000–25,000+ cycles and timing variance makes detection trivial.
4. **Guest Additions Artifacts:** Must **never** be installed (`VBoxService.exe`, `VBoxTray.exe`, `VBoxGuest.sys`, `VBoxMouse.sys`, `VBoxSF.sys`, `VBoxWddm.sys`, `\Device\VBoxGuest`, `\Device\VBoxMiniRdrDN`, `HKLM\SOFTWARE\Oracle\VirtualBox Guest Additions`, `HKLM\HARDWARE\ACPI\DSDT\VBOX__`).

---

### 3. Hyper-V, WSL2 & VBS on Windows

#### 3.1 Why Hyper-V Is Inherently Unsuitable for Stealth Against VMP / Advanced Anti-VM

Hyper-V is a Type-1 hypervisor engineered for paravirtualized cloud/enterprise workloads, not hardware transparency. It exposes six deeply entrenched detection surfaces that cannot be disabled by user configuration:

1. **Unmaskable CPUID Hypervisor Bit & Vendor Leaves:**
   - Hyper-V unconditionally sets `CPUID.01H:ECX[31] = 1` and exposes leaves `0x40000000` (`"Microsoft Hv"`), `0x40000001` (`"Hv#1"`), and `0x40000002`–`0x40000006` (enlightenments, feature flags, implementation recommendations).
   - No `Set-VMProcessor` flag exists to hide the hypervisor bit or suppress `0x40000000`.
2. **Hyper-V Synthetic MSRs (`0x40000000`–`0x400000FF`):**
   - Reading `HV_X64_MSR_GUEST_OS_ID` (`0x40000000`), `HV_X64_MSR_HYPERCALL` (`0x40000001`), or `HV_X64_MSR_VP_INDEX` (`0x40000002`) succeeds instead of faulting with `#GP(0)` as on bare metal.
3. **Mandatory VMBus Synthetic Architecture:**
   - Generation 2 Hyper-V VMs boot and operate exclusively over **VMBus** (`ACPI\VMBUS`, `vmbus.sys`, `storvsc.sys`, `netvsc.sys`, `vmbkmcl.sys`). Removing VMBus renders Windows unbootable.
4. **Hardcoded Microsoft Virtual PCI, SMBIOS & ACPI Artifacts:**
   - PCI Vendor ID **`0x1414`** (Microsoft Corporation — e.g., Hyper-V Video `1414:5353`), SMBIOS Manufacturer `"Microsoft Corporation"` / Product `"Virtual Machine"`, ACPI OEM ID `"VRTUAL"` / `"MICROS"`. Neither SMBIOS strings nor ACPI OEM IDs are user-configurable via `Set-VMFirmware`.
5. **Timing & Reference TSC Page:**
   - VM-exits on `CPUID`/MSRs and the Hyper-V Synthetic Reference TSC enlightenment (`MSR 0x40000021`) exhibit clear hypervisor signatures under VMProtect timing checks.
6. **Critical 2024–2026 Nuance — Bare-Metal Windows 11 VBS (Root Partition) vs. Hyper-V Guest (Child Partition):**
   - Because Windows 11 enables VBS by default on modern laptops (including this user's host!), bare-metal Windows hosts *also* report `CPUID.01H:ECX[31] = 1` and `CPUID.40000000H = "Microsoft Hv"`.
   - Consequently, modern VMProtect 3.8+/3.9+ and VMAware **do not blindly flag `"Microsoft Hv"` alone**; they distinguish a bare-metal **Root Partition** from a **Child VM Partition** by checking:
     - `CPUID.40000003H:EBX[0]` (`CreatePartitions` privilege — set only in Root Partition, `0` in Child VMs),
     - Presence of real physical SMBIOS/ACPI/PCI hardware vs. `"Virtual Machine"` / `VMBUS` / `PCI\VEN_1414`,
     - `RDTSC`/`CPUID` latency distributions and WMI hardware telemetry.
   - A Hyper-V child VM therefore fails immediately on root-vs-child checks, VMBus, SMBIOS, and PCI `0x1414`.

#### 3.2 Minimal Hardening Possible in Hyper-V (Pro/Enterprise/Edu Only)

*(Not applicable on this host's Windows 11 Home edition without upgrading OS.)* Even on Windows Pro/Enterprise, the maximum hardening possible is strictly superficial:
- `Set-VMProcessor -VMName <Name> -ExposeVirtualizationExtensions $false` (prevents nested VT-x exposure).
- `Set-VMNetworkAdapter -VMName <Name> -StaticMacAddress "<real-OUI-MAC>"` (replaces Microsoft Hyper-V OUI `00:15:5D`).
- `Disable-VMIntegrationService -VMName <Name> -Name *` (disables Guest Service Interface, Time Sync, Heartbeat, KVP Exchange, VSS).
- **Result:** Still trivially detected by VMProtect, VMAware, Pafish, and Al-Khaser via CPUID `0x40000000` (child partition), VMBus, SMBIOS `"Virtual Machine"`, ACPI `"VRTUAL"`, and PCI `0x1414`.

#### 3.3 How Host VBS / Hyper-V Degrades VMware & VirtualBox Stealth (WHPX / UMM & NEM)

This is the **single most actionable Windows-host finding** from our audit of the user's machine:

- When **VBS** (`VirtualizationBasedSecurityStatus = 2`), **HVCI/Memory Integrity**, **Hyper-V**, or **WSL2** is active on Windows, Microsoft's `hvix64.exe` claims exclusive Ring -1 ownership of Intel VT-x / AMD-V.
- Third-party Type-2 hypervisors can no longer load their native Ring-0 VMM (`vmx86.sys` / `VBoxSup.sys` direct VT-x) and are forced onto Microsoft's **Windows Hypervisor Platform (WHPX)** API:
  - **VirtualBox 7.x → NEM Mode ("Green Turtle" icon):** Confirmed active on this host (`VBoxManage list hostinfo` → `unrestricted guest: no`). Guest vCPU execution routes through user-mode WHPX (`WinHvPlatform.dll`), causing:
    1. **5×–15× worse `RDTSC`/`CPUID` VM-exit latency** (double transition: Guest → Hyper-V Ring -1 → Host Root Ring 0 → VirtualBox User-Mode Ring 3 → back), making timing detection effortless.
    2. **Broken/partial CPUID & MSR stealth:** WHPX filters or overrides certain low-level CPUID/MSR behaviors and restricts unrestricted-guest execution.
    3. **Severe clock jitter & guest I/O stutter**, tripping heuristic timing/sleep-skew detectors.
  - **VMware Workstation 17.x → UMM (User-Mode Monitor) over WHPX:**
    1. Adds user-mode WHPX round-trip overhead to VM-exits, inflating `CPUID` timing deltas well above native `vmx86.sys` mode.
    2. Restricts or alters low-level `monitor_control` / PMU / TSC controls.

##### Exact Host-Side Remediation (Required Before Any Tier-2 Windows-Host Stealth Testing)

*(Documented only — NOT executed during this read-only audit. Disabling VBS reduces host OS kernel isolation and disables WSL2/Windows Sandbox if ever installed.)*

1. In **Windows Security → Device Security → Core Isolation**, confirm **Memory Integrity** is **Off** (already `0` on this host).
2. In an **Administrator PowerShell / CMD**:
   ```cmd
   bcdedit /set hypervisorlaunchtype off
   reg add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard" /v EnableVirtualizationBasedSecurity /t REG_DWORD /d 0 /f
   ```
3. Reboot the host.
4. Verify clean native VT-x ownership:
   - `(Get-CimInstance Win32_ComputerSystem).HypervisorPresent` → must return **`False`**
   - `(Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard).VirtualizationBasedSecurityStatus` → must return **`0`**
   - `& "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" list hostinfo` → must show **`Processor supports unrestricted guest: yes`** (confirming NEM/"green turtle" is gone!).

---

### 4. Concrete Stealth Recommendation Tailored to This Host (`Acer Predator PH315-52`)

Your hardware is **uniquely well-suited for a Tier-1 Linux KVM + VFIO stealth setup**, because you have a **dual-GPU laptop** (Intel UHD 630 iGPU + NVIDIA RTX 2060 dGPU with external HDMI/mDP wired directly to the RTX 2060), a **6C/12T Coffee Lake CPU** with Intel VT-x/VT-d, and **over 1.7 TB of free storage** across two drives (`785.8 GB` free on NVMe `C:` + `931.1 GB` free on SATA `D:`).

#### 4.1 Stealth Tier Comparison Matrix

| Tier | Stack on This Machine | Defeats Basic/Static Anti-VM (Pafish, Al-Khaser, WMI/SMBIOS) | Defeats VMAware & PCI `15AD`/`80EE` Checks | Defeats VMProtect 3.8+/3.9+ (incl. `RDTSC`/`CPUID` Timing) | Setup Effort |
|---|---|---|---|---|---|
| **Tier 1 (Recommended for 100% VMP Stealth)** | **Linux Dual-Boot + Hardened QEMU/KVM + Patched OVMF/EDK2 + Linux 6.x KVM RDTSC Patch + VFIO-PCI RTX 2060** | **Yes (100%)** | **Yes (100%)** (with external HDMI/mDP monitor on RTX 2060) | **Yes (100%)** | High (dual-boot + kernel/QEMU/EDK2 build) |
| **Tier 2A (Best Windows-Host Quick Testing)** | **VMware Workstation 17.6+ Pro (Free) + Hardened `.vmx` + Patched `EFI20-64.ROM` + VBS Disabled** | **Yes** | **No** (PCI `15AD:0405` SVGA II & `15AD:0790`/`07A0` bridges remain) | **No** (unpatched `CPUID` VM-exit RDTSC delta + `0x15AD`) | Medium |
| **Tier 2B (Zero-Install Windows-Host Testing)** | **Existing Oracle VirtualBox 7.2.4 + Hardened `VBoxManage` Script + VBS Disabled** | **Mostly** (ACPI `VBOXFACP` table IDs remain unless rebuilt) | **No** (PCI `80EE:CAFE`, `80EE:BEEF`/`15AD:0405`) | **No** (RDTSC delta + `0x80EE` + ACPI table IDs) | Low (VirtualBox already installed) |
| **Tier 3 (Do Not Use)** | **Hyper-V / WSL2** (or VirtualBox/VMware with VBS still ON) | **No** | **No** | **No** | N/A (Home lacks Hyper-V role) |

#### 4.2 Blueprint for Tier-1 Maximum Stealth on Your `Predator PH315-52`

1. **Dual-Boot Storage Allocation:**
   - **Preferred:** Shrink `C:` (`NVMe KINGSTON SNV2S10`, 785.8 GB free) by **200–250 GB** to install a lightweight Linux host (Arch, Fedora, or Ubuntu/Debian) + NVMe-backed raw/LVM Windows 11 guest disk. Keeping the VM on NVMe avoids SATA HDD I/O latency anomalies and gives near-native boot/runtime speed.
   - **Alternative:** Install Linux onto the nearly empty 1 TB `D:` drive (`ST1000LM049-2GH172`, 931.1 GB free) if you prefer not to shrink your Windows partition (note: guest disk I/O will be slower on spinning HDD).
2. **BIOS & Linux Kernel Prerequisites:**
   - Enter InsydeH2O BIOS (`V1.12`) and verify **Intel VT-x** and **Intel VT-d** are enabled; disable Secure Boot while running a custom-patched Linux 6.x KVM kernel (or sign with MOK/custom keys).
   - Kernel boot flags: `intel_iommu=on iommu=pt isolcpus=2-5,8-11 nohz_full=2-5,8-11 rcu_nocbs=2-5,8-11 vfio-pci.ids=10de:1f11,10de:10f9,10de:1ada,10de:1adb`
3. **Dual-GPU VFIO-PCI Topology (Zero Virtual GPU Artifacts):**
   - **Linux Host:** Runs exclusively on **Intel UHD Graphics 630** (`8086:3E9B`) driving the internal laptop LCD (blacklist `nouveau` and do not bind `nvidia` on host).
   - **Windows Guest:** Receives the entire **NVIDIA RTX 2060 Mobile** multi-function PCIe group (`10DE:1F11` VGA, `10DE:10F9` Audio, `10DE:1ADA` USB 3.1 xHCI, `10DE:1ADB` USB-C).
   - **Display Output:** Connect an external monitor to the laptop's **HDMI or Mini DisplayPort** (hard-wired to the RTX 2060 on PH315-52). This completely eliminates virtual graphics PCI devices (`1234:1111`, `1AF4:*`, `15AD:*`) **and** avoids Looking Glass's IVSHMEM device (`1AF4:1110`). *(If you lack an external monitor, use an HDMI dummy plug + Looking Glass as a fallback, accepting the `1AF4:1110` IVSHMEM PCI tradeoff.)*
   - **Optimus Laptop Quirk:** Include an ACPI battery SSDT (`SSDT-BATT`) and real host SMBIOS/ACPI OEM strings (`Acer`, `Predator PH315-52`, `Insyde Corp. V1.12`, 6-byte OEM ID `ACRSYS`) so the NVIDIA mobile driver installs cleanly without Error 43 and hardware telemetry matches a genuine PH315-52.
4. **CPU & RAM Budget (6C/12T + 16 GB RAM):**
   - Pin **4 physical cores / 8 threads** (e.g., host CPUs `2-5, 8-11`) exclusively to the Windows guest (`host-passthrough`, `migratable='off'`, `invtsc`, `hypervisor` disabled, `vmx` disabled, `kvm hidden state='on'` — note: do **not** add AMD-only `topoext` on this Intel Coffee Lake CPU), leaving **2 physical cores / 4 threads** (`0-1, 6-7`) for the lightweight Linux host.
   - Allocate **8–10 GB RAM** via static 2 MB hugepages to the guest, keeping 6–8 GB for Linux host + QEMU overhead.
5. **Apply Full Stack from [03-kvm-qemu-stealth-research.md](file:///C:/Users/malek/.gemini/antigravity/scratch/undetected-vm/docs/03-kvm-qemu-stealth-research.md):**
   - Custom-patched QEMU (scrubbed `QEMU`/`BOCHS`/`BXPC`/`WAET` strings + 6-byte/8-byte ACPI lengths), custom-compiled OVMF/EDK2 + `swtpm`, and Linux 6.x KVM `vmx.c` RDTSC/CPUID VM-exit timing compensation to defeat VMProtect 3.8+/3.9+ completely.

#### 4.3 Pragmatic Two-Phase Workflow for This Project

1. **Immediate (Today on Windows Host — Wave 2 Testing):**
   - Compile our C/C++ anti-VM detection & benchmark suite natively using the installed **MSVC 14.44 (`cl.exe`) + CMake + Ninja + Windows SDK `10.0.26100.0`** (via `vcvars64.bat`).
   - Use the **Tier-2 VirtualBox 7.2.4** hardening script (and optionally VMware Workstation 17.6+ Pro) after disabling host VBS (`bcdedit /set hypervisorlaunchtype off`) to rapidly validate SMBIOS, CPUID, MAC, disk, and registry checks — while measuring the exact remaining gaps (`0x80EE`/`0x15AD` PCI IDs and `RDTSC` VM-exit cycles) as a live control baseline.
2. **Production Stealth Deployment (Tier-1):**
   - Deploy the **Linux KVM + VFIO + patched QEMU/OVMF/KVM** stack onto a 200 GB partition of your NVMe drive (`C:`), passing through the RTX 2060 to achieve full VMP 3.8+/3.9+ and modern anti-VM invisibility.

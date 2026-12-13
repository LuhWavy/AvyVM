# General & Advanced Anti-VM Taxonomy

## Scope & Framework Coverage

This reference maps high-level virtualization detection vectors used across **VMAware**, **Al-Khaser**, **Pafish (ParanoidFish)**, and **CheckVM** to their inspection interfaces, evasion difficulty, and architectural remediation layers (`Hypervisor`, `Firmware`, `Kernel`, `Guest`).

| Framework | Primary Detection Focus | Primary Planes |
| :--- | :--- | :--- |
| **VMAware** | Cross-platform modular flag-based scoring (`VM::detect`, percentage confidence) across ~100+ virtualization checks. | CPU, Timing, Firmware/TPM, Hardware, OS/Behavioral |
| **Al-Khaser** | Broad Windows PoC suite combining VM, sandbox, timing, and anti-analysis detection modules. | CPU, Timing, Firmware, Hardware, OS/Behavioral |
| **Pafish / ParanoidFish** | Modular VM and sandbox checks emphasizing classic CPU, RDTSC latency, firmware/hardware, and user-activity heuristics. | CPU, Timing, Firmware, Hardware, Behavioral |
| **CheckVM** | Focused low-level instruction, backdoor-trap, and firmware/hardware signature checks. | CPU, Firmware, Hardware |

---

## 1. CPU & Instruction-Level Checks

Processor checks detect differences between bare-metal silicon execution and hypervisor-mediated CPU virtualization.

| Detection Vector | Detection Method (API/instruction) | Difficulty to Evade | Remediation Target |
| :--- | :--- | :--- | :--- |
| **CPUID Leaf & Feature Exposure** | `CPUID` across standard/topology/brand leaves (`0x0`, `0x1` hypervisor-present bit, `0x4`, `0xB`/`0x1F`, `0x80000002`–`0x80000004`), hypervisor leaves (`0x40000000+`), and invalid-leaf fallback behavior. | Low–Medium | **Hypervisor** (host-passthrough CPU model, hide hypervisor bit/leaves, align topology and fallback semantics) |
| **MSR & Microarchitectural Quirks** | `RDMSR` probing of frequency/feature/debug/hypervisor MSRs (`IA32_APERF`/`MPERF`, `IA32_FEATURE_CONTROL`, `IA32_TSC_ADJUST`, `IA32_DEBUGCTL`, `HV_X64_MSR_*`) and microarchitectural state (LBR, PMC, BTS, trap-flag/exception semantics, TLB/cache behavior) for unexpected values or `#GP` faults. | High | **Hypervisor / Kernel** (strict MSR filtering, consistent `#GP` injection, host-aligned PMU/debug exposure) |
| **Descriptor Tables & Synthetic Traps** | Unprivileged system-table instructions (`SIDT`, `SGDT`, `SLDT`, `STR`, `SMSW`) and hypervisor I/O backdoors or vendor-specific opcodes tested under exception handlers (`#GP`/`#UD`). | Low–Medium | **Hypervisor** (hardware-assisted virtualization, disable synthetic I/O backdoor channels and paravirt traps) |

**Architectural Note:** Hardware-assisted virtualization (VT-x/AMD-V) resolves most legacy descriptor-table quirks, while hypervisor CPUID leaves, invalid-leaf semantics, and unhandled MSR fault behavior require explicit hypervisor/kernel alignment.

---

## 2. Timing & Side-Channel Checks

Timing checks measure VM-exit overhead, cross-core clock drift, and synthetic time acceleration in sandboxes.

| Detection Vector | Detection Method (API/instruction) | Difficulty to Evade | Remediation Target |
| :--- | :--- | :--- | :--- |
| **VM-Exit Latency & Jitter** | Serialized `LFENCE`/`RDTSC`/`RDTSCP` cycle-delta sampling around trapping instructions (`CPUID`, I/O port reads) compared against non-trapping arithmetic baselines (e.g., `FYL2X`/`F2XM1`). | High | **Hypervisor / Kernel** (vCPU pinning, isolated host cores, invariant TSC passthrough, calibrated exit-timing mitigation) |
| **Clock Monotonicity & Frequency Ratios** | Cross-core `RDTSC`/`RDTSCP` monotonicity validation and `APERF`/`MPERF` frequency-ratio divergence checks across execution intervals. | High | **Hypervisor / Kernel** (synchronized host TSC, `invtsc` exposure, consistent frequency-counter virtualization) |
| **Cross-Source Timer & Sleep Skew** | Correlates `Sleep`/`NtDelayExecution` duration against `QueryPerformanceCounter`, `GetTickCount64`, and `KUSER_SHARED_DATA` timestamps to spot accelerated or drifting virtual clocks. | Medium | **Hypervisor / Guest** (disable sandbox time acceleration, synchronize HPET/PMT/TSC time sources) |

**Architectural Note:** Timing compensation must balance VM-exit latency reduction against cross-source clock drift; aggressive TSC offsetting can create secondary skew detectable via external timers.

---

## 3. Firmware & ACPI/SMBIOS Checks

Firmware checks inspect boot-time system tables and platform security interfaces for default hypervisor branding or omitted physical structures.

| Detection Vector | Detection Method (API/instruction) | Difficulty to Evade | Remediation Target |
| :--- | :--- | :--- | :--- |
| **SMBIOS / DMI Table Inspection** | `GetSystemFirmwareTable('RSMB'`/`'FIRM')` / `NtQuerySystemInformation` parsing of SMBIOS structures (Types `0–4`, `11`, `17`, `22`) for virtual vendor strings, placeholder serials, or generic OEM/chassis fields. | Low–Medium | **Firmware / Hypervisor** (inject host-aligned SMBIOS tables with realistic vendor, board, serial, and memory metadata) |
| **ACPI Table Headers & Hardware Objects** | `GetSystemFirmwareTable('ACPI')` inspection of core tables (`FACP`, `DSDT`, `SSDT`, `APIC`, `MCFG`, `BGRT`, `WAET`, `TPM2`) for virtual OEM identifiers, FADT flags, VM-only tables (`WAET`), or absent thermal/power objects. | Medium | **Firmware / Hypervisor** (enforce exact 6-byte OEM ID and 8-byte Table ID field lengths, omit `WAET`, supply realistic ACPI tables) |
| **UEFI Variables, Secure Boot & TPM 2.0** | `GetFirmwareEnvironmentVariableW`, `Tbsi_GetDeviceInfo`, and measured boot log checks for Secure Boot enrollment, UEFI variable layout, and TPM 2.0 presence/endorsement metadata. | Medium | **Firmware / Hypervisor** (hardened OVMF/UEFI build, enrolled Secure Boot keys, virtual TPM 2.0 with realistic identity) |

**Architectural Note:** ACPI table patching must preserve exact header field lengths (6-byte OEM ID, 8-byte OEM Table ID) and valid checksums while maintaining cross-table consistency with SMBIOS data.

---

## 4. Hardware & Bus Checks

Hardware checks verify whether PCIe topology, storage, graphics, networking, and peripheral buses match physical workstation configurations.

| Detection Vector | Detection Method (API/instruction) | Difficulty to Evade | Remediation Target |
| :--- | :--- | :--- | :--- |
| **PCI/PCIe Identity & Topology** | SetupAPI / kernel PCI configuration space enumeration of Vendor/Device IDs, subsystem IDs, and bus hierarchy (synthetic/legacy i440FX vs realistic Q35 PCIe root-port layout). | Medium–High | **Hypervisor** (Q35 chipset topology, VFIO passthrough for core devices, remove paravirtual/emulated PCI identifiers) |
| **Storage, Display & NIC Identifiers** | `IOCTL_STORAGE_QUERY_PROPERTY` (NVMe/SATA/SCSI inquiry & serials), DXGI/display EDID queries, and adapter MAC OUI inspection for virtualization vendor identifiers. | Low–Medium | **Hypervisor / Firmware** (physical hardware passthrough or realistic vendor strings/serials, physical NIC OUI, valid display EDID) |
| **Peripheral Buses & Physical Sensors** | Enumeration of USB host controllers, HID/audio endpoints, and WMI hardware telemetry classes (thermal zones, fans, sensors) for emulated peripherals or absent physical telemetry. | Medium | **Hypervisor / Firmware** (USB controller passthrough, standard audio/HID hardware profiles, physical-like sensor exposure) |

**Architectural Note:** Direct VFIO passthrough of physical GPU, NVMe, and USB controllers eliminates most emulated-device, EDID, and bus-topology indicators at the hypervisor layer.

---

## 5. Windows OS & Behavioral/Sandbox Checks

OS and behavioral checks detect guest integration software, historical device-installation traces, constrained resource profiles, and non-interactive sandbox sessions.

| Detection Vector | Detection Method (API/instruction) | Difficulty to Evade | Remediation Target |
| :--- | :--- | :--- | :--- |
| **Guest Integration & Persistence Traces** | Queries Windows hardware/ACPI/PnP/service registry hives, loaded kernel drivers, device objects, named pipes, `setupapi.dev.log`, DriverStore packages, and event logs for guest-tool artifacts. | Low–Medium | **Guest** (clean OS installation on finalized hardened hardware without guest additions or paravirtual service agents) |
| **WMI Hardware & Resource Profiling** | Queries core WMI system/hardware classes (`Win32_ComputerSystem`, `Win32_BIOS`, `Win32_BaseBoard`, `Win32_DiskDrive`, `Win32_VideoController`, `Win32_CacheMemory`) alongside RAM, vCPU, disk-capacity, and resolution baselines. | Low | **Hypervisor / Guest** (workstation-grade RAM/CPU/disk/display allocation; ensure WMI reflects hardened firmware/hardware) |
| **Uptime & Humanization (Reverse Turing)** | Evaluates boot uptime, input cadence (mouse trajectory, click/keystroke events, foreground window changes), and installed desktop footprint to separate interactive hosts from fresh sandboxes. | Low | **Guest** (persistent workstation profile, realistic uptime, normal desktop state and user activity) |

**Architectural Note:** Because Windows PnP, DriverStore, and SetupAPI retain historical hardware traces across reboots, OS images should be deployed cleanly after hypervisor and firmware hardening is complete.

---

## Remediation Responsibility Matrix

| Layer | Core Engineering Scope |
| :--- | :--- |
| **Hypervisor** | Host-passthrough CPU/topology, CPUID/MSR filtering, Q35 PCIe layout, VFIO passthrough, realistic storage/NIC/peripheral config. |
| **Firmware** | Consistent SMBIOS/ACPI tables (6-byte OEM ID / 8-byte Table ID), `WAET` removal, hardened UEFI/Secure Boot, TPM 2.0. |
| **Kernel** | KVM timing/exit behavior tuning, isolated/pinned host cores, synchronized TSC, consistent MSR/exception handling. |
| **Guest** | Clean OS deployment without guest integration packages, realistic workstation sizing, persistent user/uptime posture. |

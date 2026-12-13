# QEMU/KVM + OVMF/EDK2 + Linux Kernel 6.x Virtualization Stealth Research

**Scope:** Exhaustive technical reference (2024–2026) for hardening a Linux-hosted QEMU/KVM + libvirt + OVMF/EDK2 Windows 10/11 virtual machine against hypervisor fingerprinting and anti-VM checks (malware analysis sandboxes, VMProtect 3.x+, VMAware, Pafish, Al-Khaser), along with an honest boundary analysis against kernel-level anti-cheats.

**Target Stack Versions:**
- **QEMU:** 8.2 / 9.x / 10.x (Q35 machine type)
- **EDK2 / OVMF:** `edk2-stable202408` through `edk2-stable2025xx` / 2026 mainline
- **Linux Kernel (KVM):** 6.6 LTS / 6.8 / 6.12 LTS / 6.14+ (Intel VMX & AMD SVM)
- **Libvirt:** 9.x / 10.x / 11.x (`virsh` domain XML + `qemu` namespace extensions)
- **vTPM:** `swtpm` + `libtpms` (TPM 2.0 CRB)

---

## 1. QEMU Source Hardening (QEMU 8.x / 9.x / 10.x)

Stock QEMU exposes virtualization signatures across ACPI tables, SMBIOS tables, PCI subsystem IDs, emulated storage/USB/input descriptors, and CPUID brand strings. While runtime flags (such as `-machine x-oem-id=...`, `-smbios`, and `<qemu:override>`) cover a subset of fields, **compile-time source patching is mandatory** to eliminate hardcoded strings such as the 4-byte ACPI Creator ID (`"BXPC"`), the `WAET` table, `ACPI\QEMU0002` (`fw_cfg`), default PCI subsystem vendor `0x1af4:0x1100`, and SMBIOS Type 4/Type 17 `"QEMU"` defaults.

### 1.1 Hard ACPI Field Length Invariants (CRITICAL)

Breaking ACPI header field lengths causes `g_strndup` / `build_append_padded_str` assertion failures during QEMU startup or Windows `ACPI_BIOS_ERROR` BSODs on boot:

| ACPI Header Field | Byte Length | QEMU Default | Safe OEM Example | Padding Rule |
| :--- | :---: | :--- | :--- | :--- |
| **OEM ID** (`ACPI_BUILD_APPNAME6`) | **Exactly 6 bytes** | `"BOCHS "` | `"ALASKA"` / `"ASUS  "` / `"DELL  "` / `"INTEL "` | Right-pad with ASCII spaces (`0x20`) to 6 bytes |
| **OEM Table ID** (`ACPI_BUILD_APPNAME8`) | **Exactly 8 bytes** | `"BXPC    "` | `"A M I   "` / `"ASUS-NB "` / `"DELLINC "` | Right-pad with ASCII spaces (`0x20`) to 8 bytes |
| **ASL Compiler / Creator ID** | **Exactly 4 bytes** | `"BXPC"` | `"AMI "` / `"INTL"` / `"MSFT"` | Right-pad with ASCII spaces (`0x20`) to 4 bytes |

### 1.2 Comprehensive QEMU Source Patch Map

> **Note on QEMU 9.x/10.x refactoring:** Upstream QEMU frequently shifts line numbers across 8.2 → 9.x → 10.x (which is why static line-based diffs from projects like `Hypervisor-Phantom` fail with offset rejections). Wave 2 patch scripts should anchor edits on **symbol/function names and exact string literals**, not line numbers.

| Subsystem | Exact Source File | Function / Macro / Symbol | Default Virtualization Artifact | Safe Replacement / Action |
| :--- | :--- | :--- | :--- | :--- |
| **ACPI Macros** | `include/hw/acpi/aml-build.h` | `ACPI_BUILD_APPNAME6`<br>`ACPI_BUILD_APPNAME8` | `"BOCHS "` (6B)<br>`"BXPC    "` (8B) | `"ALASKA"` (6B)<br>`"A M I   "` (8B) |
| **ACPI Header Builder** | `hw/acpi/aml-build.c` | `acpi_table_begin()`<br>`build_rsdp()` | Creator ID `"BXPC"` (4B); fallback OEM ID `"BOCHS "` | Replace `"BXPC"` with `"AMI "` or `"INTL"` (exact 4B). Runtime `-machine x-oem-id` does **not** override this Creator ID. |
| **ACPI Core Fallback** | `hw/acpi/core.c` | `acpi_table_install()` | Default fallback strings `"QEMU"`, `"QEMUTABLE"`, `"QEMU"` when partial user tables omit header fields | Replace with matching 6B/8B/4B OEM strings (`"ALASKA"`, `"A M I   "`, `"AMI "`). |
| **x86 Machine OEM Defaults** | `hw/i386/x86.c` | `x86_machine_initfn()` | `x86ms->oem_id = g_strndup(ACPI_BUILD_APPNAME6, 6);`<br>`x86ms->oem_table_id = g_strndup(ACPI_BUILD_APPNAME8, 8);` | Inherits patched macros automatically; can also be overridden at runtime via `-machine q35,x-oem-id=...,x-oem-table-id=...`. |
| **x86 ACPI Tables (WAET & DSDT)** | `hw/i386/acpi-build.c` | `build_waet()`<br>`acpi_build()`<br>`build_dsdt()` | 1. Generates **`WAET`** (Windows ACPI Emulated Device Table) — exists **only** on hypervisors.<br>2. Emits **`QEMU0002`** (`fw_cfg` ACPI HID device `FWCF`) in DSDT.<br>3. Legacy `"BOCHS"` / `"BXPC"` / `"QEMU"` references in table builders. | 1. **Remove/guard the `build_waet()` call** in `acpi_build()` (do not emit `WAET` into `table_offsets`).<br>2. Suppress or hide `QEMU0002` in `build_dsdt()` (note: Windows shows `ACPI\QEMU0002` as an Unknown Device if left present without `virtio-win`; hiding it from DSDT does not break OVMF because OVMF accesses `fw_cfg` via I/O ports `0x510`/`0x511` directly). |
| **ACPI Misc / Panic** | `hw/misc/pvpanic-isa.c`<br>`hw/acpi/vmgenid.c` | `QEMU0001`<br>`QEMUVGID` | ACPI HIDs `QEMU0001` (pvpanic) and `QEMUVGID` (VM Generation ID) | Do not instantiate `-device pvpanic` or `-device vmgenid` in domain XML; optionally sanitize strings if compiled in. |
| **SMBIOS Engine** | `hw/smbios/smbios.c` | `smbios_set_defaults()`<br>`smbios_build_type_0_table()`<br>`smbios_build_type_3_table()`<br>`smbios_build_type_4_table()`<br>`smbios_build_type_17_table()` | 1. **Type 0 offset `0x13` (`bios_characteristics_extension_bytes[1]`):** Bit 4 (`0x10`, DMTF "Virtual Machine" flag) is set by default (`0x14` / `0x1C`), directly checked by VMP 3.x+ & VMAware.<br>2. **Type 3 (`t->type`, Chassis Type):** Hardcoded to `0x01` (`Other`) in `smbios_build_type_3_table()`; libvirt `<sysinfo><chassis>` cannot override the numeric chassis type.<br>3. **Type 4 (Processor):** Defaults manufacturer to **`"QEMU"`** and version to `mc->name` (e.g., **`"pc-q35-9.2"`**).<br>4. **Type 17 (Memory Device):** Defaults manufacturer to **`"QEMU"`**, serial/part to `"Not Specified"`. | 1. In `smbios_build_type_0_table()`, **clear bit 4 (`0x10`)** on `t->bios_characteristics_extension_bytes[1]` (keep `0x08` UEFI + `0x04` TCD = `0x0C`, ensuring `(ext[1] & 0x10) == 0`).<br>2. In `smbios_build_type_3_table()`, change `t->type = 0x01;` to a realistic DMTF chassis value (`0x03` Desktop, `0x07` Tower, or `0x0A` Notebook).<br>3. Patch fallback defaults in `smbios_build_type_4_table()` (`"Intel(R) Corporation"` / `"Advanced Micro Devices, Inc."`) and `smbios_build_type_17_table()` (`"Corsair"` / `"Samsung"` / `"Micron"` + realistic part/serial), **and/or** pass `-smbios type=4,...` and `-smbios type=17,...` via `<qemu:commandline>` (libvirt `<sysinfo type='smbios'>` does **not** expose Type 4 or Type 17). |
| **PC/Q35 Machine Defaults** | `hw/i386/pc_q35.c`<br>`hw/i386/pc_piix.c`<br>`hw/i386/pc.c` | `pc_q35_init()`<br>`pc_init1()` | `smbios_set_defaults("QEMU", "Standard PC (Q35 + ICH9, 2009)", mc->name, ...)`<br>`smbios_set_defaults("QEMU", "Standard PC (i440FX + PIIX, 1996)", ...)` | Replace `"QEMU"` and `"Standard PC (Q35 + ICH9, 2009)"` with target host motherboard manufacturer/product string (e.g., `"ASUSTeK COMPUTER INC."`, `"ROG STRIX Z790-E GAMING WIFI"`). |
| **PCI Core Subsystem IDs** | `hw/pci/pci.c`<br>`include/hw/pci/pci_ids.h`<br>`hw/pci-host/q35.c` | `pci_qdev_realize()`<br>`PCI_SUBVENDOR_ID_REDHAT_QUMRANET`<br>`PCI_SUBDEVICE_ID_QEMU` | **Critical Hidden Leak:** Even Intel Q35 MCH (`8086:29c0`) and ICH9 devices inherit Subsystem Vendor **`0x1af4`** (Red Hat) and Subsystem Device **`0x1100`** (QEMU) from `pci_qdev_realize()`! | In `hw/pci/pci.c` (or `include/hw/pci/pci_ids.h`), replace default subvendor `0x1af4` and subdevice `0x1100` with a real board vendor/subdevice (e.g., ASUS `0x1043:0x8694` or Intel `0x8086:0x7270`). **Do not** change VirtIO device IDs if VirtIO drivers are used (better: eliminate all VirtIO devices entirely). |
| **IDE / SATA AHCI** | `hw/ide/core.c`<br>`hw/ide/atapi.c` | `ide_init_drive()`<br>`ide_atapi_cmd_reply()` | Model: `"QEMU HARDDISK"`, `"QEMU DVD-ROM"`, `"QEMU MICRODRIVE"`<br>Serial: `"QM%05d"` (`QM00001`)<br>Firmware rev: `qemu_hw_version()` | Replace defaults with realistic drive strings (e.g., `"Samsung SSD 870 EVO 1TB"`, `"HL-DT-ST DVDRAM GH24NSC0"`, serial `"S625NJ0R801234X"`, fw `"SVT02B6Q"`). Note ATA model is max 40 chars, serial max 20 chars, fw max 8 chars. |
| **SCSI Disk / HBA** | `hw/scsi/scsi-disk.c`<br>`hw/scsi/scsi-bus.c`<br>`hw/scsi/mptconfig.c` | `scsi_disk_base_realize()`<br>`scsi_hd_realize()`<br>`scsi_cd_realize()` | Vendor: `"QEMU"` (8B max)<br>Product: `"QEMU HARDDISK"` / `"QEMU CD-ROM"` (16B max)<br>Version: `qemu_hw_version()` (4B max) | Replace with e.g., Vendor `"Samsung "`, Product `"SSD 870 EVO 1TB "`, Version `"2B6Q"`. Better yet, avoid virtual SCSI HBAs (`virtio-scsi` `0x1af4`, `lsi53c895a`) and use VFIO NVMe passthrough. |
| **Emulated NVMe** | `hw/nvme/ctrl.c` | `nvme_init_ctrl()`<br>`nvme_class_init()` | Model: `"QEMU NVMe Ctrl"`<br>PCI Vendor/Device: `PCI_VENDOR_ID_REDHAT` (`0x1b36:0x0010`) | Runtime `-device nvme,model="...",serial="..."` overrides model/serial, **but** PCI VID/DID remains `1b36:0010` unless patched in `nvme_class_init()` (e.g., Samsung `0x144d:0xa80a` or Intel `0x8086:0x0953` — caution: Windows inbox `stornvme.sys` binds by PCI class `010802`, so changing VID/DID works safely with inbox NVMe driver!). |
| **USB HID / Hub / Storage** | `hw/usb/dev-hid.c`<br>`hw/usb/dev-hub.c`<br>`hw/usb/dev-storage.c`<br>`hw/usb/dev-wacom.c`<br>`hw/usb/hcd-xhci-pci.c` | `desc_strings[]`<br>`usb_xhci_pci_class_init()` | `"QEMU"`, `"QEMU USB Mouse"`, `"QEMU USB Tablet"`, `"QEMU USB Keyboard"`, `"QEMU USB Hub"`, `"QEMU USB HARDDRIVE"`, `"QEMU PenPartner Tablet"`, `qemu-xhci` PCI ID `0x1b36:0x000d` | Patch `desc_strings[]` to realistic vendor/product strings (e.g., `"Logitech"`, `"USB Optical Mouse"`), use `nec-usb-xhci` (`0x1033:0x0194`) instead of `qemu-xhci` (`0x1b36:0x000d`), or **best: pass through a real physical USB xHCI PCIe controller via VFIO** and disable virtual USB controllers. |
| **Legacy Input / Display / Audio** | `hw/input/ps2.c`<br>`hw/display/vga-pci.c`<br>`hw/display/qxl.c`<br>`hw/display/bochs-display.c`<br>`hw/audio/hda-codec.c` | PCI class init & codec descriptors | VGA `0x1234:0x1111`, QXL `0x1b36:0x0100`, Bochs display `0x1234:0x1111`, `"QEMU"` HDA audio strings / `0x1af4` subvendor | With VFIO GPU passthrough, set `<video><model type='none'/></video>` and remove virtual display/QXL/VGA and virtual HDA entirely (use GPU HDMI/DP audio or passed-through USB audio). |
| **CPUID Brand & KVM Leaf** | `target/i386/kvm/kvm.c`<br>`target/i386/cpu.c` | `kvm_arch_init_vcpu()` (`KVM_CPUID_SIGNATURE`)<br>`x86_cpu_vendor_words2str()` / `builtin_x86_defs[]` | `"KVMKVMKVM\0\0\0"` at leaf `0x40000000`<br>`"QEMU Virtual CPU version "` / `"Common KVM processor"` | Using `host-passthrough` + `<kvm><hidden state='on'/></kvm>` + `hypervisor` disabled suppresses both in standard operation; patching `"KVMKVMKVM\0\0\0"` in `target/i386/kvm/kvm.c` acts as defense-in-depth if any fallback path queries it. |

### 1.3 Key QEMU 9.x/10.x Caveats
- **PCIe Root Ports (`pcie-root-port`):** On Q35, libvirt attaches PCIe devices behind `pcie-root-port` devices whose PCI ID is **`0x1b36:0x000c`** (Red Hat QEMU PCIe Root Port)! **This is one of the most frequently missed VM leaks in Q35 setups.** Patch `hw/pci-bridge/gen_pcie_root_port.c` (and/or `PCI_DEVICE_ID_REDHAT_PCIE_RP` in `include/hw/pci/pci.h`) from `0x1b36:0x000c` to a real chipset root port ID (e.g., Intel `0x8086:0x7a38` or AMD `0x1022:0x1483`) while keeping PCI Class `0x0604` (PCI-to-PCI bridge) so Windows `pci.sys` binds natively.
- **fw_cfg & ACPI PCI Hotplug:** On Q35, `acpi-pci-hotplug-with-bridge-support` generates QEMU-specific AML methods (`PCNT`, `_EJ0`) on root ports. For static passthrough configs, disable PCIe hotplug on root ports (`hotplug='off'`) or via `<qemu:arg value='-global'/><qemu:arg value='ICH9-LPC.acpi-pci-hotplug-with-bridge-support=off'/>`.

---

## 2. EDK2 / OVMF Firmware Hardening

Windows queries UEFI runtime firmware tables (`GetFirmwareEnvironmentVariable`, `NtQuerySystemInformation`, EFI System Table `gST->FirmwareVendor`), ACPI `BGRT` (Boot Graphics Resource Table), and SMBIOS Type 0 directly from OVMF. Stock distro OVMF binaries leak `"EDK II"`, `"OVMF"`, `"TianoCore"`, `"BOCHS"`, and `"QEMU"`.

### 2.1 Exact EDK2 Source Files & PCDs to Patch

| File Path in `tianocore/edk2` | Symbol / PCD / Asset | Default Value | Hardened Replacement |
| :--- | :--- | :--- | :--- |
| `MdeModulePkg/MdeModulePkg.dec` | `gEfiMdeModulePkgTokenSpaceGuid.PcdFirmwareVendor` | `L"EDK II"` | `L"American Megatrends"` (or host OEM, e.g., `L"ASUS"`) |
| `MdeModulePkg/MdeModulePkg.dec` | `gEfiMdeModulePkgTokenSpaceGuid.PcdFirmwareVersionString` | `L""` | Realistic BIOS version string (e.g., `L"2401"`) |
| `MdeModulePkg/MdeModulePkg.dec` | `gEfiMdeModulePkgTokenSpaceGuid.PcdAcpiDefaultOemId` | `"INTEL "` (6B) | Match QEMU's 6-byte OEM ID (e.g., `"ALASKA"`) |
| `MdeModulePkg/MdeModulePkg.dec` | `gEfiMdeModulePkgTokenSpaceGuid.PcdAcpiDefaultOemTableId` | `0x20202020324B4445` (`"EDK2    "`, 8B LE) | Match QEMU's 8-byte OEM Table ID in little-endian `UINT64` (e.g., `"A M I   "` = `0x20202049204D2041`) |
| `MdeModulePkg/MdeModulePkg.dec` | `gEfiMdeModulePkgTokenSpaceGuid.PcdAcpiDefaultCreatorId` | `0x20202020` | Match QEMU's 4-byte Creator ID in LE `UINT32` (e.g., `"AMI "` = `0x20494D41` or `"INTL"` = `0x4C544E49`) |
| `OvmfPkg/OvmfPkgX64.dsc` | `[PcdsFixedAtBuild]` section | Inherits `MdeModulePkg.dec` defaults | Override all five PCDs above directly in `OvmfPkgX64.dsc` (or pass `--pcd` flags to `build`). |
| `OvmfPkg/SmbiosPlatformDxe/SmbiosPlatformDxe.c`<br>`OvmfPkg/SmbiosPlatformDxe/Qemu.c` | `mOvmfDefaultType0` / `InstallAllStructures()` | `"EFI Development Kit II / OVMF"`, `"0.0.0"`, `"02/06/2015"`, and fallback Type 0 `BiosCharacteristicsExtensionBytes[1]` bit 4 (`0x10`) | Replace fallback strings with matching OEM BIOS vendor/version/date and ensure `BiosCharacteristicsExtensionBytes[1]` clears bit 4 (`0x10`, keeping `0x0C` = UEFI + TCD) in case QEMU `fw_cfg` SMBIOS Type 0 is absent. |
| `OvmfPkg/AcpiTables/Platform.h`<br>`OvmfPkg/AcpiTables/Facp.aslc`<br>`OvmfPkg/AcpiTables/Madt.aslc`<br>`OvmfPkg/AcpiTables/Dsdt.asl` | `EFI_ACPI_OEM_ID`<br>`EFI_ACPI_OEM_TABLE_ID`<br>`EFI_ACPI_CREATOR_ID` | `"OVMF  "` / `"BOCHS "` / `"OVMFEDK2"` | Replace with matching 6B/8B/4B OEM strings. (Note: Normally `OvmfPkg/AcpiPlatformDxe/QemuFwCfgAcpi.c` installs QEMU-provided tables from `fw_cfg` instead of `OvmfPkg/AcpiTables`, so patching both guarantees zero fallback leakage.) |
| `MdeModulePkg/Logo/Logo.bmp`<br>`MdeModulePkg/Universal/Acpi/BootGraphicsResourceTableDxe/BootGraphicsResourceTableDxe.c` | TianoCore boot splash BMP published in ACPI **BGRT** | TianoCore logo bitmap (`Logo.bmp`) | **Critical:** Windows reads the `BGRT` bitmap into RAM and tools/anti-VM scanners hash or inspect the BGRT image for the TianoCore logo! Replace `MdeModulePkg/Logo/Logo.bmp` with a valid uncompressed 8-bit or 24-bit OEM-style `.bmp` (or simple black/OEM logo) before compiling OVMF. |
| `OvmfPkg/Library/PlatformBootManagerLib/BdsPlatform.c` | Boot option descriptions (`"UEFI QEMU..."`, `"EFI Internal Shell"`) | Exposes `"QEMU"` in UEFI `Boot####` NVRAM variables | Sanitize hardcoded `"QEMU"` / `"OVMF"` / `"Misc Device"` strings in `BdsPlatform.c` and `OvmfPkg/Library/QemuBootOrderLib/QemuBootOrderLib.c`. |
| `OvmfPkg/QemuVideoDxe/Driver.c` | GOP driver name (`"QEMU"` / `"Bochs"`) | `"QEMU Bochs"` / `"QEMU"` | Sanitize if virtual VGA is ever used during setup; irrelevant once VFIO GPU passthrough is active and virtual video is removed. |
| `PcAtChipsetPkg/PcAtChipsetPkg.dec` | Legacy PC/AT timer & RTC PCDs | `PcdAcpiIoPortBaseAddress`, RTC/8254 defaults | Audit for any custom OEM IDs (normally inherits `MdeModulePkg.dec` ACPI PCDs; no `"QEMU"` strings hardcoded in mainline). |

### 2.2 Compiling Hardened OVMF with Secure Boot, SMM, and TPM 2.0

```bash
# Inside patched tianocore/edk2 checkout:
source edksetup.sh
build -a X64 -t GCC5 -b RELEASE \
  -p OvmfPkg/OvmfPkgX64.dsc \
  -D FD_SIZE_4MB \
  -D NETWORK_ENABLE=FALSE \
  -D SECURE_BOOT_ENABLE=TRUE \
  -D SMM_REQUIRE=TRUE \
  -D TPM2_ENABLE=TRUE \
  -D TPM2_CONFIG_ENABLE=TRUE
```
*(Outputs: `Build/OvmfX64/RELEASE_GCC5/FV/OVMF_CODE.fd` and `OVMF_VARS.fd`.)*

### 2.3 Secure Boot Key Enrollment (`virt-fw-vars`) & vTPM (`swtpm`) Hardening

1. **Automated Secure Boot Enrollment (Microsoft 2011 + 2023 Certificates):**
   Use `virt-fw-vars` (from `python3-virt-firmware`) on the host to pre-enroll standard OEM/Microsoft Secure Boot keys (`PK`, `KEK`, `db`, `dbx`) into a per-VM copy of `OVMF_VARS.fd` so Windows 11 reports `Secure Boot State: On` without custom test-signing keys:
   ```bash
   virt-fw-vars \
     --input  /var/lib/libvirt/qemu/nvram/OVMF_VARS_clean.fd \
     --output /var/lib/libvirt/qemu/nvram/win11_VARS.fd \
     --enroll-redhat \
     --secure-boot
   # Or enroll Microsoft UEFI CA 2023 + OEM PK/KEK explicitly:
   # virt-fw-vars --input OVMF_VARS.fd --output win11_VARS.fd \
   #   --set-pk <OEM_GUID> PK.crt --add-kek ... --add-db ... --secure-boot
   ```
   > **Note:** `--enroll-redhat` enrolls a Red Hat Platform Key (`PK`) with Microsoft KEK/db. For maximum stealth, generate a realistic OEM-named self-signed PK certificate (e.g., `CN=ASUSTeK MotherBoard SW Key Certificate` or host's dumped `PK` from `/sys/firmware/efi/efivars/PK-*`) and enroll standard Microsoft `KEK` (2011 + 2023) and `db` (Windows Production PCA 2011 + Windows UEFI CA 2023 + Microsoft UEFI CA 2011/2023) + latest UEFI `dbx`.

2. **vTPM 2.0 (`swtpm` + `libtpms`) Manufacturer Spoofing & Cryptographic Limit:**
   - Default `libtpms` reports `TPM2_PT_MANUFACTURER = "IBM"` (`0x49424D00`, Enterprise ID `id:00001014`) and `"SW   TPM"` vendor strings via `src/tpm2/VendorString.h` in `stefanberger/libtpms`.
   - **Patching `libtpms` (`src/tpm2/VendorString.h`):** Change `MANUFACTURER` and `VENDOR_STRING_1..4` to match a common physical TPM 2.0 vendor:
     - Infineon: `MANUFACTURER "IFX\0"` (`0x49465800`), `VENDOR_STRING_1 "SLB9"`, `VENDOR_STRING_2 "670\0"`
     - Nuvoton: `MANUFACTURER "NTC\0"` (`0x4E544300`)
     - AMD fTPM: `MANUFACTURER "AMD\0"` (`0x414D4400`)
   - **EK Certificate Configuration (`swtpm-localca`):** `/etc/swtpm-localca.conf` and `/etc/swtpm-localca.options` control the `issuer` and `subject` strings of the generated Endorsement Key (EK) certificate (`swtpm_setup --tpm2 --create-ek-cert --create-platform-cert`). Customizing `--tpm-manufacturer`, `--tpm-model`, and `--tpm-version` removes `"swtpm"` / `"Red Hat"` strings from the certificate subject.
   - **Unfixable Cryptographic Boundary:** `swtpm-localca` signs the EK certificate using a **local private CA**, NOT Infineon/Nuvoton/AMD/Intel's hardware root CA. Tools that only inspect `Get-Tpm` manufacturer strings (Windows 11 install, basic anti-VM checks) pass cleanly, **but** any kernel anti-cheat or remote attestation check validating the EK certificate signature chain against manufacturer root CAs (e.g., Riot Vanguard) will detect `swtpm` immediately.

---

## 3. Linux Kernel 6.x KVM Stealth (RDTSC / RDTSCP / CPUID / MSR)

Even with 100% clean QEMU, OVMF, and VFIO hardware passthrough, **instruction timing and hypervisor MSR/CPUID behavior** remain the primary software-level VM detection vectors (used by VMProtect 3.x+, Pafish, Al-Khaser, and VMAware).

### 3.1 Verified Linux Kernel 6.x KVM Source Locations (6.6 / 6.8 / 6.12 / 6.14+)

| Architecture | Exact Kernel Source File | Key Symbols & Structures | Role |
| :--- | :--- | :--- | :--- |
| **Intel VT-x (VMX)** | `arch/x86/kvm/vmx/vmx.c`<br>`arch/x86/kvm/vmx/vmx.h` | `kvm_vmx_exit_handlers[]`<br>`EXIT_REASON_CPUID` (`10`)<br>`EXIT_REASON_RDTSC` (`16`)<br>`EXIT_REASON_RDTSCP` (`51`)<br>`CPU_BASED_RDTSC_EXITING`<br>`SECONDARY_EXEC_RDTSCP`<br>`vmx_write_tsc_offset()` (`vmcs_write64(TSC_OFFSET, ...)`) | Dispatches Intel VM-exits; controls whether `RDTSC`/`RDTSCP` trap to KVM; programs hardware VMCS `TSC_OFFSET`. |
| **AMD-V (SVM)** | `arch/x86/kvm/svm/svm.c`<br>`arch/x86/kvm/svm/svm.h` | `svm_exit_handlers[]`<br>`SVM_EXIT_CPUID` -> `cpuid_interception()`<br>`SVM_EXIT_RDTSC` (`0x06e`)<br>`SVM_EXIT_RDTSCP` (`0x087`)<br>`INTERCEPT_RDTSC` / `INTERCEPT_RDTSCP`<br>`svm_write_tsc_offset()` (`vmcb->control.tsc_offset`) | Dispatches AMD VM-exits; controls VMCB intercept bitmap; programs hardware VMCB `tsc_offset`. |
| **x86 Common CPUID** | `arch/x86/kvm/cpuid.c` | `kvm_emulate_cpuid(struct kvm_vcpu *vcpu)`<br>`kvm_cpuid()` | Shared handler called by both VMX and SVM on `CPUID` exit; fills `RAX/RBX/RCX/RDX` and calls `kvm_skip_emulated_instruction()`. |
| **x86 Common Core / MSR / TSC** | `arch/x86/kvm/x86.c` | `vcpu_enter_guest()`<br>`kvm_vcpu_write_tsc_offset(vcpu, offset)` (`vcpu->arch.l1_tsc_offset`)<br>`kvm_get_msr_common()`<br>`kvm_set_msr_common()`<br>`kvm_emulate_rdmsr()` / `kvm_emulate_wrmsr()`<br>`ignore_msrs` module parameter | Main VM-entry/exit loop; unified TSC offset programming; MSR read/write emulation and `#GP` fault injection. |

### 3.2 RDTSC / CPUID VM-Exit Timing Compensation Approaches

On bare metal, `RDTSC -> CPUID -> RDTSC` measures ~80–250 cycles. Under stock KVM, `CPUID` forces an unconditional VM-exit, inflating the delta to ~1,200–4,500+ cycles. Two main kernel-patching approaches exist in Linux 6.x:

#### Approach A: VM-Exit `tsc_offset` Subtraction (Recommended — `BetterTiming` / `Hypervisor-Phantom` style)
- **Mechanism:** Keep `RDTSC` and `RDTSCP` **unintercepted** (executing at native bare-metal speed via hardware TSC offsetting). Inside the `CPUID` VM-exit handler (or in `vcpu_enter_guest()` around VM-exit handling in `arch/x86/kvm/x86.c` / `vmx.c` / `svm.c`):
  1. Capture host timestamp immediately upon VM-exit: `u64 exit_start = rdtsc();` (serialized with `lfence` or `rdtscp`).
  2. Execute normal exit emulation (`kvm_emulate_cpuid(vcpu)`).
  3. Capture host timestamp immediately before VM-entry: `u64 exit_end = rdtsc();`.
  4. Compute real exit overhead `delta = exit_end - exit_start`, subtract a realistic bare-metal `CPUID` cost (e.g., `synthetic_cost = 120` cycles + minor jitter), and shift `vcpu->arch.l1_tsc_offset` backward via `kvm_vcpu_write_tsc_offset(vcpu, vcpu->arch.l1_tsc_offset - (delta - synthetic_cost))`.
- **Pros:**
  - Zero overhead on normal `RDTSC`/`RDTSCP` calls (Windows `QueryPerformanceCounter` runs at native speed!).
  - Defeats `RDTSC -> CPUID -> RDTSC` (VMProtect 3.x+, Pafish, Al-Khaser, VMAware) AND `RDTSC -> FYL2XP1 -> RDTSC` ratio checks cleanly because `FYL2XP1` does not VM-exit while `CPUID` is compressed to ~120 cycles.
  - Preserves `RDTSCP` `ECX` (`MSR_TSC_AUX`) natively in hardware.
- **Cons & Risks:**
  - **Cumulative Clock Drift:** Every compensated VM-exit pulls the guest TSC slightly further behind real wall-clock time (HPET, ACPI PM timer, RTC, NTP). Compensating *only* `CPUID` (and optionally `MSR`/`XSETBV` exits, rather than every interrupt/EPT exit) keeps drift negligible during normal operation.
  - **Per-vCPU TSC Skew (CRITICAL STABILITY RISK):** Each vCPU maintains its own `l1_tsc_offset`. If vCPU 0 runs a tight `CPUID` benchmark loop while vCPU 1 is idle, vCPU 0's TSC drifts behind vCPU 1's TSC. If a Windows thread migrates across vCPUs between two `RDTSC` reads, `KeQueryPerformanceCounter` observes non-monotonic time, causing audio/frame stuttering or `CLOCK_WATCHDOG_TIMEOUT` / `WHEA` instability. Mitigation: keep compensation tightly scoped (e.g., clamp per-exit adjustment and limit compensation to `CPUID` exits, or synchronize offset deltas across vCPUs under a spinlock with care).

#### Approach B: Forced `RDTSC` / `RDTSCP` Exiting (`RDTSC-KVM-Handler` style)
- **Mechanism:** Enable `CPU_BASED_RDTSC_EXITING` (Intel VMX) or `INTERCEPT_RDTSC` + `INTERCEPT_RDTSCP` (AMD SVM). Register custom handlers for `EXIT_REASON_RDTSC` / `EXIT_REASON_RDTSCP` (or `SVM_EXIT_RDTSC` / `SVM_EXIT_RDTSCP`). Maintain per-vCPU `rdtsc_prev` and `rdtsc_fake` state; when two `RDTSC` exits occur within a short threshold (indicating a timing probe bracketing `CPUID`), return a fabricated small increment (`rdtsc_fake += ~40..120` cycles) into guest `RAX`/`RDX` (and populate `RCX` from `vcpu->arch.tsc_aux` for `RDTSCP`!).
- **Pros:**
  - Can completely eliminate cumulative global TSC drift when idle (only fakes tightly spaced consecutive `RDTSC` probes).
- **Cons & Risks:**
  - **Severe Performance Penalty:** Every single `RDTSC` in Windows (including `KeQueryPerformanceCounter`, DWM compositor, game loops, scheduler) triggers a full VM-exit (~1,500+ host cycles each), tanking guest FPS and responsiveness.
  - **High Detection Surface:** Intercepting `RDTSC` itself breaks `RDTSC -> NOP -> RDTSC` vs wall-clock/HPET ratios and breaks multi-threaded shared-memory race counters because `RDTSC` suddenly takes ~2,000 real cycles while claiming ~50 cycles!
  - **Fragile `RDTSCP` Emulation:** Forgetting `SECONDARY_EXEC_RDTSCP` / `INTERCEPT_RDTSCP` or failing to return `MSR_TSC_AUX` in `RCX` breaks Windows 10/11 and crashes or immediately exposes the patch.

#### Timing Compensation Comparison Matrix

| Metric | Stock KVM | Approach A (`tsc_offset` on CPUID exit) | Approach B (`RDTSC` Exiting) |
| :--- | :--- | :--- | :--- |
| Guest `QPC` / Runtime Performance | Native (~100%) | Near-native (~99%) | Severe degradation (10–40% CPU overhead) |
| Defeats VMP 3.x+ / Pafish / Al-Khaser / VMAware `RDTSC-CPUID` | **No** | **Yes** | **Yes** |
| Defeats `RDTSC` vs `FYL2XP1` ratio | **No** | **Yes** | Partial (depends on threshold tuning) |
| Cumulative TSC vs HPET/Wall-Clock Drift | None | Low (if scoped to `CPUID` only) | Low (if gated by tight delta threshold) |
| Multi-vCPU TSC Skew / BSOD Risk | None | Moderate (requires careful clamping) | High if `rdtsc_fake` diverges across vCPUs |
| Defeats Multi-Thread Shared-Memory Race / `APERF` | **No** | **No** | **No** |

### 3.3 CPUID Leaf Filtering & Unhandled MSR Stealth (`#GP` vs `ignore_msrs`)

1. **CPUID Leaves (`0x40000000`–`0x400000FF`):**
   - Setting `<feature policy='disable' name='hypervisor'/>` clears `CPUID.01h:ECX[bit 31]`.
   - Setting `<kvm><hidden state='on'/></kvm>` and **omitting `<hyperv>`** removes the `0x40000000` `"KVMKVMKVM"` and `"Microsoft Hv"` leaves.
   - **Critical Edge Case (Invalid Leaf Fallback):** On real Intel/AMD silicon, querying an unimplemented leaf like `CPUID(0x40000000)` does **not** return all zeros — Intel CPUs return the values of the **highest basic leaf** (`CPUID(max_basic_leaf)`), while AMD CPUs return all zeros (or highest basic leaf depending on microarchitecture/Zen generation). Verify in `arch/x86/kvm/cpuid.c` (`kvm_cpuid()`) that when `0x40000000` is absent from guest CPUID entries, KVM's `check_limit` fallback matches your physical host CPU vendor's exact bare-metal behavior!

2. **Hypervisor MSRs & The `kvm.ignore_msrs=1` Detection Trap:**
   - **NEVER blindly set `options kvm ignore_msrs=1` in `/etc/modprobe.d/kvm.conf` for stealth!**
   - **Why:** On bare metal, executing `RDMSR` on KVM MSRs (`0x4b564d00`–`0x4b564d05`, e.g., `MSR_KVM_WALL_CLOCK_NEW`, `MSR_KVM_SYSTEM_TIME_NEW`) or Hyper-V synthetic MSRs (`0x40000000`–`0x40000118`, e.g., `HV_X64_MSR_GUEST_OS_ID`) **MUST raise a `#GP(0)` exception**.
   - When `kvm.ignore_msrs=1` is set, `kvm_get_msr_common()` / `kvm_emulate_rdmsr()` silently returns `0` without injecting `#GP(0)`! Anti-VM suites (VMAware, Al-Khaser, kernel anti-cheats) explicitly execute `RDMSR(0x40000000)` or `RDMSR(0x4b564d00)` inside `__try / __except`: if no `#GP` occurs, the environment is **instantly flagged as a hypervisor**.
   - **Kernel Patch Verification (`arch/x86/kvm/x86.c`):** Keep `kvm.ignore_msrs=0` (default) and verify in `kvm_get_msr_common()` and `kvm_set_msr_common()` that `MSR_KVM_*` (`0x4b564d00`–`0x4b564d05`) and `HV_X64_MSR_*` (`0x40000000`–`0x40000118`) explicitly return `1` (injecting `#GP`) whenever the corresponding KVM/Hyper-V CPUID leaves are hidden from the guest. (In mainline Linux 6.x, `kvm_hv_get_msr_common` checks whether Hyper-V is enabled, whereas legacy `MSR_KVM_*` handling in `kvm_get_msr_common` should be audited to ensure it does not respond when `kvm hidden` is active.)
   - **Exception:** If a specific Windows driver accesses a real hardware MSR that KVM does not emulate (causing a guest BSOD), emulate **only that exact MSR** cleanly in `x86.c` rather than enabling global `ignore_msrs=1`.

3. **VBS / HVCI / PatchGuard Caveats:**
   - **Disable Windows VBS / HVCI / Memory Integrity inside the guest** (and disable `vmx`/`svm` CPU features in libvirt XML). Enabling VBS inside a KVM guest turns Windows into a nested L1 hypervisor running on top of KVM (L0), which immediately forces `CPUID.01h:ECX[31] = 1`, exposes Hyper-V enlightenments, and destroys RDTSC timing stealth.
   - Kernel Patch Protection (PatchGuard) runs normally inside an unpatched Windows guest on KVM; it only triggers if you modify Windows kernel memory itself — host-side Linux KVM patches are invisible to PatchGuard (except indirectly if severe TSC corruption causes timer anomalies).

---

## 4. Libvirt XML & Host Hardware Cloning (libvirt 9.x / 10.x / 11.x)

### 4.1 Critical Libvirt XML Rules & Pitfalls (Verified)

1. **`<smbios mode='host'/>` vs `<smbios mode='sysinfo'/>`:**
   - `<smbios mode='host'/>` automatically clones host SMBIOS Type 0, 1, 2, 3, and 11 from `/sys/firmware/dmi/tables` — fast and realistic, **but** exposes your real host serial numbers/UUIDs and still leaves QEMU's Type 4 (Processor) and Type 17 (Memory Device) unpatched!
   - `<smbios mode='sysinfo'/>` + `<sysinfo type='smbios'>` gives clean, deterministic, spoofed OEM values for blocks `bios` (0), `system` (1), `baseBoard` (2), `chassis` (3), and `oemStrings` (11). **Pair it with `<qemu:arg value='-smbios'/>` for `type=4` and `type=17` (or patched `hw/smbios/smbios.c`)** so zero `"QEMU"` strings survive anywhere in `dmidecode` / `WMI` (`Win32_Processor`, `Win32_PhysicalMemory`).
2. **ACPI Table Injection (`<acpi><table type='...'>`):**
   - Verified libvirt `formatdomain.html` schema supports:
     - `type='slic'` — legacy Windows OEM SLIC table (once only)
     - `type='raw'` — arbitrary single ACPI table with header + data (signature auto-detected, e.g. custom battery `SSDT` or host-dumped table; **can appear multiple times**)
     - `type='msdm'` — Windows OEM MSDM licensing table (**since libvirt 11.2.0**)
   - Libvirt `<acpi>` does **NOT** accept `type='dsdt'` or `type='ssdt'` as attribute values! Use `type='raw'` for SSDTs on modern libvirt, or `<qemu:arg value='-acpitable'/><qemu:arg value='file=/path/to/ssdt.aml'/>` on older libvirt.
3. **SATA `<vendor>` / `<product>` Restriction:**
   - Libvirt **rejects** `<vendor>` and `<product>` tags on `<disk>` devices with `bus='sata'` (`unsupported configuration` error — those tags only work on `bus='scsi'`).
   - For `bus='sata'`, `<serial>` is natively supported; to override the ATA `model` string at runtime without recompiling QEMU, use libvirt 8.2+'s **`<qemu:override>`** (not legacy `-set`, which broke when libvirt moved to JSON `-device` formatting).
4. **Hyper-V Enlightenments (`<hyperv>`) Tradeoff:**
   - Older VFIO guides recommended `<hyperv><vendor_id state='on' value='...'/></hyperv>` to bypass NVIDIA's legacy Code 43 check. NVIDIA removed VM detection in GeForce driver **465+** (2021).
   - Keeping `<hyperv>` enabled **forces CPUID leaf `0x40000000` and Hyper-V synthetic MSRs (`0x40000000+`) to exist**, which VMAware, Al-Khaser, and VMProtect immediately detect! **For maximum stealth, omit `<hyperv>` and `<timer name='hypervclock'/>` completely.**
5. **`<ioapic driver='kvm'/>` vs `driver='qemu'`:**
   - `<ioapic driver='kvm'/>` uses the in-kernel KVM I/O APIC (default, lowest VM-exit latency). Only switch to `<ioapic driver='qemu'/>` if you explicitly need split irqchip for virtual Intel IOMMU (`<iommu model='intel'>`) interrupt remapping.

### 4.2 Production-Grade Hardened Libvirt XML Reference

> **Template Scope:** The XML below is an illustrative **desktop Intel Q35** reference template using realistic, non-placeholder OEM SMBIOS strings (avoiding generic placeholders like `Default string`, `Not Specified`, `System Product Name`, or `00000000` so even strict heuristic SMBIOS scorers pass cleanly). For the local host's specific **Acer Predator PH315-52** (`Intel Core i7-9750H` + `NVIDIA RTX 2060 Mobile`) laptop VFIO overrides (6C/12T core pinning, notebook chassis `0x0A`, battery SSDT, and PCI IDs), see `docs/04-windows-host-hypervisors.md` Section 4.

```xml
<domain type='kvm' xmlns:qemu='http://libvirt.org/schemas/domain/qemu/1.0'>
  <name>win11-hardened</name>
  <uuid>9c4e1b2a-7f3d-4e8c-9a1b-5d6f8a2c3e4f</uuid>
  <memory unit='GiB'>16</memory>
  <currentMemory unit='GiB'>16</currentMemory>

  <!-- Hugepages + locked RAM for deterministic bare-metal-like latency -->
  <memoryBacking>
    <hugepages/>
    <nosharepages/>
    <locked/>
  </memoryBacking>

  <!-- Pin vCPUs 1:1 to isolated host physical cores + SMT siblings -->
  <vcpu placement='static'>8</vcpu>
  <iothreads>1</iothreads>
  <cputune>
    <!-- Example: 8-core host, cores 4-7 + siblings 12-15 isolated via isolcpus -->
    <vcpupin vcpu='0' cpuset='4'/>
    <vcpupin vcpu='1' cpuset='12'/>
    <vcpupin vcpu='2' cpuset='5'/>
    <vcpupin vcpu='3' cpuset='13'/>
    <vcpupin vcpu='4' cpuset='6'/>
    <vcpupin vcpu='5' cpuset='14'/>
    <vcpupin vcpu='6' cpuset='7'/>
    <vcpupin vcpu='7' cpuset='15'/>
    <emulatorpin cpuset='0-1'/>
    <iothreadpin iothread='1' cpuset='2-3'/>
  </cputune>

  <!-- Custom SMBIOS Blocks (Types 0, 1, 2, 3, 11) with realistic non-placeholder OEM values -->
  <sysinfo type='smbios'>
    <bios>
      <entry name='vendor'>American Megatrends Inc.</entry>
      <entry name='version'>2401</entry>
      <entry name='date'>08/14/2024</entry>
      <entry name='release'>5.27</entry>
    </bios>
    <system>
      <entry name='manufacturer'>ASUSTeK COMPUTER INC.</entry>
      <entry name='product'>ROG STRIX Z790-E GAMING WIFI</entry>
      <entry name='version'>Rev 1.02</entry>
      <entry name='serial'>R8M0KC142897B4A</entry>
      <entry name='uuid'>9c4e1b2a-7f3d-4e8c-9a1b-5d6f8a2c3e4f</entry>
      <entry name='sku'>90MB1CL0-M0EAY0</entry>
      <entry name='family'>ROG STRIX</entry>
    </system>
    <baseBoard>
      <entry name='manufacturer'>ASUSTeK COMPUTER INC.</entry>
      <entry name='product'>ROG STRIX Z790-E GAMING WIFI</entry>
      <entry name='version'>Rev 1.02</entry>
      <entry name='serial'>230912345601234</entry>
      <entry name='asset'>MB-Z790E-004819</entry>
      <entry name='location'>Chassis Slot 0</entry>
    </baseBoard>
    <chassis>
      <entry name='manufacturer'>ASUSTeK COMPUTER INC.</entry>
      <entry name='version'>Rev 1.0</entry>
      <entry name='serial'>CS-230912345601</entry>
      <entry name='asset'>AT-230912345601</entry>
      <entry name='sku'>ATX-TOWER-01</entry>
    </chassis>
    <oemStrings>
      <entry>ASUS_MB_Z790E_WIFI_REV102</entry>
    </oemStrings>
  </sysinfo>

  <os>
    <type arch='x86_64' machine='pc-q35-9.2'>hvm</type>
    <!-- Hardened custom OVMF with Secure Boot + SMM + patched BGRT/PCDs -->
    <loader readonly='yes' secure='yes' type='pflash'>/usr/local/share/ovmf/OVMF_CODE_hardened.fd</loader>
    <nvram>/var/lib/libvirt/qemu/nvram/win11-hardened_VARS.fd</nvram>
    <smbios mode='sysinfo'/>
    <!-- Optional ACPI injection: 'raw' accepts custom SSDTs (e.g., laptop battery) or host tables -->
    <!--
    <acpi>
      <table type='raw'>/var/lib/libvirt/files/ssdt-battery.aml</table>
    </acpi>
    -->
  </os>

  <features>
    <acpi/>
    <apic/>
    <kvm>
      <hidden state='on'/>
    </kvm>
    <vmport state='off'/>
    <smm state='on'/>
    <ioapic driver='kvm'/>
    <!-- NOTE: <hyperv> intentionally OMITTED to eliminate 0x40000000 & HV MSRs -->
  </features>

  <cpu mode='host-passthrough' check='none' migratable='off'>
    <topology sockets='1' dies='1' cores='4' threads='2'/>
    <cache mode='passthrough'/>
    <feature policy='disable' name='hypervisor'/>
    <feature policy='require' name='invtsc'/>
    <!-- Disable nested virt flag matching your host CPU vendor (vmx for Intel, svm for AMD): -->
    <feature policy='disable' name='vmx'/>
    <!-- On AMD Ryzen/EPYC hosts, replace 'vmx' above with 'svm' and enable 'topoext':
    <feature policy='require' name='topoext'/>
    <feature policy='disable' name='svm'/>
    -->
  </cpu>

  <clock offset='localtime'>
    <timer name='rtc' tickpolicy='catchup'/>
    <timer name='pit' tickpolicy='delay'/>
    <timer name='hpet' present='yes'/>
    <timer name='tsc' present='yes' mode='native'/>
    <!-- NOTE: hypervclock intentionally OMITTED -->
  </clock>

  <on_poweroff>destroy</on_poweroff>
  <on_reboot>restart</on_reboot>
  <on_crash>destroy</on_crash>

  <pm>
    <suspend-to-mem enabled='no'/>
    <suspend-to-disk enabled='no'/>
  </pm>

  <devices>
    <emulator>/usr/local/bin/qemu-system-x86_64</emulator>

    <!-- Option 1 (GOLD STANDARD): VFIO-PCI Physical NVMe SSD Passthrough -->
    <hostdev mode='subsystem' type='pci' managed='yes'>
      <driver name='vfio'/>
      <source>
        <address domain='0x0000' bus='0x04' slot='0x00' function='0x0'/>
      </source>
      <boot order='1'/>
    </hostdev>

    <!-- Option 2 (Fallback if no spare NVMe): SATA AHCI Disk with custom serial + qemu:override model -->
    <!--
    <disk type='block' device='disk'>
      <driver name='qemu' type='raw' cache='none' io='native'/>
      <source dev='/dev/disk/by-id/nvme-Samsung_SSD_980_PRO_1TB_...-part1'/>
      <target dev='sda' bus='sata'/>
      <serial>S625NJ0R801234X</serial>
      <alias name='ua-sata0'/>
      <boot order='1'/>
    </disk>
    -->

    <!-- VFIO-PCI Physical GPU + GPU Audio -->
    <hostdev mode='subsystem' type='pci' managed='yes'>
      <driver name='vfio'/>
      <source>
        <address domain='0x0000' bus='0x01' slot='0x00' function='0x0'/>
      </source>
      <!-- Optional clean VBIOS dump if needed for single-GPU passthrough -->
      <!-- <rom file='/var/lib/libvirt/vbios/gpu_clean.rom'/> -->
    </hostdev>
    <hostdev mode='subsystem' type='pci' managed='yes'>
      <driver name='vfio'/>
      <source>
        <address domain='0x0000' bus='0x01' slot='0x00' function='0x1'/>
      </source>
    </hostdev>

    <!-- VFIO-PCI Physical USB xHCI Controller (Native Mouse/Keyboard/Audio) -->
    <hostdev mode='subsystem' type='pci' managed='yes'>
      <driver name='vfio'/>
      <source>
        <address domain='0x0000' bus='0x08' slot='0x00' function='0x3'/>
      </source>
    </hostdev>

    <!-- Network: Real Intel OUI MAC (3C:FD:FE = Intel Corp, NEVER 52:54:00!) + e1000e (or VFIO NIC) -->
    <interface type='bridge'>
      <mac address='3c:fd:fe:a4:7b:19'/>
      <source bridge='br0'/>
      <model type='e1000e'/>
    </interface>

    <!-- vTPM 2.0 (CRB) backed by hardened swtpm/libtpms -->
    <tpm model='tpm-crb'>
      <backend type='emulator' version='2.0'/>
    </tpm>

    <!-- EXPLICITLY DISABLE ALL VIRTUAL/PARAVIRT DEVICES -->
    <video>
      <model type='none'/>
    </video>
    <memballoon model='none'/>
    <!-- Do NOT include: <graphics>, <channel>, <input type='tablet'>, <rng>, <sound>, <shmem> -->
  </devices>

  <!-- Override SATA model (if using Option 2 SATA) via libvirt 8.2+ <qemu:override> -->
  <!--
  <qemu:override>
    <qemu:device alias='ua-sata0'>
      <qemu:frontend>
        <qemu:property name='model' type='string' value='Samsung SSD 870 EVO 1TB'/>
      </qemu:frontend>
    </qemu:device>
  </qemu:override>
  -->

  <!-- Inject SMBIOS Type 4 (CPU) & Type 17 (RAM) + Q35 ACPI OEM IDs + disable PCI hotplug -->
  <qemu:commandline>
    <qemu:arg value='-smbios'/>
    <qemu:arg value='type=4,sock_pfx=LGA1700,manufacturer=Intel(R) Corporation,version=13th Gen Intel(R) Core(TM) i7-13700K,max-speed=5400,current-speed=3400,serial=BFEBFBFF000B0671,asset=CPU0-ASSET-13700K,part=BX8071513700K'/>
    <qemu:arg value='-smbios'/>
    <qemu:arg value='type=17,loc_pfx=Controller0-ChannelA-DIMM0,bank=BANK 0,manufacturer=Corsair,serial=1A4F89C2,asset=9876543210,part=CMK32GX5M2B6000C36,speed=6000'/>
    <qemu:arg value='-global'/>
    <qemu:arg value='ICH9-LPC.acpi-pci-hotplug-with-bridge-support=off'/>
  </qemu:commandline>
</domain>
```

### 4.3 Host Kernel Boot Parameters (Linux Host `/etc/default/grub`)

```text
# Intel host example (isolating cores 4-7, 12-15; binding GPU+NVMe+USB to vfio-pci):
intel_iommu=on iommu=pt vfio-pci.ids=10de:2704,10de:22bb,144d:a80a,1022:149c \
isolcpus=4-7,12-15 nohz_full=4-7,12-15 rcu_nocbs=4-7,12-15 \
default_hugepagesz=1G hugepagesz=1G hugepages=16 kvm.ignore_msrs=0
```
*(On AMD hosts, replace `intel_iommu=on` with `amd_iommu=on`.)*

### 4.4 Subsystem Tradeoffs Matrix (Stealth vs Ergonomics)

| Subsystem | Gold Standard (Zero Virtual Artifact) | Practical Alternative | What to AVOID (Instant VM Detection) |
| :--- | :--- | :--- | :--- |
| **Display & Input** | **VFIO GPU → Physical Monitor + VFIO USB Controller** (hardware KVM switch or second input) | **`<input type='evdev'>`** (no PCI ID leak, but exposes emulated PS/2 or VirtIO-input/USB HID device; requires patched USB/PS2 descriptors) | **Looking Glass (`<shmem>`)** exposes PCI `1af4:1110` IVSHMEM + `ivshmem.sys` + `looking-glass-host.exe`! **SPICE/QXL/VGA** exposes `1b36:0100`/`1234:1111` + `vdagent`. |
| **Storage** | **VFIO-PCI Physical NVMe SSD** (real Samsung/WD PCI ID, real SMART telemetry, real serial, zero QEMU storage code) | **Patched Emulated NVMe** (`-device nvme` with patched `hw/nvme/ctrl.c` PCI ID) or **SATA AHCI** (`bus='sata'` + `<serial>` + `<qemu:override>` `model`, using host ICH9 AHCI `8086:2922`) | **VirtIO-blk / VirtIO-scsi** (`1af4:1001`/`1042`/`1048`, `viostor.sys` / `vioscsi.sys`), unpatched `ide-hd` (`QEMU HARDDISK` / `QM00001`). |
| **Networking** | **VFIO-PCI Physical NIC** (or USB Ethernet on passed-through USB controller) | **`e1000e`** (Intel 82574L `8086:10d3`, inbox Windows driver) + **spoofed real OUI MAC** (e.g., Intel `3C:FD:FE`, ASUS `04:D4:C4`, Realtek `00:E0:4C`) | **VirtIO-net** (`1af4:1000`/`1041`, `netkvm.sys`), default QEMU MAC OUI **`52:54:00:*`**. |
| **Guest Utilities** | **None** (native Windows RDP disabled or over LAN only if needed) | Standard Windows networking / SMB share | **QEMU Guest Agent (`qemu-ga`)**, **SPICE Guest Tools**, **`virtio-win` drivers** (`balloon`, `vioserial`, `qemufwcfg`, `pvpanic`). |

---

## 5. Honest Security & Detection Boundaries

No software-configured KVM/QEMU VM is 100% indistinguishable from bare metal against an adversary with Ring-0 kernel privileges and dedicated hardware-introspection research teams. Engineering decisions must distinguish clearly between **what this stack completely defeats** and **where fundamental architectural boundaries remain**.

### 5.1 What This Stack Defeats Completely

With hardened QEMU 9.x/10.x + hardened OVMF (custom BGRT/PCDs/Secure Boot) + Linux 6.x KVM `tsc_offset` compensation on `CPUID` exits + `ignore_msrs=0` + VFIO GPU/NVMe/USB passthrough + clean SMBIOS/ACPI/MAC:

1. **VMProtect 3.x / 3.8+ / 3.9+ Anti-VM:** Defeated completely. VMP checks `CPUID.01h:ECX[31]`, `CPUID(0x40000000)` vendor string, `RDTSC -> CPUID -> RDTSC` cycle thresholds, SMBIOS/ACPI firmware tables (`GetSystemFirmwareTable`), and basic device/registry artifacts. All return bare-metal values.
2. **VMAware (C++ VM-detection framework, 100+ techniques):** Defeated completely (0% VM confidence score) when VFIO GPU + NVMe + USB + kernel `CPUID` timing patch + QEMU/OVMF ACPI/SMBIOS/BGRT/PCI-subvendor patches are applied.
3. **Pafish & Al-Khaser (Malware Sandbox Evasion Benchmarks):** Defeated completely across CPUID, RDTSC timing, hypervisor MSR `#GP` tests, MAC OUI, registry/driver/device, firmware/SMBIOS/ACPI, and display/disk checks.
4. **Evasive Malware & Standard Commercial Packers (Themida/WinLicense, Obsidium, Enigma):** Defeated completely, making this stack the gold standard for bare-metal-equivalent malware analysis sandboxes.

### 5.2 Fundamental Detection Vectors (Kernel-Level Anti-Cheats: Riot Vanguard, EAC, BattlEye, FACEIT AC)

Ring-0 anti-cheat drivers actively hunt KVM/VFIO setups using deeper hardware, microarchitectural, and cryptographic checks that **cannot be trivially patched away in QEMU/KVM**:

| Detection Vector | Technical Mechanism | Why Hardened QEMU/KVM Still Fails |
| :--- | :--- | :--- |
| **1. Multi-Thread Shared-Memory Race Timing** | Thread A increments a volatile counter in shared RAM on vCPU 0; Thread B executes `CPUID` / `XSETBV` / `INVD` on vCPU 1 and reads Thread A's counter before & after. | **Unpatchable by `tsc_offset`:** Rewinding vCPU 1's TSC does **not** pause vCPU 0! During vCPU 1's ~2,000-cycle VM-exit, Thread A makes ~10x–30x more real loop iterations than during a bare-metal `CPUID`. |
| **2. Cross-Clock & `APERF`/`MPERF` Drift** | Comparing `RDTSC` delta against `MSR_IA32_APERF` (`0xE8`), `MSR_IA32_MPERF` (`0xE7`), HPET MMIO counter, or ACPI PM timer across repeated `CPUID` / `MSR` / `CR3` loops. | `tsc_offset` subtraction only alters `RDTSC`; real wall-clock timers (HPET/PM-timer) and `APERF`/`MPERF` ratios diverge noticeably under heavy VM-exit pressure. |
| **3. Non-CPUID VM-Exit Instructions** | Measuring execution timing of `XSETBV`, `CR0`/`CR3`/`CR4` moves, `INVD`/`WBINVD`, `UMWAIT`/`MWAIT`, `SMSW`, or unimplemented `RDMSR` `#GP` delivery latency. | Patching every possible VM-exit path causes massive cumulative clock drift and kernel instability; `INVD`/`WBINVD` and exception-injection latency differ measurably from silicon. |
| **4. Chipset / CPU Era Impossibility (`Q35 + ICH9`)** | Inspecting PCI bus `00:00.0` (Intel Q35 MCH `8086:29c0`, released 2007) + ICH9 LPC (`8086:2918`) alongside a 2023–2026 Ryzen 9 7950X / Core i9-14900K CPUID. | **Physically impossible hardware combination.** Furthermore, real modern motherboards expose dozens of chipset devices (SMBus, Intel MEI / AMD PSP, PCIe thermal/power sensors, real ACPI `_TZ` thermal zones, complex 50KB+ AMI/Insyde DSDT/SSDTs) that QEMU Q35 lacks. |
| **5. PCIe Topology, Link Status & IOMMU (`DMAR`/`IVRS`)** | Reading PCIe Root Port capabilities (`LnkCap`/`LnkSta` speed/width), `pcie-root-port` PCI IDs (`1b36:000c` if unpatched), VFIO BAR alignment, MSI-X vector routing, and presence/consistency of ACPI `DMAR`/`IVRS` tables. | Virtual PCIe root ports report static/synthetic link speeds/widths and lack physical ACS/AER/PM behavior matching real Intel/AMD root complexes. |
| **6. TPM 2.0 Endorsement Key (EK) Certificate Chain** | Verifying the TPM 2.0 EK certificate stored in TPM NV index (`0x01C00002` RSA / `0x01C0000A` ECC) against Infineon, Nuvoton, Intel PTT, or AMD fTPM manufacturer Root CAs. | **`swtpm` cannot forge manufacturer-signed certificates.** Riot Vanguard and remote TPM attestation reject self-signed `swtpm-localca` chains. (Only physical TPM passthrough — which is rarely practical/safe to share with host — has a real EK cert.) |
| **7. Microarchitectural Side Channels** | Measuring L1/L2/L3 cache set eviction and TLB invalidation penalties immediately after a `CPUID` instruction (VM-exit pollutes host/guest caches). | Inherent to Type-1/Type-2 hardware virtualization; cannot be masked in software. |

### 5.3 Summary Detection Outcome Matrix

| Target Detector / Environment | Stock QEMU/KVM | Hardened QEMU + OVMF + VFIO (No Kernel Patch) | Full Hardened Stack (+ Kernel 6.x `tsc_offset` Patch) |
| :--- | :---: | :---: | :---: |
| **Pafish** | Detected | Partially Detected (`RDTSC-CPUID`) | **Defeated (Clean)** |
| **Al-Khaser** | Detected | Partially Detected (`RDTSC`, MSRs) | **Defeated (Clean)** |
| **VMAware (100+ checks)** | Detected (100%) | Partially Detected (Timing / Minor) | **Defeated (0%)** |
| **VMProtect 3.x / 3.8+ / 3.9+ Anti-VM** | Detected | Partially Detected (`RDTSC` timing) | **Defeated (Clean)** |
| **Easy Anti-Cheat (EAC) / BattlEye** | Blocked / Detected | Often Detected / Kicked | **Unreliable / Detectable** (Q35 topology, race timing, heuristics) |
| **Riot Vanguard / FACEIT AC** | Blocked | Blocked | **Detected / Blocked** (TPM EK chain, Q35/IOMMU, Ring-0 timing & microarch checks) |

---

## 6. Actionable Checklist for Wave 2 Engineering

1. **QEMU Patch Set (`qemu-9.x/10.x`):** Patch `include/hw/acpi/aml-build.h` (6B/8B OEM IDs), `hw/acpi/aml-build.c` (4B Creator ID), `hw/acpi/core.c`, `hw/i386/acpi-build.c` (remove `build_waet`, hide `QEMU0002`), `hw/smbios/smbios.c` (clear Type 0 offset `0x13` `bios_characteristics_extension_bytes[1]` bit 4 `0x10` -> `0x0C`, override Type 3 `t->type` from `0x01` Other to `0x03`/`0x07`/`0x0A`, and replace Type 4 & 17 `"QEMU"` defaults), `hw/i386/pc_q35.c`, `hw/pci/pci.c` (subvendor `0x1af4:0x1100`), `hw/pci-bridge/gen_pcie_root_port.c` / `include/hw/pci/pci.h` (`1b36:000c`), and storage/USB fallbacks (`hw/ide/core.c`, `hw/nvme/ctrl.c`, `hw/usb/dev-hid.c`).
2. **OVMF Patch Set (`edk2`):** Override `PcdFirmwareVendor`, `PcdAcpiDefaultOemId`, `PcdAcpiDefaultOemTableId`, `PcdAcpiDefaultCreatorId` in `OvmfPkg/OvmfPkgX64.dsc`, patch `OvmfPkg/SmbiosPlatformDxe/`, replace `MdeModulePkg/Logo/Logo.bmp`, build with Secure Boot + SMM + TPM2, enroll Microsoft 2011+2023 keys via `virt-fw-vars`.
3. **Linux 6.x KVM Patch:** Implement Approach A (`tsc_offset` subtraction scoped to `CPUID` exits in `arch/x86/kvm/vmx/vmx.c` and `arch/x86/kvm/svm/svm.c` using `kvm_vcpu_write_tsc_offset()`), enforce `kvm.ignore_msrs=0`, and verify `#GP` injection for `0x40000000+` / `0x4b564d00+` MSRs in `arch/x86/kvm/x86.c`.
4. **Libvirt Domain XML:** Use Section 4.2 template with Q35 + `host-passthrough` (`migratable='off'`, `hypervisor` disabled, `invtsc`, `kvm hidden`), NO `<hyperv>`, full VFIO-PCI passthrough (GPU + NVMe + USB), `e1000e` with real vendor OUI MAC, SMBIOS Type 0/1/2/3/4/11/17 cloned from a real motherboard, and zero VirtIO/SPICE/Looking Glass/Guest Agent devices.

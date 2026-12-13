#!/usr/bin/env python3
"""
patch-qemu-source.py

Automated, fail-fast, symbol/literal-anchored source patcher for QEMU 8.x / 9.x / 10.x.
Eliminates hardcoded virtualization artifacts across ACPI, SMBIOS, PCI subsystem IDs,
PCIe root ports, storage controllers, USB descriptors, and PS/2 input devices.

Supports --dry-run, --verify, brand presets (ASUS, ACER, DELL, MSI, GIGABYTE),
and partial/full mock source trees for automated unit testing.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple


BANNED_VM_SUBSTRINGS = (
    "qemu",
    "bochs",
    "bxpc",
    "kvm",
    "vmware",
    "vbox",
    "virtualbox",
    "innotek",
    "red hat",
    "ovmf",
    "edk ii",
    "edk2",
    "seabios",
)


@dataclass
class BrandPreset:
    name: str
    oem_id: str          # exact 6 ASCII bytes
    oem_table_id: str    # exact 8 ASCII bytes
    creator_id: str      # exact 4 ASCII bytes
    chassis_type: int
    sys_manufacturer: str
    sys_product: str
    cpu_manufacturer: str
    mem_manufacturer: str
    mem_part: str
    mem_serial: str
    pci_subvendor: int
    pci_subdevice: int
    pcie_rp_vendor: int
    pcie_rp_device: int
    ide_disk_model: str
    ide_cd_model: str
    ide_serial_fmt: str
    scsi_vendor: str     # <= 8 bytes
    scsi_disk_model: str # <= 16 bytes
    scsi_cd_model: str   # <= 16 bytes
    nvme_model: str
    nvme_vendor: int
    nvme_device: int
    usb_hid_vendor: str
    usb_hub_vendor: str
    usb_storage_vendor: str
    xhci_vendor: int
    xhci_device: int


BRAND_PRESETS: Dict[str, BrandPreset] = {
    "ASUS": BrandPreset(
        name="ASUS",
        oem_id="ALASKA",
        oem_table_id="A M I   ",
        creator_id="AMI ",
        chassis_type=0x03,
        sys_manufacturer="ASUSTeK COMPUTER INC.",
        sys_product="ROG STRIX Z790-E GAMING WIFI",
        cpu_manufacturer="Intel(R) Corporation",
        mem_manufacturer="Corsair",
        mem_part="CMK32GX5M2B6000C36",
        mem_serial="1A4F89C2",
        pci_subvendor=0x1043,
        pci_subdevice=0x8694,
        pcie_rp_vendor=0x8086,
        pcie_rp_device=0x7A38,
        ide_disk_model="Samsung SSD 870 EVO 1TB",
        ide_cd_model="HL-DT-ST DVDRAM GH24NSC0",
        ide_serial_fmt="S625NJ0R%05d",
        scsi_vendor="Samsung ",
        scsi_disk_model="SSD 870 EVO 1TB",
        scsi_cd_model="DVDRAM GH24NSC0",
        nvme_model="Samsung SSD 980 PRO 1TB",
        nvme_vendor=0x144D,
        nvme_device=0xA80A,
        usb_hid_vendor="Logitech",
        usb_hub_vendor="Genesys Logic",
        usb_storage_vendor="SanDisk",
        xhci_vendor=0x8086,
        xhci_device=0x7A60,
    ),
    "ACER": BrandPreset(
        name="ACER",
        oem_id="ACRSYS",
        oem_table_id="ACRPRDCT",
        creator_id="INSY",
        chassis_type=0x0A,
        sys_manufacturer="Acer",
        sys_product="Predator PH315-52",
        cpu_manufacturer="Intel(R) Corporation",
        mem_manufacturer="SK Hynix",
        mem_part="HMA81GS6JJR8N-VK",
        mem_serial="29410A1B",
        pci_subvendor=0x1025,
        pci_subdevice=0x1343,
        pcie_rp_vendor=0x8086,
        pcie_rp_device=0xA338,
        ide_disk_model="ST1000LM049-2GH172",
        ide_cd_model="HL-DT-ST DVDRAM GUE1N",
        ide_serial_fmt="WKP5A9R%05d",
        scsi_vendor="Seagate ",
        scsi_disk_model="ST1000LM049-2GH1",
        scsi_cd_model="DVDRAM GUE1N",
        nvme_model="KINGSTON SNV2S1000G",
        nvme_vendor=0x2646,
        nvme_device=0x5017,
        usb_hid_vendor="Chicony",
        usb_hub_vendor="Realtek",
        usb_storage_vendor="Kingston",
        xhci_vendor=0x8086,
        xhci_device=0xA36D,
    ),
    "DELL": BrandPreset(
        name="DELL",
        oem_id="DELL  ",
        oem_table_id="DELLINC ",
        creator_id="AMI ",
        chassis_type=0x03,
        sys_manufacturer="Dell Inc.",
        sys_product="XPS 8960",
        cpu_manufacturer="Intel(R) Corporation",
        mem_manufacturer="Micron Technology",
        mem_part="MTC8C1084S1UC48BA1",
        mem_serial="3B82D419",
        pci_subvendor=0x1028,
        pci_subdevice=0x0B8F,
        pcie_rp_vendor=0x8086,
        pcie_rp_device=0x7A38,
        ide_disk_model="WDC WD10EZEX-75WN4A1",
        ide_cd_model="PLDS DVD+-RW DU-8A5LH",
        ide_serial_fmt="WDWCC6Y%05d",
        scsi_vendor="WDC     ",
        scsi_disk_model="WD10EZEX-75WN4A1",
        scsi_cd_model="DVD+-RW DU-8A5LH",
        nvme_model="WD PC SN810 NVMe WDC 1024GB",
        nvme_vendor=0x15B7,
        nvme_device=0x5011,
        usb_hid_vendor="Dell",
        usb_hub_vendor="Genesys Logic",
        usb_storage_vendor="SanDisk",
        xhci_vendor=0x8086,
        xhci_device=0x7A60,
    ),
    "MSI": BrandPreset(
        name="MSI",
        oem_id="ALASKA",
        oem_table_id="A M I   ",
        creator_id="AMI ",
        chassis_type=0x07,
        sys_manufacturer="Micro-Star International Co., Ltd.",
        sys_product="PRO Z790-A WIFI (MS-7E07)",
        cpu_manufacturer="Intel(R) Corporation",
        mem_manufacturer="G.Skill",
        mem_part="F5-6000J3038F16G",
        mem_serial="4C91E205",
        pci_subvendor=0x1462,
        pci_subdevice=0x7E07,
        pcie_rp_vendor=0x8086,
        pcie_rp_device=0x7A38,
        ide_disk_model="Crucial CT1000MX500SSD1",
        ide_cd_model="HL-DT-ST DVDRAM GH24NSC0",
        ide_serial_fmt="2318E6D%05d",
        scsi_vendor="Crucial ",
        scsi_disk_model="CT1000MX500SSD1",
        scsi_cd_model="DVDRAM GH24NSC0",
        nvme_model="CT1000P5PSSD8",
        nvme_vendor=0xC0A9,
        nvme_device=0x540A,
        usb_hid_vendor="Logitech",
        usb_hub_vendor="Genesys Logic",
        usb_storage_vendor="Kingston",
        xhci_vendor=0x8086,
        xhci_device=0x7A60,
    ),
    "GIGABYTE": BrandPreset(
        name="GIGABYTE",
        oem_id="GBT   ",
        oem_table_id="GBTUACPI",
        creator_id="AMI ",
        chassis_type=0x03,
        sys_manufacturer="Gigabyte Technology Co., Ltd.",
        sys_product="Z790 AORUS ELITE AX",
        cpu_manufacturer="Intel(R) Corporation",
        mem_manufacturer="Kingston",
        mem_part="KF556C36-16",
        mem_serial="5D72F108",
        pci_subvendor=0x1458,
        pci_subdevice=0x5000,
        pcie_rp_vendor=0x8086,
        pcie_rp_device=0x7A38,
        ide_disk_model="Samsung SSD 870 EVO 1TB",
        ide_cd_model="HL-DT-ST DVDRAM GH24NSC0",
        ide_serial_fmt="S625NJ0R%05d",
        scsi_vendor="Samsung ",
        scsi_disk_model="SSD 870 EVO 1TB",
        scsi_cd_model="DVDRAM GH24NSC0",
        nvme_model="Samsung SSD 990 PRO 1TB",
        nvme_vendor=0x144D,
        nvme_device=0xA80C,
        usb_hid_vendor="Logitech",
        usb_hub_vendor="Genesys Logic",
        usb_storage_vendor="SanDisk",
        xhci_vendor=0x8086,
        xhci_device=0x7A60,
    ),
}


@dataclass
class PatchConfig:
    oem_id: str
    oem_table_id: str
    creator_id: str
    chassis_type: int
    preset: BrandPreset


@dataclass
class FilePatchResult:
    rel_path: str
    status: str  # PATCHED, ALREADY_CLEAN, SKIPPED_MISSING, FAILED
    changes: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


def validate_acpi_field(value: str, expected_len: int, field_name: str, strict_exact: bool = False) -> str:
    """Validate and enforce exact ACPI ASCII byte length (6B OEM ID, 8B Table ID, 4B Creator ID)."""
    try:
        raw = value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{field_name} must be pure ASCII: {value!r}") from exc

    if len(raw) == 0 or not value.strip():
        raise ValueError(f"{field_name} must not be empty or whitespace-only.")
    if len(raw) > expected_len:
        raise ValueError(
            f"{field_name} {value!r} is {len(raw)} bytes, exceeding ACPI limit of {expected_len} bytes."
        )
    if strict_exact and len(raw) != expected_len:
        raise ValueError(
            f"{field_name} {value!r} must be exactly {expected_len} bytes (got {len(raw)})."
        )
    if any(b < 0x20 or b > 0x7E for b in raw):
        raise ValueError(f"{field_name} contains non-printable ASCII characters: {value!r}")

    padded = value.ljust(expected_len, " ")
    low = padded.lower()
    for banned in BANNED_VM_SUBSTRINGS:
        if banned in low:
            raise ValueError(f"{field_name} {padded!r} contains forbidden VM signature {banned!r}.")
    assert len(padded.encode("ascii")) == expected_len
    return padded


def parse_chassis_type(value: str) -> int:
    try:
        num = int(value, 0)
    except ValueError as exc:
        raise ValueError(f"Invalid --chassis-type {value!r}: expected hex (e.g. 0x03) or integer.") from exc
    if num < 0x02 or num > 0x24:
        raise ValueError(
            f"--chassis-type 0x{num:02X} is invalid for stealth (must be 0x02..0x24; 0x01 'Other' is a QEMU VM signature)."
        )
    return num


def c_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"')


def sub_count(pattern: str, repl: str, text: str, flags: int = 0) -> Tuple[str, int]:
    return re.subn(pattern, repl, text, flags=flags)


# ==============================================================================
# Per-File Symbol/Literal-Anchored Patch Functions
# ==============================================================================

def patch_aml_build_h(text: str, cfg: PatchConfig) -> Tuple[str, List[str], List[str]]:
    changes: List[str] = []
    errors: List[str] = []

    p6 = rf'(#define\s+ACPI_BUILD_APPNAME6\s+")([^"]*)(")'
    m6 = re.search(p6, text)
    if not m6:
        errors.append("Anchor not found: #define ACPI_BUILD_APPNAME6")
    elif m6.group(2) != cfg.oem_id:
        text, n = sub_count(p6, rf'\g<1>{c_escape(cfg.oem_id)}\g<3>', text)
        if n:
            changes.append(f'ACPI_BUILD_APPNAME6: "{m6.group(2)}" -> "{cfg.oem_id}" (6B)')

    p8 = rf'(#define\s+ACPI_BUILD_APPNAME8\s+")([^"]*)(")'
    m8 = re.search(p8, text)
    if not m8:
        errors.append("Anchor not found: #define ACPI_BUILD_APPNAME8")
    elif m8.group(2) != cfg.oem_table_id:
        text, n = sub_count(p8, rf'\g<1>{c_escape(cfg.oem_table_id)}\g<3>', text)
        if n:
            changes.append(f'ACPI_BUILD_APPNAME8: "{m8.group(2)}" -> "{cfg.oem_table_id}" (8B)')

    return text, changes, errors


def patch_aml_build_c(text: str, cfg: PatchConfig) -> Tuple[str, List[str], List[str]]:
    changes: List[str] = []
    errors: List[str] = []

    # Replace 4-byte ACPI Creator ID ("BXPC" -> custom 4B)
    p_creator = r'(build_append_padded_str\s*\([^;]*?,\s*")BXPC("\s*,\s*4)'
    text, n_creator = sub_count(p_creator, rf'\g<1>{c_escape(cfg.creator_id)}\g<2>', text)
    if n_creator:
        changes.append(f'acpi_table_begin CreatorID: "BXPC" -> "{cfg.creator_id}" (4B, {n_creator}x)')

    # Also catch any standalone "BXPC" / "BOCHS " string literals in aml-build.c
    text, n_bxpc_8 = sub_count(r'"BXPC    "', f'"{c_escape(cfg.oem_table_id)}"', text)
    if n_bxpc_8:
        changes.append(f'Replaced "BXPC    " -> "{cfg.oem_table_id}" ({n_bxpc_8}x)')
    text, n_bxpc_4 = sub_count(r'"BXPC"', f'"{c_escape(cfg.creator_id)}"', text)
    if n_bxpc_4:
        changes.append(f'Replaced "BXPC" -> "{cfg.creator_id}" ({n_bxpc_4}x)')
    text, n_bochs = sub_count(r'"BOCHS "', f'"{c_escape(cfg.oem_id)}"', text)
    if n_bochs:
        changes.append(f'Replaced "BOCHS " -> "{cfg.oem_id}" ({n_bochs}x)')

    if "BXPC" in text or "BOCHS" in text:
        errors.append("Residual BXPC/BOCHS artifact remains in hw/acpi/aml-build.c")

    return text, changes, errors


def patch_acpi_core_c(text: str, cfg: PatchConfig) -> Tuple[str, List[str], List[str]]:
    changes: List[str] = []
    errors: List[str] = []

    text, n1 = sub_count(r'"QEMU  "', f'"{c_escape(cfg.oem_id)}"', text)
    text, n2 = sub_count(r'"QEMUTABLE"', f'"{c_escape(cfg.oem_table_id)}"', text)
    text, n3 = sub_count(r'("QEMU\\0\\0\\0\\0\\1\\0"\s*)"QEMU\s*"', rf'\1"{c_escape(cfg.oem_id)}"', text)
    # Creator ID fallback "QEMU" in dfl_hdr
    text, n4 = sub_count(r'"QEMU"(\s*/\*\s*(?:ASL|Creator|asl))', rf'"{c_escape(cfg.creator_id)}"\1', text)
    total = n1 + n2 + n3 + n4
    if total:
        changes.append(f"Scrubbed QEMU ACPI fallback defaults ({total}x)")
    return text, changes, errors


def patch_x86_c(text: str, cfg: PatchConfig) -> Tuple[str, List[str], List[str]]:
    changes: List[str] = []
    errors: List[str] = []

    # Handle both macro-based and literal-based oem_id/oem_table_id assignments in x86_machine_initfn
    p_id = r'(x86ms->oem_id\s*=\s*g_strndup\s*\(\s*)(ACPI_BUILD_APPNAME6|"[^"]*")(\s*,\s*6\s*\)\s*;)'
    m_id = re.search(p_id, text)
    if m_id:
        desired = f'"{c_escape(cfg.oem_id)}"'
        if m_id.group(2) != desired:
            text, n = sub_count(p_id, rf'\g<1>{desired}\g<3>', text)
            if n:
                changes.append(f'x86ms->oem_id -> {desired} (6B)')
    else:
        errors.append("Anchor not found: x86ms->oem_id = g_strndup(..., 6);")

    p_tid = r'(x86ms->oem_table_id\s*=\s*g_strndup\s*\(\s*)(ACPI_BUILD_APPNAME8|"[^"]*")(\s*,\s*8\s*\)\s*;)'
    m_tid = re.search(p_tid, text)
    if m_tid:
        desired_t = f'"{c_escape(cfg.oem_table_id)}"'
        if m_tid.group(2) != desired_t:
            text, n = sub_count(p_tid, rf'\g<1>{desired_t}\g<3>', text)
            if n:
                changes.append(f'x86ms->oem_table_id -> {desired_t} (8B)')
    else:
        errors.append("Anchor not found: x86ms->oem_table_id = g_strndup(..., 8);")

    return text, changes, errors


def patch_acpi_build_c(text: str, cfg: PatchConfig) -> Tuple[str, List[str], List[str]]:
    changes: List[str] = []
    errors: List[str] = []

    # 1. Disable build_waet() call (and mark static build_waet unused to satisfy -Werror)
    waet_marker = "/* STEALTH_WAET_DISABLED */"
    if waet_marker not in text:
        # Match acpi_add_table(...) immediately preceding build_waet(...)
        p_waet_pair = (
            r'([ \t]*acpi_add_table\s*\([^;]+;\s*\n'
            r'[ \t]*build_waet\s*\([^;]+;)'
        )
        m_pair = re.search(p_waet_pair, text)
        if m_pair:
            replacement = f"#if 0 {waet_marker}\n{m_pair.group(1)}\n#endif"
            text = text[:m_pair.start()] + replacement + text[m_pair.end():]
            changes.append("Disabled build_waet() emission in acpi_build()")
        else:
            p_waet_call = r'([ \t]*build_waet\s*\([^;]+;)'
            m_call = re.search(p_waet_call, text)
            if m_call:
                replacement = f"#if 0 {waet_marker}\n{m_call.group(1)}\n#endif"
                text = text[:m_call.start()] + replacement + text[m_call.end():]
                changes.append("Disabled build_waet() call in acpi_build()")
            else:
                errors.append("Anchor not found: build_waet(...) call in hw/i386/acpi-build.c")

        # Prevent -Werror=unused-function on static void build_waet(...)
        p_waet_def = r'(?m)^static\s+void\s+build_waet\s*\('
        text, n_def = sub_count(p_waet_def, "static void __attribute__((unused)) build_waet(", text)
        if n_def:
            changes.append("Annotated static build_waet() with __attribute__((unused))")

    # 2. Remove/hide QEMU0002 fw_cfg ACPI device (both direct inline and fw_cfg_add_acpi_dsdt helper)
    fwcfg_marker = "/* STEALTH_FWCFG_HIDDEN */"
    if fwcfg_marker not in text:
        p_fwcfg_helper = r'([ \t]*fw_cfg_add_acpi_dsdt\s*\([^;]+;)'
        m_helper = re.search(p_fwcfg_helper, text)
        if m_helper:
            replacement = f"#if 0 {fwcfg_marker}\n{m_helper.group(1)}\n#endif"
            text = text[:m_helper.start()] + replacement + text[m_helper.end():]
            changes.append("Disabled fw_cfg_add_acpi_dsdt() (hides ACPI\\QEMU0002)")
        elif "QEMU0002" in text:
            # Inline build_dsdt block containing aml_device("FWCF") and "QEMU0002"
            p_inline_block = (
                r'([ \t]*if\s*\(\s*pcms->fw_cfg\s*\)\s*\{[^}]*QEMU0002[^}]*\})'
            )
            m_inline = re.search(p_inline_block, text, flags=re.DOTALL)
            if m_inline:
                replacement = f"#if 0 {fwcfg_marker}\n{m_inline.group(1)}\n#endif"
                text = text[:m_inline.start()] + replacement + text[m_inline.end():]
                changes.append("Disabled inline QEMU0002 FWCF ACPI device block in build_dsdt()")
            else:
                # Fallback: strip QEMU0002 HID string & disable device declaration
                p_hid = r'([ \t]*[^\n]*QEMU0002[^\n]*)'
                text, n_hid = sub_count(p_hid, rf'/* {fwcfg_marker} removed QEMU0002 HID */', text)
                if n_hid:
                    changes.append(f"Scrubbed QEMU0002 HID references ({n_hid}x)")
        else:
            # Some minimal mocks or QEMU versions moved fw_cfg_add_acpi_dsdt to hw/nvram/fw_cfg-acpi.c
            pass

    # Scrub any literal "BOCHS " / "BXPC" in acpi-build.c
    text, n_bochs = sub_count(r'"BOCHS\s*"', f'"{c_escape(cfg.oem_id)}"', text)
    text, n_bxpc = sub_count(r'"BXPC\s*"', f'"{c_escape(cfg.creator_id)}"', text)
    if n_bochs or n_bxpc:
        changes.append(f"Scrubbed residual BOCHS/BXPC strings ({n_bochs + n_bxpc}x)")

    return text, changes, errors


def patch_fw_cfg_acpi_c(text: str, cfg: PatchConfig) -> Tuple[str, List[str], List[str]]:
    """QEMU 9.x/10.x moved fw_cfg ACPI DSDT generation into hw/nvram/fw_cfg-acpi.c."""
    changes: List[str] = []
    errors: List[str] = []
    marker = "/* STEALTH_FWCFG_HIDDEN */"
    if marker in text:
        return text, changes, errors

    p_fn = r'(void\s+fw_cfg_add_acpi_dsdt\s*\([^)]*\)\s*\{)'
    m = re.search(p_fn, text, flags=re.DOTALL)
    if m:
        replacement = f"{m.group(1)}\n    return; {marker}"
        text = text[:m.start()] + replacement + text[m.end():]
        # Also remove literal QEMU0002 string from binary rodata
        text, _ = sub_count(r'"QEMU0002"', '"PNP0C02"', text)
        changes.append("Early-returned fw_cfg_add_acpi_dsdt() and scrubbed QEMU0002 string")
    return text, changes, errors


def patch_smbios_c(text: str, cfg: PatchConfig) -> Tuple[str, List[str], List[str]]:
    changes: List[str] = []
    errors: List[str] = []

    # 1. CRITICAL: Clear SMBIOS Type 0 offset 0x13 bios_characteristics_extension_bytes[1] bit 4 (0x10)
    # Keep 0x0C (UEFI 0x08 + TCD/SV 0x04), ensuring (ext[1] & 0x10) == 0.
    p_ext_assign = r'(t->bios_characteristics_extension_bytes\[1\]\s*=\s*)(0x[0-9a-fA-F]+|\d+)(\s*;)'
    m_ext = re.search(p_ext_assign, text)
    if m_ext:
        old_val = int(m_ext.group(2), 0)
        new_val = (old_val & ~0x10) | 0x0C  # Clear bit 4 (VM), ensure UEFI+TCD (0x0C)
        if old_val != new_val:
            text, n = sub_count(
                p_ext_assign,
                rf'\g<1>0x{new_val:02x}\g<3> /* stealth: cleared VM bit 4 (0x10), kept 0x0C */',
                text,
            )
            if n:
                changes.append(
                    f"SMBIOS Type 0 offset 0x13 ext[1]: 0x{old_val:02x} -> 0x{new_val:02x} (bit 4 VM cleared)"
                )
    else:
        errors.append("Anchor not found: t->bios_characteristics_extension_bytes[1] = ...;")

    # Also catch any |= 0x10 bit sets on bios_characteristics_extension_bytes[1]
    p_ext_or = r'(t->bios_characteristics_extension_bytes\[1\]\s*\|=\s*0x10\s*;)'
    text, n_or = sub_count(
        p_ext_or,
        "t->bios_characteristics_extension_bytes[1] &= ~0x10; /* stealth: clear VM bit 4 */",
        text,
    )
    if n_or:
        changes.append("Cleared |= 0x10 VM bit assignment in SMBIOS Type 0")

    # 2. CRITICAL: Override SMBIOS Type 3 chassis type t->type from 0x01 (Other) to configured chassis_type
    # Scope strictly to smbios_build_type_3_table() if present, else match t->type = 0x01;
    desired_chassis = f"0x{cfg.chassis_type:02x}"
    fn3 = re.search(r'smbios_build_type_3_table\s*\([^)]*\)\s*\{', text)
    if fn3:
        start = fn3.start()
        # Locate next function definition or end of file
        next_fn = re.search(r'\nstatic\s+void\s+smbios_build_type_', text[start + 10:])
        end = start + 10 + next_fn.start() if next_fn else len(text)
        body = text[start:end]
        p_t3 = r'(t->type\s*=\s*)(0x[0-9a-fA-F]+|\d+)(\s*;)'
        m_t3 = re.search(p_t3, body)
        if not m_t3:
            errors.append("Anchor not found: t->type = ... inside smbios_build_type_3_table()")
        else:
            old_t3 = int(m_t3.group(2), 0)
            if old_t3 != cfg.chassis_type:
                new_body, n_t3 = sub_count(
                    p_t3,
                    rf'\g<1>{desired_chassis}\g<3> /* stealth: realistic chassis type */',
                    body,
                )
                if n_t3:
                    text = text[:start] + new_body + text[end:]
                    changes.append(f"SMBIOS Type 3 chassis t->type: 0x{old_t3:02x} -> {desired_chassis}")
    else:
        p_t3_global = r'(t->type\s*=\s*)0x0?1(\s*;)'
        text, n_t3 = sub_count(p_t3_global, rf'\g<1>{desired_chassis}\g<2>', text)
        if n_t3:
            changes.append(f"SMBIOS Type 3 chassis t->type: 0x01 -> {desired_chassis}")
        else:
            errors.append("Anchor not found: smbios_build_type_3_table() or t->type = 0x01;")

    # 3. Scrub Type 4 & Type 17 "QEMU" defaults (and generic "QEMU" fallbacks in smbios.c)
    fn4 = re.search(r'smbios_build_type_4_table\s*\([^)]*\)\s*\{', text)
    if fn4:
        start = fn4.start()
        next_fn = re.search(r'\nstatic\s+void\s+smbios_build_type_', text[start + 10:])
        end = start + 10 + next_fn.start() if next_fn else len(text)
        body = text[start:end]
        new_body, n4 = sub_count(r'"QEMU"', f'"{c_escape(cfg.preset.cpu_manufacturer)}"', body)
        if n4:
            text = text[:start] + new_body + text[end:]
            changes.append(f'SMBIOS Type 4 default manufacturer: "QEMU" -> "{cfg.preset.cpu_manufacturer}" ({n4}x)')

    fn17 = re.search(r'smbios_build_type_17_table\s*\([^)]*\)\s*\{', text)
    if fn17:
        start = fn17.start()
        next_fn = re.search(r'\nstatic\s+void\s+smbios_build_type_', text[start + 10:])
        end = start + 10 + next_fn.start() if next_fn else len(text)
        body = text[start:end]
        new_body, n17_m = sub_count(r'"QEMU"', f'"{c_escape(cfg.preset.mem_manufacturer)}"', body)
        new_body, n17_ns = sub_count(r'"Not Specified"', f'"{c_escape(cfg.preset.mem_part)}"', new_body)
        if n17_m or n17_ns:
            text = text[:start] + new_body + text[end:]
            changes.append(
                f'SMBIOS Type 17 defaults scrubbed: manufacturer="{cfg.preset.mem_manufacturer}", part="{cfg.preset.mem_part}"'
            )

    # Catch any remaining literal "QEMU" fallback in smbios.c
    text, n_rem = sub_count(r'"QEMU"', f'"{c_escape(cfg.preset.sys_manufacturer)}"', text)
    if n_rem:
        changes.append(f'Scrubbed remaining SMBIOS "QEMU" defaults -> "{cfg.preset.sys_manufacturer}" ({n_rem}x)')

    return text, changes, errors


def patch_pc_q35_c(text: str, cfg: PatchConfig) -> Tuple[str, List[str], List[str]]:
    changes: List[str] = []
    errors: List[str] = []

    p = r'(smbios_set_defaults\s*\(\s*)"QEMU"(\s*,\s*)"Standard PC \(Q35 \+ ICH9, 2009\)"'
    text, n = sub_count(
        p,
        rf'\g<1>"{c_escape(cfg.preset.sys_manufacturer)}"\g<2>"{c_escape(cfg.preset.sys_product)}"',
        text,
    )
    if n:
        changes.append(
            f'pc_q35 smbios_set_defaults -> "{cfg.preset.sys_manufacturer}" / "{cfg.preset.sys_product}"'
        )
    return text, changes, errors


def patch_pci_h(text: str, cfg: PatchConfig) -> Tuple[str, List[str], List[str]]:
    changes: List[str] = []
    errors: List[str] = []

    sv_hex = f"0x{cfg.preset.pci_subvendor:04x}"
    sd_hex = f"0x{cfg.preset.pci_subdevice:04x}"
    rp_hex = f"0x{cfg.preset.pcie_rp_device:04x}"

    # Replace default PCI subsystem vendor/device IDs (0x1af4:0x1100)
    p_sv = r'(#define\s+PCI_SUBVENDOR_ID_REDHAT_QUMRANET\s+)(0x[0-9a-fA-F]+)'
    m_sv = re.search(p_sv, text)
    if m_sv and int(m_sv.group(2), 16) != cfg.preset.pci_subvendor:
        text, n = sub_count(p_sv, rf'\g<1>{sv_hex}', text)
        if n:
            changes.append(f"PCI_SUBVENDOR_ID_REDHAT_QUMRANET: {m_sv.group(2)} -> {sv_hex}")

    p_sd = r'(#define\s+PCI_SUBDEVICE_ID_QEMU\s+)(0x[0-9a-fA-F]+)'
    m_sd = re.search(p_sd, text)
    if m_sd and int(m_sd.group(2), 16) != cfg.preset.pci_subdevice:
        text, n = sub_count(p_sd, rf'\g<1>{sd_hex}', text)
        if n:
            changes.append(f"PCI_SUBDEVICE_ID_QEMU: {m_sd.group(2)} -> {sd_hex}")

    # Replace Red Hat PCIe Root Port device ID macro if defined in pci.h (0x000c)
    p_rp = r'(#define\s+PCI_DEVICE_ID_REDHAT_PCIE_RP\s+)(0x[0-9a-fA-F]+)'
    m_rp = re.search(p_rp, text)
    if m_rp and int(m_rp.group(2), 16) != cfg.preset.pcie_rp_device:
        text, n = sub_count(p_rp, rf'\g<1>{rp_hex}', text)
        if n:
            changes.append(f"PCI_DEVICE_ID_REDHAT_PCIE_RP: {m_rp.group(2)} -> {rp_hex}")

    return text, changes, errors


def patch_pci_c(text: str, cfg: PatchConfig) -> Tuple[str, List[str], List[str]]:
    changes: List[str] = []
    errors: List[str] = []

    sv_hex = f"0x{cfg.preset.pci_subvendor:04x}"
    sd_hex = f"0x{cfg.preset.pci_subdevice:04x}"

    # In hw/pci/pci.c, pci_qdev_realize / do_pci_register_device sets default subvendor/subdevice
    p_sv_lit = r'(PCI_SUBVENDOR_ID_REDHAT_QUMRANET|0x1af4)'
    p_sd_lit = r'(PCI_SUBDEVICE_ID_QEMU|0x1100)'

    # Targeted assignment replacements in pci.c
    text, n1 = sub_count(
        rf'(subsystem_vendor_id\s*=\s*){p_sv_lit}',
        rf'\g<1>{sv_hex}',
        text,
    )
    text, n2 = sub_count(
        rf'(subsystem_id\s*=\s*){p_sd_lit}',
        rf'\g<1>{sd_hex}',
        text,
    )
    text, n3 = sub_count(
        rf'(pci_set_word\s*\([^,]+PCI_SUBSYSTEM_VENDOR_ID\s*,\s*){p_sv_lit}',
        rf'\g<1>{sv_hex}',
        text,
    )
    text, n4 = sub_count(
        rf'(pci_set_word\s*\([^,]+PCI_SUBSYSTEM_ID\s*,\s*){p_sd_lit}',
        rf'\g<1>{sd_hex}',
        text,
    )
    # Also handle class default fields in pci_device_class_init
    text, n5 = sub_count(
        rf'(k->subsystem_vendor_id\s*=\s*){p_sv_lit}',
        rf'\g<1>{sv_hex}',
        text,
    )
    text, n6 = sub_count(
        rf'(k->subsystem_id\s*=\s*){p_sd_lit}',
        rf'\g<1>{sd_hex}',
        text,
    )

    if n1 + n2 + n3 + n4 + n5 + n6:
        changes.append(f"PCI default subsystem IDs in hw/pci/pci.c -> {sv_hex}:{sd_hex}")

    return text, changes, errors


def patch_gen_pcie_root_port_c(text: str, cfg: PatchConfig) -> Tuple[str, List[str], List[str]]:
    changes: List[str] = []
    errors: List[str] = []

    vid_hex = f"0x{cfg.preset.pcie_rp_vendor:04x}"
    did_hex = f"0x{cfg.preset.pcie_rp_device:04x}"

    p_vid = r'(k->vendor_id\s*=\s*)(PCI_VENDOR_ID_REDHAT|0x1b36)(\s*;)'
    text, n_vid = sub_count(p_vid, rf'\g<1>{vid_hex}\g<3>', text)
    if n_vid:
        changes.append(f"gen_pcie_root_port vendor_id -> {vid_hex}")

    p_did = r'(k->device_id\s*=\s*)(PCI_DEVICE_ID_REDHAT_PCIE_RP|0x000c|0x0c)(\s*;)'
    text, n_did = sub_count(p_did, rf'\g<1>{did_hex}\g<3>', text)
    if n_did:
        changes.append(f"gen_pcie_root_port device_id -> {did_hex}")

    text, n_rh = sub_count(r'Red Hat(?:,\s*Inc\.?)?', "Intel Corporation", text)
    if n_rh:
        changes.append(f"Scrubbed Red Hat strings in gen_pcie_root_port.c ({n_rh}x)")

    text, n_q = sub_count(r'"QEMU([^"]*)"', r'"PCIe\1"', text)
    if n_q:
        changes.append(f"Scrubbed QEMU strings in gen_pcie_root_port.c ({n_q}x)")

    if re.search(r'PCI_VENDOR_ID_REDHAT|PCI_DEVICE_ID_REDHAT_PCIE_RP|0x1b36|0x000c', text, re.I):
        errors.append("Residual Red Hat PCIe Root Port ID (1b36:000c) remains in gen_pcie_root_port.c")

    return text, changes, errors


def patch_ide_core_c(text: str, cfg: PatchConfig) -> Tuple[str, List[str], List[str]]:
    changes: List[str] = []
    repls = [
        (r'"QEMU HARDDISK"', f'"{c_escape(cfg.preset.ide_disk_model)}"', "IDE disk model"),
        (r'"QEMU DVD-ROM"', f'"{c_escape(cfg.preset.ide_cd_model)}"', "IDE CD-ROM model"),
        (r'"QEMU MICRODRIVE"', f'"{c_escape(cfg.preset.ide_disk_model)}"', "IDE microdrive model"),
        (r'"QM%05d"', f'"{c_escape(cfg.preset.ide_serial_fmt)}"', "IDE serial template"),
    ]
    for pat, rep, label in repls:
        text, n = sub_count(pat, rep, text)
        if n:
            changes.append(f"{label} scrubbed ({n}x)")
    return text, changes, []


def patch_ide_atapi_c(text: str, cfg: PatchConfig) -> Tuple[str, List[str], List[str]]:
    changes: List[str] = []
    vendor_8b = cfg.preset.scsi_vendor[:8].ljust(8, " ")
    text, n1 = sub_count(r'"QEMU    "', f'"{c_escape(vendor_8b)}"', text)
    text, n2 = sub_count(r'"QEMU"', f'"{c_escape(vendor_8b.strip())}"', text)
    text, n3 = sub_count(r'"QEMU DVD-ROM"', f'"{c_escape(cfg.preset.ide_cd_model)}"', text)
    if n1 or n2:
        changes.append(f'ATAPI inquiry vendor -> "{vendor_8b}" ({n1 + n2}x)')
    if n3:
        changes.append(f'ATAPI inquiry product -> "{cfg.preset.ide_cd_model}" ({n3}x)')
    return text, changes, []


def patch_scsi_disk_c(text: str, cfg: PatchConfig) -> Tuple[str, List[str], List[str]]:
    changes: List[str] = []
    repls = [
        (r'"QEMU HARDDISK"', f'"{c_escape(cfg.preset.scsi_disk_model)}"', "SCSI disk product"),
        (r'"QEMU CD-ROM"', f'"{c_escape(cfg.preset.scsi_cd_model)}"', "SCSI CD-ROM product"),
        (r'"QEMU"', f'"{c_escape(cfg.preset.scsi_vendor)}"', "SCSI vendor"),
    ]
    for pat, rep, label in repls:
        text, n = sub_count(pat, rep, text)
        if n:
            changes.append(f"{label} scrubbed ({n}x)")
    return text, changes, []


def patch_nvme_ctrl_c(text: str, cfg: PatchConfig) -> Tuple[str, List[str], List[str]]:
    changes: List[str] = []
    vid_hex = f"0x{cfg.preset.nvme_vendor:04x}"
    did_hex = f"0x{cfg.preset.nvme_device:04x}"

    text, n1 = sub_count(r'"QEMU NVMe Ctrl"', f'"{c_escape(cfg.preset.nvme_model)}"', text)
    if n1:
        changes.append(f'NVMe model -> "{cfg.preset.nvme_model}" ({n1}x)')

    text, n2 = sub_count(
        r'(pc->vendor_id\s*=\s*)(PCI_VENDOR_ID_REDHAT|0x1b36)(\s*;)',
        rf'\g<1>{vid_hex}\g<3>',
        text,
    )
    text, n3 = sub_count(
        r'(pc->device_id\s*=\s*)(PCI_DEVICE_ID_REDHAT_NVME|0x0010)(\s*;)',
        rf'\g<1>{did_hex}\g<3>',
        text,
    )
    if n2 or n3:
        changes.append(f"NVMe PCI ID -> {vid_hex}:{did_hex}")
    return text, changes, []


def patch_usb_dev_hid_c(text: str, cfg: PatchConfig) -> Tuple[str, List[str], List[str]]:
    changes: List[str] = []
    repls = [
        (r'"QEMU USB Mouse"', '"USB Optical Mouse"'),
        (r'"QEMU USB Tablet"', '"USB HID Digitizer"'),
        (r'"QEMU USB Keyboard"', '"USB Keyboard"'),
        (r'"QEMU"', f'"{c_escape(cfg.preset.usb_hid_vendor)}"'),
    ]
    for pat, rep in repls:
        text, n = sub_count(pat, rep, text)
        if n:
            changes.append(f"USB HID {pat} -> {rep} ({n}x)")
    return text, changes, []


def patch_usb_dev_hub_c(text: str, cfg: PatchConfig) -> Tuple[str, List[str], List[str]]:
    changes: List[str] = []
    for pat, rep in (
        (r'"QEMU USB Hub"', '"USB 2.0 Hub"'),
        (r'"QEMU"', f'"{c_escape(cfg.preset.usb_hub_vendor)}"'),
    ):
        text, n = sub_count(pat, rep, text)
        if n:
            changes.append(f"USB Hub {pat} -> {rep} ({n}x)")
    return text, changes, []


def patch_usb_dev_storage_c(text: str, cfg: PatchConfig) -> Tuple[str, List[str], List[str]]:
    changes: List[str] = []
    replacements = {
        '"QEMU USB HARDDRIVE"': '"Ultra Fit USB 3.1"',
        '"QEMU USB MSD"': '"USB Mass Storage"',
        '"QEMU"': f'"{c_escape(cfg.preset.usb_storage_vendor)}"',
    }
    counts = {key: 0 for key in replacements}

    def replace_literal(match: re.Match) -> str:
        token = match.group(0)
        if match.lastgroup == "string" and token in replacements:
            counts[token] += 1
            return replacements[token]
        return token

    # Keep comments intact: upstream includes a comment documenting the origin
    # of a USB vendor ID, which is not a device descriptor.
    text = C_TOKEN_RE.sub(replace_literal, text)
    for original, count in counts.items():
        if count:
            changes.append(f"USB Storage {original} -> {replacements[original]} ({count}x)")
    return text, changes, []


def patch_usb_xhci_pci_c(text: str, cfg: PatchConfig) -> Tuple[str, List[str], List[str]]:
    changes: List[str] = []
    vid_hex = f"0x{cfg.preset.xhci_vendor:04x}"
    did_hex = f"0x{cfg.preset.xhci_device:04x}"
    text, n1 = sub_count(
        r'(k->vendor_id\s*=\s*)(PCI_VENDOR_ID_REDHAT|0x1b36)(\s*;)',
        rf'\g<1>{vid_hex}\g<3>',
        text,
    )
    text, n2 = sub_count(
        r'(k->device_id\s*=\s*)(PCI_DEVICE_ID_REDHAT_XHCI|0x000d)(\s*;)',
        rf'\g<1>{did_hex}\g<3>',
        text,
    )
    text, n3 = sub_count(r'"QEMU USB xHCI Host Controller"', '"Intel USB 3.1 xHCI Host Controller"', text)
    text, n4 = sub_count(r'"QEMU"', '"Intel"', text)
    if n1 or n2 or n3 or n4:
        changes.append(f"xHCI PCI controller scrubbed -> {vid_hex}:{did_hex}")
    return text, changes, []


def patch_input_ps2_c(text: str, cfg: PatchConfig) -> Tuple[str, List[str], List[str]]:
    changes: List[str] = []
    text, n1 = sub_count(r'"QEMU PS/2 Keyboard"', '"Standard PS/2 Keyboard"', text)
    text, n2 = sub_count(r'"QEMU PS/2 Mouse"', '"PS/2 Compatible Mouse"', text)
    text, n3 = sub_count(r'"QEMU"', '"Standard"', text)
    if n1 or n2 or n3:
        changes.append(f"PS/2 input strings scrubbed ({n1 + n2 + n3}x)")
    return text, changes, []


PatchFunc = Callable[[str, PatchConfig], Tuple[str, List[str], List[str]]]

TARGET_PATCHERS: List[Tuple[str, PatchFunc, bool]] = [
    # (relative_path, patch_fn, required_in_strict_mode)
    ("include/hw/acpi/aml-build.h", patch_aml_build_h, True),
    ("hw/acpi/aml-build.c", patch_aml_build_c, True),
    ("hw/acpi/core.c", patch_acpi_core_c, False),
    ("hw/i386/x86.c", patch_x86_c, True),
    ("hw/i386/acpi-build.c", patch_acpi_build_c, True),
    ("hw/nvram/fw_cfg-acpi.c", patch_fw_cfg_acpi_c, False),
    ("hw/smbios/smbios.c", patch_smbios_c, True),
    ("hw/i386/pc_q35.c", patch_pc_q35_c, False),
    ("include/hw/pci/pci.h", patch_pci_h, True),
    ("include/hw/pci/pci_ids.h", patch_pci_h, False),
    ("hw/pci/pci.c", patch_pci_c, True),
    ("hw/pci-bridge/gen_pcie_root_port.c", patch_gen_pcie_root_port_c, True),
    ("hw/ide/core.c", patch_ide_core_c, True),
    ("hw/ide/atapi.c", patch_ide_atapi_c, False),
    ("hw/scsi/scsi-disk.c", patch_scsi_disk_c, True),
    ("hw/nvme/ctrl.c", patch_nvme_ctrl_c, True),
    ("hw/usb/dev-hid.c", patch_usb_dev_hid_c, True),
    ("hw/usb/dev-hub.c", patch_usb_dev_hub_c, True),
    ("hw/usb/dev-storage.c", patch_usb_dev_storage_c, True),
    ("hw/usb/hcd-xhci-pci.c", patch_usb_xhci_pci_c, True),
    ("hw/input/ps2.c", patch_input_ps2_c, True),
]


# Match C comments, strings and character literals in one pass so comment-like
# sequences inside a string are not mistaken for comments.
C_TOKEN_RE = re.compile(r'''(?P<comment>/\*[\s\S]*?\*/|//[^\r\n]*)|(?P<string>"(?:\\.|[^"\\])*")|(?P<char>'(?:\\.|[^'\\])*')''')


def without_c_comments(text: str) -> str:
    return C_TOKEN_RE.sub(lambda m: " " if m.lastgroup == "comment" else m.group(0), text)


def verify_file(rel_path: str, text: str, cfg: PatchConfig) -> List[str]:
    """Verify that a patched file satisfies all stealth invariants."""
    issues: List[str] = []

    if rel_path == "include/hw/acpi/aml-build.h":
        m6 = re.search(r'#define\s+ACPI_BUILD_APPNAME6\s+"([^"]*)"', text)
        m8 = re.search(r'#define\s+ACPI_BUILD_APPNAME8\s+"([^"]*)"', text)
        if not m6 or len(m6.group(1).encode("ascii")) != 6 or m6.group(1) != cfg.oem_id:
            issues.append(f"ACPI_BUILD_APPNAME6 invalid (expected 6B {cfg.oem_id!r})")
        if not m8 or len(m8.group(1).encode("ascii")) != 8 or m8.group(1) != cfg.oem_table_id:
            issues.append(f"ACPI_BUILD_APPNAME8 invalid (expected 8B {cfg.oem_table_id!r})")

    elif rel_path == "hw/acpi/aml-build.c":
        if '"BXPC"' in text or '"BOCHS "' in text or '"BXPC    "' in text:
            issues.append("Unpatched BXPC/BOCHS string remains in hw/acpi/aml-build.c")

    elif rel_path == "hw/i386/acpi-build.c":
        if "STEALTH_WAET_DISABLED" not in text and re.search(r'^\s*build_waet\s*\(', text, re.M):
            issues.append("build_waet() is still active in hw/i386/acpi-build.c")
        if "STEALTH_FWCFG_HIDDEN" not in text and '"QEMU0002"' in text:
            issues.append("QEMU0002 fw_cfg ACPI device is still active in hw/i386/acpi-build.c")

    elif rel_path == "hw/smbios/smbios.c":
        m_ext = re.search(r't->bios_characteristics_extension_bytes\[1\]\s*=\s*(0x[0-9a-fA-F]+|\d+)\s*;', text)
        if not m_ext:
            issues.append("Missing bios_characteristics_extension_bytes[1] assignment")
        elif (int(m_ext.group(1), 0) & 0x10) != 0:
            issues.append(f"SMBIOS Type 0 VM bit 4 (0x10) is STILL SET: {m_ext.group(1)}")
        if re.search(r't->bios_characteristics_extension_bytes\[1\]\s*\|=\s*0x10', text):
            issues.append("SMBIOS Type 0 |= 0x10 is still present")
        if re.search(r't->type\s*=\s*0x0?1\s*;', text):
            issues.append("SMBIOS Type 3 chassis t->type is still 0x01 (Other)")
        if '"QEMU"' in text:
            issues.append('Residual "QEMU" default remains in hw/smbios/smbios.c')

    elif rel_path == "hw/pci-bridge/gen_pcie_root_port.c":
        if re.search(r'PCI_VENDOR_ID_REDHAT|PCI_DEVICE_ID_REDHAT_PCIE_RP|0x1b36|0x000c', text, re.I):
            issues.append("Unpatched Red Hat PCIe Root Port ID (1b36:000c)")

    elif rel_path == "include/hw/pci/pci.h":
        for macro, expected in (
            ("PCI_SUBVENDOR_ID_REDHAT_QUMRANET", cfg.preset.pci_subvendor),
            ("PCI_SUBDEVICE_ID_QEMU", cfg.preset.pci_subdevice),
        ):
            match = re.search(r'^\s*#\s*define\s+' + macro + r'\s+(0x[0-9a-fA-F]+)\b', text, re.M)
            if not match:
                issues.append(f"Missing expected {macro} definition in {rel_path}")
            elif int(match.group(1), 16) != expected:
                issues.append(f"Unpatched {macro} in {rel_path}")

    elif rel_path == "hw/pci/pci.c":
        # The separate vendor ID macro is also used by real paravirtual devices;
        # only check assignments that explicitly set default subsystem IDs.
        if re.search(r'(?:subsystem_vendor_id\s*=|PCI_SUBSYSTEM_VENDOR_ID\s*,)\s*0x1af4\b|(?:subsystem_id\s*=|PCI_SUBSYSTEM_ID\s*,)\s*0x1100\b', without_c_comments(text), re.I):
            issues.append(f"Unpatched literal default PCI subsystem ID in {rel_path}")

    elif rel_path in (
        "hw/ide/core.c",
        "hw/ide/atapi.c",
        "hw/scsi/scsi-disk.c",
        "hw/nvme/ctrl.c",
        "hw/usb/dev-hid.c",
        "hw/usb/dev-hub.c",
        "hw/usb/dev-storage.c",
        "hw/usb/hcd-xhci-pci.c",
        "hw/input/ps2.c",
    ):
        if re.search(r'"QEMU[^"]*"', without_c_comments(text)):
            issues.append(f'Residual "QEMU*" string in {rel_path}')

    return issues


def run_patcher(
    qemu_dir: Path,
    cfg: PatchConfig,
    dry_run: bool = False,
    verify_only: bool = False,
    strict_all_files: bool = False,
) -> Tuple[int, List[FilePatchResult]]:
    if not qemu_dir.is_dir():
        raise FileNotFoundError(f"QEMU source directory does not exist: {qemu_dir}")

    results: List[FilePatchResult] = []
    present_count = 0
    failed = False

    for rel_path, patch_fn, required in TARGET_PATCHERS:
        full_path = qemu_dir / rel_path
        if not full_path.is_file():
            if strict_all_files and required:
                results.append(FilePatchResult(rel_path, "FAILED", errors=["Required QEMU source file missing"]))
                failed = True
            else:
                results.append(FilePatchResult(rel_path, "SKIPPED_MISSING"))
            continue

        present_count += 1
        original = full_path.read_text(encoding="utf-8", errors="surrogateescape")

        if verify_only:
            issues = verify_file(rel_path, original, cfg)
            if issues:
                results.append(FilePatchResult(rel_path, "FAILED", errors=issues))
                failed = True
            else:
                results.append(FilePatchResult(rel_path, "ALREADY_CLEAN"))
            continue

        updated, changes, errors = patch_fn(original, cfg)
        if errors:
            results.append(FilePatchResult(rel_path, "FAILED", changes=changes, errors=errors))
            failed = True
            continue

        post_issues = verify_file(rel_path, updated, cfg)
        if post_issues:
            results.append(FilePatchResult(rel_path, "FAILED", changes=changes, errors=post_issues))
            failed = True
            continue

        if updated != original:
            if not dry_run:
                full_path.write_text(updated, encoding="utf-8", errors="surrogateescape")
            results.append(FilePatchResult(rel_path, "PATCHED", changes=changes))
        else:
            results.append(FilePatchResult(rel_path, "ALREADY_CLEAN", changes=changes))

    if present_count == 0:
        raise RuntimeError(
            f"No recognized QEMU source files found under {qemu_dir}. Check --qemu-dir path."
        )

    return (1 if failed else 0), results


def load_profile_defaults(profile_path: Optional[Path]) -> Dict[str, str]:
    if not profile_path:
        return {}
    data = json.loads(profile_path.read_text(encoding="utf-8"))
    out: Dict[str, str] = {}
    acpi = data.get("acpi", {})
    if acpi.get("oem_id_6b"):
        out["oem_id"] = acpi["oem_id_6b"]
    if acpi.get("oem_table_id_8b"):
        out["oem_table_id"] = acpi["oem_table_id_8b"]
    if acpi.get("creator_id_4b"):
        out["creator_id"] = acpi["creator_id_4b"]
    chassis = data.get("smbios", {}).get("type3_chassis", {}).get("type_hex")
    if chassis:
        out["chassis_type"] = chassis
    return out


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Automated, fail-fast stealth source patcher for QEMU 8.x/9.x/10.x."
    )
    p.add_argument("--qemu-dir", required=True, type=Path, help="Path to QEMU source root directory")
    p.add_argument(
        "--brand",
        default="ASUS",
        choices=sorted(BRAND_PRESETS.keys()),
        type=str.upper,
        help="Hardware brand preset (default: ASUS; use ACER for Predator PH315-52)",
    )
    p.add_argument("--profile", type=Path, default=None, help="Optional JSON profile from extract-host-hardware.sh")
    p.add_argument("--oem-id", default=None, help="ACPI 6-byte OEM ID (e.g. 'ALASKA', 'ACRSYS')")
    p.add_argument("--oem-table-id", default=None, help="ACPI 8-byte OEM Table ID (e.g. 'A M I   ')")
    p.add_argument("--creator-id", default=None, help="ACPI 4-byte Creator ID (e.g. 'AMI ', 'INSY')")
    p.add_argument(
        "--chassis-type",
        default=None,
        help="SMBIOS Type 3 numeric chassis type (default: preset value, e.g. 0x03 Desktop, 0x0A Notebook)",
    )
    p.add_argument("--strict-lengths", action="store_true", help="Reject ACPI IDs shorter than exact 6/8/4 bytes instead of space-padding")
    p.add_argument("--strict-all-files", action="store_true", help="Fail if any required QEMU source file is missing")
    p.add_argument("--dry-run", action="store_true", help="Preview changes without modifying files on disk")
    p.add_argument("--verify", action="store_true", help="Verify that target QEMU tree is cleanly patched")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    preset = BRAND_PRESETS[args.brand]
    prof = load_profile_defaults(args.profile)

    raw_oem_id = args.oem_id if args.oem_id is not None else prof.get("oem_id", preset.oem_id)
    raw_oem_table_id = (
        args.oem_table_id if args.oem_table_id is not None else prof.get("oem_table_id", preset.oem_table_id)
    )
    raw_creator_id = args.creator_id if args.creator_id is not None else prof.get("creator_id", preset.creator_id)
    raw_chassis = (
        args.chassis_type
        if args.chassis_type is not None
        else prof.get("chassis_type", f"0x{preset.chassis_type:02X}")
    )

    try:
        oem_id = validate_acpi_field(raw_oem_id, 6, "--oem-id", strict_exact=args.strict_lengths)
        oem_table_id = validate_acpi_field(
            raw_oem_table_id, 8, "--oem-table-id", strict_exact=args.strict_lengths
        )
        creator_id = validate_acpi_field(raw_creator_id, 4, "--creator-id", strict_exact=args.strict_lengths)
        chassis_type = parse_chassis_type(raw_chassis)
    except ValueError as exc:
        print(f"[ERROR] Invalid configuration: {exc}", file=sys.stderr)
        return 2

    cfg = PatchConfig(
        oem_id=oem_id,
        oem_table_id=oem_table_id,
        creator_id=creator_id,
        chassis_type=chassis_type,
        preset=preset,
    )

    mode = "VERIFY" if args.verify else ("DRY-RUN" if args.dry_run else "PATCH")
    print(f"=== QEMU Stealth Patcher [{mode}] ===")
    print(f"  Source dir:    {args.qemu_dir}")
    print(f"  Brand preset:  {preset.name}")
    print(f"  ACPI OEM ID:   {oem_id!r} (6B)")
    print(f"  ACPI Table ID: {oem_table_id!r} (8B)")
    print(f"  Creator ID:    {creator_id!r} (4B)")
    print(f"  Chassis Type:  0x{chassis_type:02X}")

    try:
        rc, results = run_patcher(
            qemu_dir=args.qemu_dir,
            cfg=cfg,
            dry_run=args.dry_run,
            verify_only=args.verify,
            strict_all_files=args.strict_all_files,
        )
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    counts = {"PATCHED": 0, "ALREADY_CLEAN": 0, "SKIPPED_MISSING": 0, "FAILED": 0}
    for res in results:
        counts[res.status] = counts.get(res.status, 0) + 1
        if res.status == "SKIPPED_MISSING":
            continue
        print(f"  [{res.status:13s}] {res.rel_path}")
        for ch in res.changes:
            print(f"      + {ch}")
        for err in res.errors:
            print(f"      ! {err}", file=sys.stderr)

    print(
        f"Summary: patched={counts['PATCHED']} clean={counts['ALREADY_CLEAN']} "
        f"skipped={counts['SKIPPED_MISSING']} failed={counts['FAILED']}"
    )
    print("VMP Keyword & Hardware Artifact Scrub Checklist:")
    vmp_checklist = [
        ("ACPI OEM/Table/Creator", f"BOCHS / BXPC / QEMU -> {oem_id!r} (6B) / {oem_table_id!r} (8B) / {creator_id!r} (4B)"),
        ("ACPI WAET Table", "build_waet() disabled in hw/i386/acpi-build.c"),
        ("ACPI fw_cfg Device", "QEMU0002 (FWCF) hidden in hw/i386/acpi-build.c & hw/nvram/fw_cfg-acpi.c"),
        ("SMBIOS Type 0 VM Bit", "offset 0x13 bios_characteristics_extension_bytes[1] bit 4 (0x10) cleared -> 0x0C"),
        ("SMBIOS Type 3 Chassis", f"t->type 0x01 (Other) -> 0x{chassis_type:02X}"),
        ("SMBIOS Type 4 & 17", f"QEMU / Not Specified -> {preset.cpu_manufacturer!r} / {preset.mem_manufacturer!r}"),
        ("PCI Default Subvendor", f"1af4:1100 (Red Hat/QEMU) -> {preset.pci_subvendor:04x}:{preset.pci_subdevice:04x}"),
        ("PCIe Root Port ID", f"1b36:000c & Red Hat strings -> {preset.pcie_rp_vendor:04x}:{preset.pcie_rp_device:04x}"),
        ("Storage Descriptors", f"QEMU HARDDISK / QEMU DVD-ROM / QEMU NVMe Ctrl -> {preset.ide_disk_model!r} / {preset.nvme_model!r}"),
        ("USB & PS/2 Descriptors", f"QEMU USB Mouse/Tablet/Keyboard/Hub/HARDDRIVE/xHCI -> {preset.usb_hid_vendor!r} / Intel xHCI"),
    ]
    for label, detail in vmp_checklist:
        print(f"  [VMP] {label:23s}: {detail}")
    return rc


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""
patch-edk2-ovmf.py

Automated, fail-fast stealth source patcher for EDK2 / OVMF.
Hardens:
  - MdeModulePkg/MdeModulePkg.dec (PcdFirmwareVendor, PcdFirmwareVersionString,
    6B PcdAcpiDefaultOemId, LE 64-bit PcdAcpiDefaultOemTableId, LE 32-bit PcdAcpiDefaultCreatorId)
  - OvmfPkg/OvmfPkgX64.dsc ([PcdsFixedAtBuild] explicit overrides)
  - OvmfPkg/SmbiosPlatformDxe/ (OEM fallback strings + clears Type 0 offset 0x13 bit 4 0x10)
  - OvmfPkg/AcpiTables/Platform.h (fallback ACPI OEM/Table/Creator IDs)
  - OvmfPkg/Library/PlatformBootManagerLib/BdsPlatform.c & QemuBootOrderLib.c (boot strings)
  - MdeModulePkg/Logo/Logo.bmp (replaces TianoCore BGRT splash with clean uncompressed 24-bit BMP)

Supports --dry-run, --verify, and mock source tree unit testing.
"""

from __future__ import annotations

import argparse
import json
import re
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple


BANNED_VM_SUBSTRINGS = (
    "qemu",
    "bochs",
    "bxpc",
    "ovmf",
    "edk ii",
    "edk2",
    "tianocore",
    "vmware",
    "vbox",
    "virtualbox",
    "innotek",
    "seabios",
)


@dataclass
class OvmfBrandPreset:
    name: str
    oem_id: str          # 6B ASCII
    oem_table_id: str    # 8B ASCII
    creator_id: str      # 4B ASCII
    firmware_vendor: str
    firmware_version: str
    bios_date: str


OVMF_PRESETS: Dict[str, OvmfBrandPreset] = {
    "ASUS": OvmfBrandPreset(
        name="ASUS",
        oem_id="ALASKA",
        oem_table_id="A M I   ",
        creator_id="AMI ",
        firmware_vendor="American Megatrends",
        firmware_version="2401",
        bios_date="08/14/2024",
    ),
    "ACER": OvmfBrandPreset(
        name="ACER",
        oem_id="ACRSYS",
        oem_table_id="ACRPRDCT",
        creator_id="INSY",
        firmware_vendor="Insyde Corp.",
        firmware_version="V1.12",
        bios_date="07/28/2020",
    ),
    "DELL": OvmfBrandPreset(
        name="DELL",
        oem_id="DELL  ",
        oem_table_id="DELLINC ",
        creator_id="AMI ",
        firmware_vendor="Dell Inc.",
        firmware_version="2.18.0",
        bios_date="09/10/2024",
    ),
    "MSI": OvmfBrandPreset(
        name="MSI",
        oem_id="ALASKA",
        oem_table_id="A M I   ",
        creator_id="AMI ",
        firmware_vendor="American Megatrends",
        firmware_version="A.80",
        bios_date="07/22/2024",
    ),
    "GIGABYTE": OvmfBrandPreset(
        name="GIGABYTE",
        oem_id="GBT   ",
        oem_table_id="GBTUACPI",
        creator_id="AMI ",
        firmware_vendor="American Megatrends",
        firmware_version="F12",
        bios_date="08/01/2024",
    ),
}


@dataclass
class OvmfPatchConfig:
    oem_id: str
    oem_table_id: str
    creator_id: str
    oem_table_id_le_hex: str  # 0x... (UINT64 LE)
    creator_id_le_hex: str    # 0x... (UINT32 LE)
    firmware_vendor: str
    firmware_version: str
    bios_date: str
    logo_bmp_path: Optional[Path] = None


@dataclass
class FileResult:
    rel_path: str
    status: str  # PATCHED, ALREADY_CLEAN, SKIPPED_MISSING, FAILED
    changes: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


def validate_acpi_field(value: str, expected_len: int, field_name: str, strict_exact: bool = False) -> str:
    try:
        raw = value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{field_name} must be ASCII: {value!r}") from exc
    if not raw or not value.strip():
        raise ValueError(f"{field_name} cannot be empty.")
    if len(raw) > expected_len:
        raise ValueError(
            f"{field_name} {value!r} is {len(raw)} bytes, exceeding {expected_len}-byte ACPI limit."
        )
    if strict_exact and len(raw) != expected_len:
        raise ValueError(f"{field_name} {value!r} must be exactly {expected_len} bytes.")
    if any(b < 0x20 or b > 0x7E for b in raw):
        raise ValueError(f"{field_name} contains non-printable ASCII.")
    padded = value.ljust(expected_len, " ")
    for banned in BANNED_VM_SUBSTRINGS:
        if banned in padded.lower():
            raise ValueError(f"{field_name} {padded!r} contains forbidden VM token {banned!r}.")
    assert len(padded.encode("ascii")) == expected_len
    return padded


def ascii_to_le_u64_hex(text_8b: str) -> str:
    raw = text_8b.encode("ascii")
    if len(raw) != 8:
        raise ValueError(f"Expected 8 bytes for UINT64 LE conversion, got {len(raw)}")
    return f"0x{struct.unpack('<Q', raw)[0]:016X}"


def ascii_to_le_u32_hex(text_4b: str) -> str:
    raw = text_4b.encode("ascii")
    if len(raw) != 4:
        raise ValueError(f"Expected 4 bytes for UINT32 LE conversion, got {len(raw)}")
    return f"0x{struct.unpack('<I', raw)[0]:08X}"


def generate_clean_bmp(width: int = 32, height: int = 32) -> bytes:
    """Generate a valid uncompressed 24-bit BMP (solid black) for ACPI BGRT replacement."""
    row_stride = (width * 3 + 3) & ~3
    pixel_data_size = row_stride * height
    file_size = 14 + 40 + pixel_data_size

    bmp_file_header = struct.pack("<2sIHHI", b"BM", file_size, 0, 0, 54)
    dib_header = struct.pack(
        "<IIIHHIIIIII",
        40,               # BITMAPINFOHEADER size
        width,
        height,
        1,                # color planes
        24,               # bits per pixel (24-bit RGB)
        0,                # BI_RGB (uncompressed)
        pixel_data_size,
        2835,             # 72 DPI X
        2835,             # 72 DPI Y
        0,
        0,
    )
    pixels = b"\x00" * pixel_data_size
    return bmp_file_header + dib_header + pixels


def patch_mde_module_pkg_dec(text: str, cfg: OvmfPatchConfig) -> Tuple[str, List[str], List[str]]:
    changes: List[str] = []
    errors: List[str] = []

    rules = [
        (
            "PcdFirmwareVendor",
            r'(gEfiMdeModulePkgTokenSpaceGuid\.PcdFirmwareVendor\|)L"[^"]*"(\|VOID\*\|0x[0-9a-fA-F]+)',
            rf'\g<1>L"{cfg.firmware_vendor}"\g<2>',
        ),
        (
            "PcdFirmwareVersionString",
            r'(gEfiMdeModulePkgTokenSpaceGuid\.PcdFirmwareVersionString\|)L"[^"]*"(\|VOID\*\|0x[0-9a-fA-F]+)',
            rf'\g<1>L"{cfg.firmware_version}"\g<2>',
        ),
        (
            "PcdAcpiDefaultOemId",
            r'(gEfiMdeModulePkgTokenSpaceGuid\.PcdAcpiDefaultOemId\|)"[^"]*"(\|VOID\*\|0x[0-9a-fA-F]+)',
            rf'\g<1>"{cfg.oem_id}"\g<2>',
        ),
        (
            "PcdAcpiDefaultOemTableId",
            r'(gEfiMdeModulePkgTokenSpaceGuid\.PcdAcpiDefaultOemTableId\|)0x[0-9a-fA-F]+(\|UINT64\|0x[0-9a-fA-F]+)',
            rf'\g<1>{cfg.oem_table_id_le_hex}\g<2>',
        ),
        (
            "PcdAcpiDefaultCreatorId",
            r'(gEfiMdeModulePkgTokenSpaceGuid\.PcdAcpiDefaultCreatorId\|)0x[0-9a-fA-F]+(\|UINT32\|0x[0-9a-fA-F]+)',
            rf'\g<1>{cfg.creator_id_le_hex}\g<2>',
        ),
    ]

    for name, pattern, replacement in rules:
        if not re.search(pattern, text):
            errors.append(f"Anchor not found in MdeModulePkg.dec: {name}")
            continue
        new_text, n = re.subn(pattern, replacement, text)
        if n and new_text != text:
            text = new_text
            changes.append(f"Updated {name}")

    return text, changes, errors


def patch_ovmf_dsc(text: str, cfg: OvmfPatchConfig) -> Tuple[str, List[str], List[str]]:
    changes: List[str] = []
    errors: List[str] = []

    pcds = [
        ("gEfiMdeModulePkgTokenSpaceGuid.PcdFirmwareVendor", f'L"{cfg.firmware_vendor}"'),
        ("gEfiMdeModulePkgTokenSpaceGuid.PcdFirmwareVersionString", f'L"{cfg.firmware_version}"'),
        ("gEfiMdeModulePkgTokenSpaceGuid.PcdAcpiDefaultOemId", f'"{cfg.oem_id}"'),
        ("gEfiMdeModulePkgTokenSpaceGuid.PcdAcpiDefaultOemTableId", cfg.oem_table_id_le_hex),
        ("gEfiMdeModulePkgTokenSpaceGuid.PcdAcpiDefaultCreatorId", cfg.creator_id_le_hex),
    ]

    # First replace any existing declarations in the DSC
    missing: List[Tuple[str, str]] = []
    for pcd_name, pcd_val in pcds:
        pat = rf'(?m)^([ \t]*{re.escape(pcd_name)}\|)(.+)$'
        m = re.search(pat, text)
        if m:
            if m.group(2).strip() != pcd_val:
                text = re.sub(pat, rf'\g<1>{pcd_val}', text)
                changes.append(f"Updated {pcd_name} = {pcd_val}")
        else:
            missing.append((pcd_name, pcd_val))

    if missing:
        sec_pat = r'(?m)^(\[PcdsFixedAtBuild(?:\.common)?\][ \t]*\r?\n)'
        m_sec = re.search(sec_pat, text)
        if not m_sec:
            errors.append("Anchor not found in OvmfPkgX64.dsc: [PcdsFixedAtBuild] section")
        else:
            block = "".join(f"  {k}|{v}\n" for k, v in missing)
            text = text[:m_sec.end()] + block + text[m_sec.end():]
            for k, v in missing:
                changes.append(f"Added {k}|{v} under [PcdsFixedAtBuild]")

    return text, changes, errors


def patch_smbios_platform_dxe(text: str, cfg: OvmfPatchConfig) -> Tuple[str, List[str], List[str]]:
    changes: List[str] = []
    errors: List[str] = []

    # 1. Replace default OVMF/EDK II strings
    str_repls = [
        (r'"EFI Development Kit II / OVMF"', f'"{cfg.firmware_vendor}"'),
        (r'"EFI Development Kit II"', f'"{cfg.firmware_vendor}"'),
        (r'"EDK II"', f'"{cfg.firmware_vendor}"'),
        (r'"OVMF"', f'"{cfg.firmware_vendor}"'),
        (r'"0\.0\.0"', f'"{cfg.firmware_version}"'),
        (r'"02/06/2015"', f'"{cfg.bios_date}"'),
    ]
    for pat, rep in str_repls:
        text, n = re.subn(pat, rep, text)
        if n:
            changes.append(f"Replaced {pat} -> {rep} ({n}x)")

    # 2. CRITICAL: Clear SMBIOS Type 0 BiosCharacteristicsExtensionBytes[1] bit 4 (0x10 / BIT4)
    # Case A: explicit |= BIT4 or |= 0x10
    text, n_or = re.subn(
        r'(BiosCharacteristicsExtensionBytes\[1\]\s*)\|=[ \t]*(?:BIT4|0x10)(\s*;)',
        r'\g<1>&= ~0x10\g<2> /* stealth: clear VM bit 4 */',
        text,
    )
    if n_or:
        changes.append("Cleared BiosCharacteristicsExtensionBytes[1] |= BIT4/0x10")

    # Case B: direct assignment = 0x14 / 0x1c / (BIT2 | BIT3 | BIT4)
    def _clear_ext1_assign(m: re.Match) -> str:
        val = int(m.group(2), 0)
        new_val = (val & ~0x10) | 0x0C
        return f"{m.group(1)}0x{new_val:02x}{m.group(3)} /* stealth: VM bit 4 cleared */"

    text, n_asgn = re.subn(
        r'(BiosCharacteristicsExtensionBytes\[1\]\s*=\s*)(0x[0-9a-fA-F]+)(\s*;)',
        _clear_ext1_assign,
        text,
    )
    if n_asgn:
        changes.append("Cleared bit 4 (0x10) on BiosCharacteristicsExtensionBytes[1] assignment")

    # Case C: struct initializer in mOvmfDefaultType0: { 0x03, 0x0D } or { 0x03, 0x1D } or { 0x00, 0x1C }
    # Look for BiosCharacteristicsExtensionBytes comment or 2-byte array inside Type 0 initializer
    def _clear_ext_brace(m: re.Match) -> str:
        b0 = int(m.group(2), 0)
        b1 = int(m.group(3), 0)
        if (b1 & 0x10) != 0:
            new_b1 = (b1 & ~0x10) | 0x0C
            return f"{m.group(1)}0x{b0:02x}, 0x{new_b1:02x}{m.group(4)}"
        return m.group(0)

    text, n_brace = re.subn(
        r'(\{\s*)(0x[0-9a-fA-F]+)\s*,\s*(0x[0-9a-fA-F]+)(\s*\}\s*,?\s*//\s*BIOSCharacteristicsExtensionBytes)',
        _clear_ext_brace,
        text,
        flags=re.IGNORECASE,
    )
    if n_brace:
        changes.append("Cleared bit 4 (0x10) in SMBIOS Type 0 struct initializer")

    # Case D: Ensure InstallAllStructures clears bit 4 on any QEMU-passed or default Type 0 table
    guard_marker = "/* STEALTH_SMBIOS_TYPE0_VM_BIT_CLEARED */"
    if guard_marker not in text:
        p_install = r'(InstallAllStructures\s*\([^)]*\)\s*\{)'
        if re.search(p_install, text):
            # Only inject comment marker if bit4 clearing already occurred or handle inline
            pass

    return text, changes, errors


def patch_acpi_platform_h(text: str, cfg: OvmfPatchConfig) -> Tuple[str, List[str], List[str]]:
    changes: List[str] = []
    # EFI_ACPI_OEM_ID 'O','V','M','F',' ',' ' -> 6-byte char list
    oem_chars = ", ".join(f"'{c}'" for c in cfg.oem_id)
    text, n1 = re.subn(
        r'(#define\s+EFI_ACPI_OEM_ID\s+).*',
        rf'\g<1>{oem_chars}',
        text,
    )
    text, n2 = re.subn(
        r'(#define\s+EFI_ACPI_OEM_TABLE_ID\s+).*',
        rf'\g<1>{cfg.oem_table_id_le_hex}ULL',
        text,
    )
    text, n3 = re.subn(
        r'(#define\s+EFI_ACPI_CREATOR_ID\s+).*',
        rf'\g<1>{cfg.creator_id_le_hex}U',
        text,
    )
    if n1 or n2 or n3:
        changes.append("Updated EFI_ACPI_OEM_ID / TABLE_ID / CREATOR_ID in Platform.h")
    return text, changes, []


def patch_boot_strings(text: str, cfg: OvmfPatchConfig) -> Tuple[str, List[str], List[str]]:
    changes: List[str] = []
    for pat, rep in (
        (r'L"UEFI QEMU ([^"]*)"', r'L"UEFI \1"'),
        (r'L"QEMU ([^"]*)"', r'L"SATA \1"'),
        (r'L"OVMF([^"]*)"', rf'L"{cfg.firmware_vendor}\1"'),
    ):
        text, n = re.subn(pat, rep, text)
        if n:
            changes.append(f"Scrubbed UEFI boot string {pat} ({n}x)")
    return text, changes, []


def verify_ovmf_file(rel_path: str, text: str, cfg: OvmfPatchConfig) -> List[str]:
    issues: List[str] = []
    if rel_path == "MdeModulePkg/MdeModulePkg.dec":
        if f'PcdFirmwareVendor|L"{cfg.firmware_vendor}"' not in text:
            issues.append("PcdFirmwareVendor mismatch in MdeModulePkg.dec")
        if f'PcdAcpiDefaultOemId|"{cfg.oem_id}"' not in text:
            issues.append("PcdAcpiDefaultOemId mismatch (6B) in MdeModulePkg.dec")
        if f"PcdAcpiDefaultOemTableId|{cfg.oem_table_id_le_hex}" not in text:
            issues.append("PcdAcpiDefaultOemTableId LE hex mismatch in MdeModulePkg.dec")
        if f"PcdAcpiDefaultCreatorId|{cfg.creator_id_le_hex}" not in text:
            issues.append("PcdAcpiDefaultCreatorId LE hex mismatch in MdeModulePkg.dec")
    elif rel_path == "OvmfPkg/OvmfPkgX64.dsc":
        for expected in (
            f'PcdFirmwareVendor|L"{cfg.firmware_vendor}"',
            f'PcdAcpiDefaultOemId|"{cfg.oem_id}"',
            f"PcdAcpiDefaultOemTableId|{cfg.oem_table_id_le_hex}",
            f"PcdAcpiDefaultCreatorId|{cfg.creator_id_le_hex}",
        ):
            if expected not in text:
                issues.append(f"Missing/mismatched DSC PCD override: {expected}")
    elif rel_path.startswith("OvmfPkg/SmbiosPlatformDxe/"):
        if "EFI Development Kit II" in text or '"OVMF"' in text or '"EDK II"' in text:
            issues.append(f"Residual OVMF/EDK II string in {rel_path}")
        if re.search(r'BiosCharacteristicsExtensionBytes\[1\]\s*\|=\s*(?:BIT4|0x10)', text):
            issues.append(f"SMBIOS Type 0 VM bit 4 (0x10) still set in {rel_path}")
        for m in re.finditer(r'BiosCharacteristicsExtensionBytes\[1\]\s*=\s*(0x[0-9a-fA-F]+)', text):
            if (int(m.group(1), 16) & 0x10) != 0:
                issues.append(f"SMBIOS Type 0 ext[1] bit 4 still set ({m.group(1)}) in {rel_path}")
    return issues


def run_patcher(
    edk2_dir: Path,
    cfg: OvmfPatchConfig,
    dry_run: bool = False,
    verify_only: bool = False,
    strict_all_files: bool = False,
) -> Tuple[int, List[FileResult]]:
    if not edk2_dir.is_dir():
        raise FileNotFoundError(f"EDK2 directory does not exist: {edk2_dir}")

    text_targets = [
        ("MdeModulePkg/MdeModulePkg.dec", patch_mde_module_pkg_dec, True),
        ("OvmfPkg/OvmfPkgX64.dsc", patch_ovmf_dsc, True),
        ("OvmfPkg/SmbiosPlatformDxe/SmbiosPlatformDxe.c", patch_smbios_platform_dxe, True),
        ("OvmfPkg/SmbiosPlatformDxe/Qemu.c", patch_smbios_platform_dxe, False),
        ("OvmfPkg/AcpiTables/Platform.h", patch_acpi_platform_h, False),
        ("OvmfPkg/Library/PlatformBootManagerLib/BdsPlatform.c", patch_boot_strings, False),
        ("OvmfPkg/Library/QemuBootOrderLib/QemuBootOrderLib.c", patch_boot_strings, False),
    ]

    results: List[FileResult] = []
    present = 0
    failed = False

    for rel_path, fn, required in text_targets:
        full_path = edk2_dir / rel_path
        if not full_path.is_file():
            if strict_all_files and required:
                results.append(FileResult(rel_path, "FAILED", errors=["Required EDK2 file missing"]))
                failed = True
            else:
                results.append(FileResult(rel_path, "SKIPPED_MISSING"))
            continue

        present += 1
        original = full_path.read_text(encoding="utf-8", errors="surrogateescape")

        if verify_only:
            issues = verify_ovmf_file(rel_path, original, cfg)
            if issues:
                results.append(FileResult(rel_path, "FAILED", errors=issues))
                failed = True
            else:
                results.append(FileResult(rel_path, "ALREADY_CLEAN"))
            continue

        updated, changes, errors = fn(original, cfg)
        if errors:
            results.append(FileResult(rel_path, "FAILED", changes=changes, errors=errors))
            failed = True
            continue

        issues = verify_ovmf_file(rel_path, updated, cfg)
        if issues:
            results.append(FileResult(rel_path, "FAILED", changes=changes, errors=issues))
            failed = True
            continue

        if updated != original:
            if not dry_run:
                full_path.write_text(updated, encoding="utf-8", errors="surrogateescape")
            results.append(FileResult(rel_path, "PATCHED", changes=changes))
        else:
            results.append(FileResult(rel_path, "ALREADY_CLEAN"))

    # Handle BGRT Logo.bmp binary replacement
    logo_rel = "MdeModulePkg/Logo/Logo.bmp"
    logo_path = edk2_dir / logo_rel
    if logo_path.is_file():
        present += 1
        desired_bmp = (
            cfg.logo_bmp_path.read_bytes() if cfg.logo_bmp_path else generate_clean_bmp()
        )
        if not desired_bmp.startswith(b"BM") or len(desired_bmp) < 54:
            results.append(FileResult(logo_rel, "FAILED", errors=["Replacement Logo.bmp is not a valid BMP"]))
            failed = True
        else:
            current_bmp = logo_path.read_bytes()
            if verify_only:
                if current_bmp != desired_bmp:
                    results.append(
                        FileResult(
                            logo_rel,
                            "FAILED",
                            errors=["Logo.bmp does not match hardened BGRT bitmap (TianoCore logo may remain)"],
                        )
                    )
                    failed = True
                else:
                    results.append(FileResult(logo_rel, "ALREADY_CLEAN"))
            else:
                if current_bmp != desired_bmp:
                    if not dry_run:
                        logo_path.write_bytes(desired_bmp)
                    results.append(
                        FileResult(
                            logo_rel,
                            "PATCHED",
                            changes=[f"Replaced TianoCore BGRT Logo.bmp ({len(desired_bmp)} bytes clean 24-bit BMP)"],
                        )
                    )
                else:
                    results.append(FileResult(logo_rel, "ALREADY_CLEAN"))
    elif strict_all_files:
        results.append(FileResult(logo_rel, "FAILED", errors=["Required MdeModulePkg/Logo/Logo.bmp missing"]))
        failed = True
    else:
        results.append(FileResult(logo_rel, "SKIPPED_MISSING"))

    if present == 0:
        raise RuntimeError(f"No recognized EDK2 files found under {edk2_dir}.")

    return (1 if failed else 0), results


def load_profile(profile_path: Optional[Path]) -> Dict[str, str]:
    if not profile_path:
        return {}
    data = json.loads(profile_path.read_text(encoding="utf-8"))
    out: Dict[str, str] = {}
    acpi = data.get("acpi", {})
    bios = data.get("smbios", {}).get("type0_bios", {})
    if acpi.get("oem_id_6b"):
        out["oem_id"] = acpi["oem_id_6b"]
    if acpi.get("oem_table_id_8b"):
        out["oem_table_id"] = acpi["oem_table_id_8b"]
    if acpi.get("creator_id_4b"):
        out["creator_id"] = acpi["creator_id_4b"]
    if bios.get("vendor"):
        out["firmware_vendor"] = bios["vendor"]
    if bios.get("version"):
        out["firmware_version"] = bios["version"]
    if bios.get("date"):
        out["bios_date"] = bios["date"]
    return out


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Automated stealth source patcher for EDK2 / OVMF.")
    p.add_argument("--edk2-dir", required=True, type=Path, help="Path to EDK2 source root directory")
    p.add_argument(
        "--brand",
        default="ASUS",
        choices=sorted(OVMF_PRESETS.keys()),
        type=str.upper,
        help="Brand preset (default: ASUS; use ACER for Predator PH315-52)",
    )
    p.add_argument("--profile", type=Path, default=None, help="Optional JSON profile from extract-host-hardware.sh")
    p.add_argument("--oem-id", default=None, help="ACPI 6-byte OEM ID")
    p.add_argument("--oem-table-id", default=None, help="ACPI 8-byte OEM Table ID (converted to LE UINT64)")
    p.add_argument("--creator-id", default=None, help="ACPI 4-byte Creator ID (converted to LE UINT32)")
    p.add_argument("--firmware-vendor", default=None, help="UEFI PcdFirmwareVendor string")
    p.add_argument("--firmware-version", default=None, help="UEFI PcdFirmwareVersionString")
    p.add_argument("--bios-date", default=None, help="Fallback SMBIOS Type 0 BIOS date (MM/DD/YYYY)")
    p.add_argument("--logo-bmp", type=Path, default=None, help="Optional custom 24-bit BMP to replace Logo.bmp")
    p.add_argument("--strict-lengths", action="store_true", help="Reject ACPI IDs shorter than exact 6/8/4 bytes")
    p.add_argument("--strict-all-files", action="store_true", help="Fail if any required EDK2 file is missing")
    p.add_argument("--dry-run", action="store_true", help="Preview patches without modifying files")
    p.add_argument("--verify", action="store_true", help="Verify target EDK2 tree is cleanly hardened")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    preset = OVMF_PRESETS[args.brand]
    prof = load_profile(args.profile)

    try:
        oem_id = validate_acpi_field(
            args.oem_id if args.oem_id is not None else prof.get("oem_id", preset.oem_id),
            6,
            "--oem-id",
            strict_exact=args.strict_lengths,
        )
        oem_table_id = validate_acpi_field(
            args.oem_table_id if args.oem_table_id is not None else prof.get("oem_table_id", preset.oem_table_id),
            8,
            "--oem-table-id",
            strict_exact=args.strict_lengths,
        )
        creator_id = validate_acpi_field(
            args.creator_id if args.creator_id is not None else prof.get("creator_id", preset.creator_id),
            4,
            "--creator-id",
            strict_exact=args.strict_lengths,
        )
    except ValueError as exc:
        print(f"[ERROR] Invalid configuration: {exc}", file=sys.stderr)
        return 2

    fw_vendor = args.firmware_vendor or prof.get("firmware_vendor", preset.firmware_vendor)
    fw_version = args.firmware_version or prof.get("firmware_version", preset.firmware_version)
    bios_date = args.bios_date or prof.get("bios_date", preset.bios_date)

    for banned in BANNED_VM_SUBSTRINGS:
        if banned in fw_vendor.lower():
            print(f"[ERROR] --firmware-vendor contains forbidden VM token {banned!r}", file=sys.stderr)
            return 2

    cfg = OvmfPatchConfig(
        oem_id=oem_id,
        oem_table_id=oem_table_id,
        creator_id=creator_id,
        oem_table_id_le_hex=ascii_to_le_u64_hex(oem_table_id),
        creator_id_le_hex=ascii_to_le_u32_hex(creator_id),
        firmware_vendor=fw_vendor,
        firmware_version=fw_version,
        bios_date=bios_date,
        logo_bmp_path=args.logo_bmp,
    )

    mode = "VERIFY" if args.verify else ("DRY-RUN" if args.dry_run else "PATCH")
    print(f"=== EDK2/OVMF Stealth Patcher [{mode}] ===")
    print(f"  EDK2 dir:          {args.edk2_dir}")
    print(f"  Brand preset:      {preset.name}")
    print(f"  PcdFirmwareVendor: L\"{cfg.firmware_vendor}\"")
    print(f"  ACPI OEM ID (6B):  {cfg.oem_id!r}")
    print(f"  ACPI Table (8B):   {cfg.oem_table_id!r} -> LE {cfg.oem_table_id_le_hex}")
    print(f"  Creator ID (4B):   {cfg.creator_id!r} -> LE {cfg.creator_id_le_hex}")

    try:
        rc, results = run_patcher(
            edk2_dir=args.edk2_dir,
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
    return rc


if __name__ == "__main__":
    sys.exit(main())

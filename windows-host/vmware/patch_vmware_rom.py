#!/usr/bin/env python3
"""
patch_vmware_rom.py — Safe, length-preserving VMware Firmware ROM inspector & patcher
for BIOS.440.ROM, EFI64.ROM, and EFI20-64.ROM.

Design guarantees:
  1. STRICT BYTE-LENGTH INVARIANCE: Every replacement (ASCII and UTF-16LE) matches
     the exact byte length of the original token (null-padded for C-strings or
     space-padded for fixed-width fields) so firmware offsets and code pointers
     NEVER shift.
  2. CHECKSUM INTEGRITY:
     - Uncompressed ACPI tables (36-byte DESCRIPTION_HEADER with valid length and
       checksum): patches 6-byte OEMID / 8-byte OEMTableID / 4-byte CreatorID
       in-place and recomputes the ACPI 8-bit checksum byte at offset 0x09 so
       sum(table) % 256 == 0.
     - Uncompressed EFI Firmware Volume (_FVH) headers and EFI FFS file headers:
       verifies 16-bit FV header checksum and recomputes FFS header/data 8-bit
       checksums for any modified FFS file.
     - Legacy Option ROM (0x55 0xAA header): verifies and recomputes 8-bit ROM
       checksum byte when applicable.
  3. COMPRESSION AWARENESS: Detects LZMA / EFI Guided Sections or Phoenix LZSS
     headers and clearly advises using UEFITool 0.28.0 / PhoenixTool to unpack,
     patch decompressed modules, and repack with valid volume checksums.
  4. SAFE OPERATIONS: Supports --dry-run, --verify, automatic .bak backups, and
     machine-readable --json output. Never modifies --input during --dry-run/--verify.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

# Known ACPI table signatures that may appear uncompressed inside firmware ROMs
ACPI_SIGNATURES = {
    b"FACP",
    b"APIC",
    b"MCFG",
    b"DSDT",
    b"SSDT",
    b"HPET",
    b"WAET",
    b"BGRT",
    b"TPM2",
    b"SRAT",
    b"SLIT",
    b"BERT",
    b"XSDT",
    b"RSDT",
}

# Blacklisted ASCII tokens checked by --verify (case-insensitive)
VERIFY_BLACKLIST_ASCII = [
    b"VMware Virtual Platform",
    b"Welcome to the Virtual Machine",
    b"VMware, Inc.",
    b"VMware20,1",
    b"VMware7,1",
    b"VMware",
    b"VMWARE",
    b"Phoenix Technologies",
    b"INTEL  440BX",
    b"440BX",
    b"VirtualBox",
    b"VBOX",
    b"BOCHS",
    b"BXPC",
    b"QEMU",
]

# Standard EFI LZMA Guided Section GUID: EE4E5898-3914-4259-9D6E-DC7BD79403CF
EFI_LZMA_GUID_BYTES = bytes.fromhex("98584eee143959429d6edc7bd79403cf")
# TianoCompress GUID: A31280AD-481E-41B6-95E8-127F4C984779
EFI_TIANO_GUID_BYTES = bytes.fromhex("ad8012a31e48b64195e8127f4c984779")
# Phoenix BIOS signature markers
PHOENIX_LZSS_MARKER = b"BCPNV"


@dataclass
class PatchRecord:
    offset: int
    length: int
    encoding: str
    category: str
    original_preview: str
    replacement_preview: str


@dataclass
class ChecksumRecord:
    kind: str
    offset: int
    length: int
    detail: str
    old_checksum: int
    new_checksum: int
    valid_after: bool


@dataclass
class RomReport:
    input_path: str
    output_path: Optional[str]
    rom_size: int
    patches: List[PatchRecord] = field(default_factory=list)
    checksums: List[ChecksumRecord] = field(default_factory=list)
    compression_warnings: List[str] = field(default_factory=list)
    remaining_findings: List[Dict[str, object]] = field(default_factory=list)
    checksum_errors: List[str] = field(default_factory=list)


def validate_fixed_ascii(value: str, max_len: int, field_name: str) -> bytes:
    """Validate printable ASCII and space-pad to exact fixed length."""
    try:
        raw = value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{field_name} must be pure ASCII: {value!r}") from exc
    if any(b < 0x20 or b > 0x7E for b in raw):
        raise ValueError(f"{field_name} must contain printable ASCII only: {value!r}")
    if len(raw) > max_len:
        raise ValueError(
            f"{field_name} ({value!r}, {len(raw)} bytes) exceeds strict {max_len}-byte limit."
        )
    return raw.ljust(max_len, b" ")


def build_replacement_rules(
    vendor: str,
    product: str,
    bios_vendor: str,
    acpi_oem6: bytes,
) -> List[Tuple[bytes, bytes]]:
    """
    Build ordered (pattern, replacement) ASCII rules sorted longest-first so
    compound strings (e.g. 'VMware Virtual Platform') match before shorter tokens.
    """
    vendor_b = vendor.encode("ascii")
    product_b = product.encode("ascii")
    bios_b = bios_vendor.encode("ascii")
    oem_trimmed = acpi_oem6.strip() or b"ACRSYS"

    raw_rules: List[Tuple[bytes, bytes]] = [
        (b"Welcome to the Virtual Machine", f"{vendor} System Firmware".encode("ascii")),
        (b"VMware Virtual Platform", product_b),
        (b"VMWARE VIRTUAL PLATFORM", product_b.upper()),
        (b"Phoenix Technologies LTD", bios_b),
        (b"Phoenix Technologies Ltd", bios_b),
        (b"Phoenix Technologies", bios_b),
        (b"VMware, Inc.", vendor_b),
        (b"VMware Inc.", vendor_b),
        (b"VMWARE, INC.", vendor_b.upper()),
        (b"INTEL  440BX", b"INTEL  Q35  "),
        (b"Intel 440BX", b"Intel Q35  "),
        (b"440BX Desktop Reference Platform", product_b),
        (b"440BX", b"Q35  "),
        (b"VMware20,1", product_b),
        (b"VMware7,1", product_b),
        (b"VMWARE", oem_trimmed.upper()),
        (b"VMware", vendor_b),
        (b"vmware", vendor_b.lower()),
    ]
    # Sort longest pattern first to prevent partial overlaps
    raw_rules.sort(key=lambda pair: len(pair[0]), reverse=True)
    return raw_rules


def fit_exact_bytes(
    replacement: bytes,
    target_byte_len: int,
    encoding: str,
    pad_with_null: bool,
) -> bytes:
    """
    Encode replacement in ASCII or UTF-16LE and truncate/pad to EXACTLY
    target_byte_len bytes. Guarantees zero offset drift.
    """
    if encoding == "utf-16le":
        if target_byte_len % 2 != 0:
            raise ValueError("UTF-16LE target byte length must be even.")
        max_chars = target_byte_len // 2
        text = replacement.decode("ascii", errors="replace")[:max_chars]
        encoded = text.encode("utf-16le")
        pad_unit = b"\x00\x00" if pad_with_null else b" \x00"
        missing_chars = max_chars - (len(encoded) // 2)
        result = encoded + (pad_unit * missing_chars)
    else:
        trimmed = replacement[:target_byte_len]
        pad_byte = b"\x00" if pad_with_null else b" "
        result = trimmed.ljust(target_byte_len, pad_byte)

    assert len(result) == target_byte_len, (
        f"Internal length mismatch: {len(result)} != {target_byte_len}"
    )
    return result


def detect_compression_markers(data: bytes) -> List[str]:
    warnings: List[str] = []
    if EFI_LZMA_GUID_BYTES in data:
        warnings.append(
            "Detected EFI LZMA Guided Section(s): strings inside compressed DXE/PEI "
            "volumes cannot be seen raw. Use UEFITool 0.28.0 to extract/rebuild compressed sections."
        )
    if EFI_TIANO_GUID_BYTES in data:
        warnings.append(
            "Detected EFI Tiano-compressed section(s): use UEFITool 0.28.0 to decompress/repack."
        )
    if PHOENIX_LZSS_MARKER in data:
        warnings.append(
            "Detected Phoenix BIOS module marker (BCPNV): compressed legacy BIOS modules "
            "require PhoenixTool / Phoenix BIOS Editor to unpack and re-checksum."
        )
    return warnings


def find_uncompressed_acpi_tables(data: bytes) -> List[Tuple[int, int, bytes]]:
    """
    Locate valid uncompressed ACPI DESCRIPTION_HEADER tables inside the ROM:
      Offset 0x00 (4B): Signature
      Offset 0x04 (4B): Length (uint32 LE)
      Offset 0x09 (1B): Checksum (sum of all bytes % 256 == 0)
    Returns list of (offset, length, signature).
    """
    found: List[Tuple[int, int, bytes]] = []
    n = len(data)
    for sig in ACPI_SIGNATURES:
        start = 0
        while True:
            idx = data.find(sig, start)
            if idx == -1:
                break
            start = idx + 1
            if idx + 36 > n:
                continue
            length = struct.unpack_from("<I", data, idx + 4)[0]
            if length < 36 or (idx + length) > n or length > 0x100000:
                continue
            # Check printable ASCII OEMID (6B) & OEMTableID (8B) to avoid false matches
            oem_id = data[idx + 10 : idx + 16]
            oem_tbl = data[idx + 16 : idx + 24]
            if not all(0x20 <= b <= 0x7E for b in oem_id):
                continue
            if not all(0x20 <= b <= 0x7E for b in oem_tbl):
                continue
            if (sum(data[idx : idx + length]) & 0xFF) == 0:
                found.append((idx, length, sig))
    found.sort(key=lambda t: t[0])
    return found


def patch_acpi_tables(
    buf: bytearray,
    acpi_tables: Sequence[Tuple[int, int, bytes]],
    acpi_oem6: bytes,
    acpi_table8: bytes,
    creator4: bytes,
    report: RomReport,
) -> List[int]:
    """
    Patch blacklisted ACPI OEMID/OEMTableID/CreatorID headers in pre-captured
    uncompressed ACPI tables. Checksum recomputation is deferred to
    recompute_acpi_checksums() AFTER body-string patching so AML payload edits
    are also included in the final 8-bit ACPI checksum.
    Returns list of modified byte offsets.
    """
    bad_markers = (b"VMW", b"VMWARE", b"PTLTD", b"VBOX", b"BOCHS", b"BXPC", b"QEMU", b"INTEL ")
    modified_offsets: List[int] = []

    for offset, length, sig in acpi_tables:
        oem_id = bytes(buf[offset + 10 : offset + 16])
        oem_tbl = bytes(buf[offset + 16 : offset + 24])
        creator = bytes(buf[offset + 28 : offset + 32])

        header_upper = (oem_id + oem_tbl + creator).upper()
        if not any(m in header_upper for m in bad_markers):
            continue

        if any(m in oem_id.upper() for m in bad_markers):
            buf[offset + 10 : offset + 16] = acpi_oem6
            report.patches.append(
                PatchRecord(
                    offset=offset + 10,
                    length=6,
                    encoding="ascii",
                    category=f"ACPI:{sig.decode('ascii')}:OEMID",
                    original_preview=oem_id.decode("ascii", errors="replace"),
                    replacement_preview=acpi_oem6.decode("ascii"),
                )
            )
            modified_offsets.append(offset + 10)

        if any(m in oem_tbl.upper() for m in bad_markers):
            buf[offset + 16 : offset + 24] = acpi_table8
            report.patches.append(
                PatchRecord(
                    offset=offset + 16,
                    length=8,
                    encoding="ascii",
                    category=f"ACPI:{sig.decode('ascii')}:OEMTableID",
                    original_preview=oem_tbl.decode("ascii", errors="replace"),
                    replacement_preview=acpi_table8.decode("ascii"),
                )
            )
            modified_offsets.append(offset + 16)

        if any(m in creator.upper() for m in bad_markers):
            buf[offset + 28 : offset + 32] = creator4
            report.patches.append(
                PatchRecord(
                    offset=offset + 28,
                    length=4,
                    encoding="ascii",
                    category=f"ACPI:{sig.decode('ascii')}:CreatorID",
                    original_preview=creator.decode("ascii", errors="replace"),
                    replacement_preview=creator4.decode("ascii"),
                )
            )
            modified_offsets.append(offset + 28)

    return modified_offsets


def recompute_acpi_checksums(
    buf: bytearray,
    acpi_tables: Sequence[Tuple[int, int, bytes]],
    modified_offsets: Sequence[int],
    report: RomReport,
) -> List[int]:
    """
    Recompute the 8-bit ACPI checksum byte (offset +0x09) for every pre-captured
    uncompressed ACPI table whose span [offset, offset + length) overlaps any
    modified offset (including AML payload string patches from Step 2).
    Returns list of checksum byte offsets written (so outer EFI/OptionROM
    checksum passes include the updated ACPI checksum bytes).
    """
    csum_offsets: List[int] = []
    for offset, length, sig in acpi_tables:
        end = offset + length
        touched = any(offset <= m < end for m in modified_offsets)
        if not touched:
            continue
        old_csum = buf[offset + 9]
        buf[offset + 9] = 0
        total = sum(buf[offset:end]) & 0xFF
        new_csum = (256 - total) & 0xFF
        buf[offset + 9] = new_csum
        valid_after = (sum(buf[offset:end]) & 0xFF) == 0
        report.checksums.append(
            ChecksumRecord(
                kind=f"ACPI-{sig.decode('ascii')}",
                offset=offset,
                length=length,
                detail="Recalculated ACPI DESCRIPTION_HEADER checksum (offset +0x09, incl. body patches)",
                old_checksum=old_csum,
                new_checksum=new_csum,
                valid_after=valid_after,
            )
        )
        csum_offsets.append(offset + 9)
    return csum_offsets


def recompute_efi_ffs_checksums(
    buf: bytearray,
    modified_offsets: Sequence[int],
    report: RomReport,
) -> None:
    """
    Scan for EFI Firmware Volume Headers ('_FVH' at offset +0x28 of FV header).
    For any uncompressed EFI_FFS_FILE_HEADER whose body overlaps a modified offset,
    recompute its 8-bit header checksum (and data checksum if FFS_ATTRIB_CHECKSUM 0x40 set).
    """
    data = bytes(buf)
    n = len(data)
    pos = 0
    while True:
        sig_idx = data.find(b"_FVH", pos)
        if sig_idx == -1:
            break
        pos = sig_idx + 4
        fv_start = sig_idx - 0x28
        if fv_start < 0 or fv_start + 0x48 > n:
            continue

        fv_length = struct.unpack_from("<Q", data, fv_start + 0x20)[0]
        hdr_length = struct.unpack_from("<H", data, fv_start + 0x30)[0]
        if hdr_length < 0x38 or hdr_length % 2 != 0 or (fv_start + hdr_length) > n:
            continue
        if fv_length < hdr_length or (fv_start + fv_length) > n:
            continue

        # Verify 16-bit FV header checksum
        words = struct.unpack_from(f"<{hdr_length // 2}H", data, fv_start)
        if (sum(words) & 0xFFFF) != 0:
            continue

        fv_end = fv_start + fv_length
        ffs_pos = (fv_start + hdr_length + 7) & ~7  # 8-byte aligned

        while ffs_pos + 24 <= fv_end:
            # Empty space check (0xFF erased flash)
            if buf[ffs_pos : ffs_pos + 16] == b"\xFF" * 16:
                break
            size_bytes = buf[ffs_pos + 20 : ffs_pos + 23]
            ffs_size = size_bytes[0] | (size_bytes[1] << 8) | (size_bytes[2] << 16)
            if ffs_size < 24 or (ffs_pos + ffs_size) > fv_end:
                break

            ffs_end = ffs_pos + ffs_size
            touched = any(ffs_pos <= m < ffs_end for m in modified_offsets)
            if touched:
                old_hdr_csum = buf[ffs_pos + 16]
                old_data_csum = buf[ffs_pos + 17]
                attribs = buf[ffs_pos + 19]

                # Recompute FFS Header checksum (bytes 0..23 excluding byte 16, 17, 23 State)
                hdr_sum = (
                    sum(buf[ffs_pos : ffs_pos + 16])
                    + buf[ffs_pos + 18]
                    + buf[ffs_pos + 19]
                    + sum(buf[ffs_pos + 20 : ffs_pos + 23])
                ) & 0xFF
                new_hdr_csum = (256 - hdr_sum) & 0xFF
                buf[ffs_pos + 16] = new_hdr_csum

                # Recompute FFS Data checksum if FFS_ATTRIB_CHECKSUM (0x40) is set
                if (attribs & 0x40) != 0:
                    body_sum = sum(buf[ffs_pos + 24 : ffs_end]) & 0xFF
                    new_data_csum = (256 - body_sum) & 0xFF
                else:
                    new_data_csum = 0xAA  # EFI_FFS_FIXED_CHECKSUM
                buf[ffs_pos + 17] = new_data_csum

                valid_hdr = (
                    (
                        sum(buf[ffs_pos : ffs_pos + 16])
                        + buf[ffs_pos + 16]
                        + buf[ffs_pos + 18]
                        + buf[ffs_pos + 19]
                        + sum(buf[ffs_pos + 20 : ffs_pos + 23])
                    )
                    & 0xFF
                ) == 0
                valid_data = (
                    True
                    if (attribs & 0x40) == 0
                    else ((sum(buf[ffs_pos + 24 : ffs_end]) + buf[ffs_pos + 17]) & 0xFF) == 0
                )

                report.checksums.append(
                    ChecksumRecord(
                        kind="EFI-FFS",
                        offset=ffs_pos,
                        length=ffs_size,
                        detail=f"Updated FFS header/data checksum (attribs=0x{attribs:02X})",
                        old_checksum=(old_hdr_csum << 8) | old_data_csum,
                        new_checksum=(new_hdr_csum << 8) | new_data_csum,
                        valid_after=(valid_hdr and valid_data),
                    )
                )

            ffs_pos = (ffs_end + 7) & ~7


def recompute_option_rom_checksum(
    buf: bytearray,
    modified_offsets: Sequence[int],
    report: RomReport,
) -> None:
    """
    If buffer starts with a standard PC Option ROM signature (0x55 0xAA) and valid
    512-byte block count covering the image, recompute the final 8-bit checksum byte.
    """
    if len(buf) < 512 or buf[0] != 0x55 or buf[1] != 0xAA:
        return
    rom_len = buf[2] * 512
    if rom_len < 512 or rom_len > len(buf):
        return
    if not any(0 <= m < rom_len for m in modified_offsets):
        return

    old_csum = buf[rom_len - 1]
    buf[rom_len - 1] = 0
    new_csum = (256 - (sum(buf[:rom_len]) & 0xFF)) & 0xFF
    buf[rom_len - 1] = new_csum
    valid_after = (sum(buf[:rom_len]) & 0xFF) == 0
    report.checksums.append(
        ChecksumRecord(
            kind="OptionROM-8bit",
            offset=0,
            length=rom_len,
            detail=f"Updated legacy Option ROM checksum byte at 0x{rom_len - 1:X}",
            old_checksum=old_csum,
            new_checksum=new_csum,
            valid_after=valid_after,
        )
    )


def patch_strings_in_place(
    buf: bytearray,
    rules: Sequence[Tuple[bytes, bytes]],
    pad_mode: str,
    report: RomReport,
) -> List[int]:
    """
    Replace matching ASCII and UTF-16LE strings in-place preserving exact byte length.
    Returns list of modified byte offsets.
    """
    modified_offsets: List[int] = []
    n = len(buf)

    # 1. ASCII pass (case-insensitive for uppercase/mixed VMware/Phoenix strings)
    for pattern, repl in rules:
        pat_len = len(pattern)
        regex = re.compile(re.escape(pattern), re.IGNORECASE)
        snapshot = bytes(buf)
        for m in regex.finditer(snapshot):
            start = m.start()
            end = m.end()
            # Re-verify current bytes still match (in case an earlier longer rule already patched this slice)
            current_slice = bytes(buf[start:end])
            if current_slice.lower() != pattern.lower():
                continue

            # Auto-detect whether this token sits in a null-terminated C-string or space-padded field
            if pad_mode == "null":
                use_null = True
            elif pad_mode == "space":
                use_null = False
            else:
                use_null = (end < n and buf[end] == 0x00)

            new_bytes = fit_exact_bytes(repl, pat_len, "ascii", pad_with_null=use_null)
            buf[start:end] = new_bytes
            modified_offsets.append(start)
            report.patches.append(
                PatchRecord(
                    offset=start,
                    length=pat_len,
                    encoding="ascii",
                    category="String-ASCII",
                    original_preview=current_slice.decode("ascii", errors="replace"),
                    replacement_preview=new_bytes.rstrip(b"\x00").decode("ascii", errors="replace"),
                )
            )

    # 2. UTF-16LE pass (common inside UEFI DXE/HII/SMBIOS modules)
    for pattern, repl in rules:
        pat_text = pattern.decode("ascii")
        pat_u16 = pat_text.encode("utf-16le")
        pat_u16_len = len(pat_u16)
        # Build case-insensitive byte regex for ASCII chars in UTF-16LE
        parts = []
        for ch in pat_text:
            if ch.isalpha():
                lo = ch.lower().encode("ascii")
                hi = ch.upper().encode("ascii")
                parts.append(b"[" + re.escape(lo) + re.escape(hi) + b"]\\x00")
            else:
                parts.append(re.escape(ch.encode("ascii")) + b"\\x00")
        u16_regex = re.compile(b"".join(parts))

        snapshot = bytes(buf)
        for m in u16_regex.finditer(snapshot):
            start = m.start()
            end = m.end()
            current_slice = bytes(buf[start:end])
            if not u16_regex.fullmatch(current_slice):
                continue

            if pad_mode == "null":
                use_null = True
            elif pad_mode == "space":
                use_null = False
            else:
                use_null = (end + 1 < n and buf[end] == 0x00 and buf[end + 1] == 0x00)

            new_bytes = fit_exact_bytes(repl, pat_u16_len, "utf-16le", pad_with_null=use_null)
            buf[start:end] = new_bytes
            modified_offsets.append(start)
            report.patches.append(
                PatchRecord(
                    offset=start,
                    length=pat_u16_len,
                    encoding="utf-16le",
                    category="String-UTF16LE",
                    original_preview=current_slice.decode("utf-16le", errors="replace"),
                    replacement_preview=new_bytes.decode("utf-16le", errors="replace").rstrip("\x00"),
                )
            )

    return modified_offsets


def verify_rom(data: bytes, report: RomReport) -> None:
    """
    Audit ROM bytes for remaining blacklisted hypervisor strings (ASCII & UTF-16LE)
    and verify checksums of embedded uncompressed ACPI tables, EFI FV/FFS, and Option ROMs.
    """
    # 1. Blacklisted ASCII strings
    seen_spans: List[Tuple[int, int]] = []
    for token in VERIFY_BLACKLIST_ASCII:
        rx = re.compile(re.escape(token), re.IGNORECASE)
        for m in rx.finditer(data):
            s, e = m.start(), m.end()
            if any(os <= s and e <= oe for os, oe in seen_spans):
                continue
            seen_spans.append((s, e))
            report.remaining_findings.append(
                {
                    "offset": f"0x{s:08X}",
                    "encoding": "ascii",
                    "matched": data[s:e].decode("ascii", errors="replace"),
                }
            )

    # 2. Blacklisted UTF-16LE strings
    seen_u16_spans: List[Tuple[int, int]] = []
    for token in VERIFY_BLACKLIST_ASCII:
        text = token.decode("ascii")
        parts = []
        for ch in text:
            if ch.isalpha():
                parts.append(
                    b"["
                    + re.escape(ch.lower().encode("ascii"))
                    + re.escape(ch.upper().encode("ascii"))
                    + b"]\\x00"
                )
            else:
                parts.append(re.escape(ch.encode("ascii")) + b"\\x00")
        rx = re.compile(b"".join(parts))
        for m in rx.finditer(data):
            s, e = m.start(), m.end()
            if any(os <= s and e <= oe for os, oe in seen_u16_spans):
                continue
            seen_u16_spans.append((s, e))
            report.remaining_findings.append(
                {
                    "offset": f"0x{s:08X}",
                    "encoding": "utf-16le",
                    "matched": data[s:e].decode("utf-16le", errors="replace"),
                }
            )

    # 3. Verify embedded uncompressed ACPI tables (catching broken header/AML checksums)
    n_data = len(data)
    for sig in ACPI_SIGNATURES:
        s_pos = 0
        while True:
            idx = data.find(sig, s_pos)
            if idx == -1:
                break
            s_pos = idx + 1
            if idx + 36 > n_data:
                continue
            length = struct.unpack_from("<I", data, idx + 4)[0]
            rev = data[idx + 8]
            if length < 36 or (idx + length) > n_data or length > 0x100000 or not (1 <= rev <= 15):
                continue
            oem_id = data[idx + 10 : idx + 16]
            oem_tbl = data[idx + 16 : idx + 24]
            creator = data[idx + 28 : idx + 32]
            if not (
                all(0x20 <= b <= 0x7E for b in oem_id)
                and all(0x20 <= b <= 0x7E for b in oem_tbl)
                and all(0x20 <= b <= 0x7E for b in creator)
            ):
                continue
            csum = sum(data[idx : idx + length]) & 0xFF
            if csum != 0:
                report.checksum_errors.append(
                    f"ACPI {sig.decode('ascii')} checksum invalid at 0x{idx:X} (len={length}, sum%256={csum})"
                )

    # 4. Verify Legacy Option ROM checksum if 0x55 0xAA header present
    if len(data) >= 512 and data[0] == 0x55 and data[1] == 0xAA:
        rom_len = data[2] * 512
        if 512 <= rom_len <= len(data):
            if (sum(data[:rom_len]) & 0xFF) != 0:
                report.checksum_errors.append(
                    f"Option ROM checksum invalid (0x0..0x{rom_len:X}, sum%256={sum(data[:rom_len]) & 0xFF})"
                )

    # 4. Verify EFI Firmware Volume headers & FFS file checksums
    pos = 0
    n = len(data)
    while True:
        sig_idx = data.find(b"_FVH", pos)
        if sig_idx == -1:
            break
        pos = sig_idx + 4
        fv_start = sig_idx - 0x28
        if fv_start < 0 or fv_start + 0x48 > n:
            continue
        fv_length = struct.unpack_from("<Q", data, fv_start + 0x20)[0]
        hdr_length = struct.unpack_from("<H", data, fv_start + 0x30)[0]
        if hdr_length < 0x38 or hdr_length % 2 != 0 or (fv_start + hdr_length) > n:
            continue
        if fv_length < hdr_length or (fv_start + fv_length) > n:
            continue
        words = struct.unpack_from(f"<{hdr_length // 2}H", data, fv_start)
        if (sum(words) & 0xFFFF) != 0:
            report.checksum_errors.append(f"EFI FV header checksum invalid at 0x{fv_start:X}")
            continue

        fv_end = fv_start + fv_length
        ffs_pos = (fv_start + hdr_length + 7) & ~7
        while ffs_pos + 24 <= fv_end:
            if data[ffs_pos : ffs_pos + 16] == b"\xFF" * 16:
                break
            sb = data[ffs_pos + 20 : ffs_pos + 23]
            ffs_size = sb[0] | (sb[1] << 8) | (sb[2] << 16)
            if ffs_size < 24 or (ffs_pos + ffs_size) > fv_end:
                break
            ffs_end = ffs_pos + ffs_size
            attribs = data[ffs_pos + 19]
            hdr_sum = (
                sum(data[ffs_pos : ffs_pos + 16])
                + data[ffs_pos + 16]
                + data[ffs_pos + 18]
                + data[ffs_pos + 19]
                + sum(data[ffs_pos + 20 : ffs_pos + 23])
            ) & 0xFF
            if hdr_sum != 0:
                report.checksum_errors.append(
                    f"EFI FFS header checksum invalid at 0x{ffs_pos:X} (sum%256={hdr_sum})"
                )
            if (attribs & 0x40) != 0:
                data_sum = (sum(data[ffs_pos + 24 : ffs_end]) + data[ffs_pos + 17]) & 0xFF
                if data_sum != 0:
                    report.checksum_errors.append(
                        f"EFI FFS data checksum invalid at 0x{ffs_pos:X} (sum%256={data_sum})"
                    )
            ffs_pos = (ffs_end + 7) & ~7


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Safe, length-preserving VMware ROM (BIOS.440.ROM / EFI20-64.ROM) inspector and patcher."
    )
    parser.add_argument("--input", "-i", required=True, help="Path to source VMware ROM file")
    parser.add_argument("--output", "-o", default=None, help="Path to write patched ROM file")
    parser.add_argument("--vendor", default="Acer", help="Replacement OEM vendor string (default: Acer)")
    parser.add_argument(
        "--product",
        default="Predator PH315-52",
        help="Replacement OEM product string (default: Predator PH315-52)",
    )
    parser.add_argument(
        "--bios-vendor",
        default="Insyde Corp.",
        help="Replacement BIOS vendor string (default: Insyde Corp.)",
    )
    parser.add_argument(
        "--acpi-oem",
        default="ACRSYS",
        help="Replacement 6-byte ACPI OEM ID (default: ACRSYS)",
    )
    parser.add_argument(
        "--acpi-table-id",
        default="ACRPRDCT",
        help="Replacement 8-byte ACPI OEM Table ID (default: ACRPRDCT)",
    )
    parser.add_argument(
        "--acpi-creator",
        default="1025",
        help="Replacement 4-byte ACPI Creator ID (default: 1025)",
    )
    parser.add_argument(
        "--pad-mode",
        choices=("auto", "null", "space"),
        default="auto",
        help="Padding mode for shorter replacement strings (default: auto)",
    )
    parser.add_argument(
        "--backup",
        action="store_true",
        help="Create a .bak copy before overwriting --output (automatic if --output == --input)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Report all planned in-place replacements and checksum updates without writing",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Audit ROM for remaining VMware/hypervisor strings and verify checksums (exit 0=clean, 1=issues)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON summary",
    )
    return parser.parse_args(argv)


def format_report_json(report: RomReport) -> str:
    payload = {
        "input_path": report.input_path,
        "output_path": report.output_path,
        "rom_size": report.rom_size,
        "patch_count": len(report.patches),
        "checksum_updates": len(report.checksums),
        "compression_warnings": report.compression_warnings,
        "remaining_findings": report.remaining_findings,
        "checksum_errors": report.checksum_errors,
        "patches": [
            {
                "offset": f"0x{p.offset:08X}",
                "length": p.length,
                "encoding": p.encoding,
                "category": p.category,
                "original": p.original_preview,
                "replacement": p.replacement_preview,
            }
            for p in report.patches
        ],
        "checksums": [
            {
                "kind": c.kind,
                "offset": f"0x{c.offset:08X}",
                "length": c.length,
                "detail": c.detail,
                "old": f"0x{c.old_checksum:X}",
                "new": f"0x{c.new_checksum:X}",
                "valid_after": c.valid_after,
            }
            for c in report.checksums
        ],
    }
    return json.dumps(payload, indent=2)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    in_path = Path(args.input)
    if not in_path.is_file():
        print(f"[ERROR] Input ROM file not found: {in_path}", file=sys.stderr)
        return 2

    raw_data = in_path.read_bytes()
    orig_len = len(raw_data)
    report = RomReport(
        input_path=str(in_path),
        output_path=args.output,
        rom_size=orig_len,
    )
    report.compression_warnings = detect_compression_markers(raw_data)

    if args.verify:
        verify_rom(raw_data, report)
        if args.json:
            print(format_report_json(report))
        else:
            print(f"[VERIFY] ROM: {in_path} ({orig_len} bytes)")
            for w in report.compression_warnings:
                print(f"  [WARN] {w}")
            if report.remaining_findings:
                print(f"  [FAIL] Found {len(report.remaining_findings)} blacklisted string(s):")
                for item in report.remaining_findings[:30]:
                    print(f"    - {item['offset']} ({item['encoding']}): {item['matched']!r}")
                if len(report.remaining_findings) > 30:
                    print(f"    ... and {len(report.remaining_findings) - 30} more")
            else:
                print("  [ OK ] Zero blacklisted ASCII/UTF-16LE hypervisor strings detected.")
            if report.checksum_errors:
                print(f"  [FAIL] Found {len(report.checksum_errors)} checksum error(s):")
                for err in report.checksum_errors:
                    print(f"    - {err}")
            else:
                print("  [ OK ] All detected ACPI / EFI FV / FFS / Option ROM checksums valid.")
        return 0 if (not report.remaining_findings and not report.checksum_errors) else 1

    # Validate ACPI fixed-width parameters
    try:
        acpi_oem6 = validate_fixed_ascii(args.acpi_oem, 6, "--acpi-oem")
        acpi_tbl8 = validate_fixed_ascii(args.acpi_table_id, 8, "--acpi-table-id")
        acpi_creat4 = validate_fixed_ascii(args.acpi_creator, 4, "--acpi-creator")
        # Validate printable ASCII on vendor/product/bios-vendor
        validate_fixed_ascii(args.vendor, 64, "--vendor")
        validate_fixed_ascii(args.product, 64, "--product")
        validate_fixed_ascii(args.bios_vendor, 64, "--bios-vendor")
    except ValueError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    if not args.dry_run and not args.output:
        print("[ERROR] Specify --output <path> (or use --dry-run / --verify).", file=sys.stderr)
        return 2

    buf = bytearray(raw_data)
    modified_offsets: List[int] = []

    # Pre-capture all valid uncompressed ACPI table spans BEFORE any patching
    # (so Step 2 AML payload edits inside DSDT/SSDT are properly re-checksummed)
    captured_acpi_tables = find_uncompressed_acpi_tables(raw_data)

    # Step 1: Patch uncompressed ACPI headers (strict 6B/8B/4B)
    acpi_hdr_offsets = patch_acpi_tables(
        buf, captured_acpi_tables, acpi_oem6, acpi_tbl8, acpi_creat4, report
    )
    modified_offsets.extend(acpi_hdr_offsets)

    # Step 2: Patch embedded ASCII and UTF-16LE strings strictly preserving exact byte lengths
    rules = build_replacement_rules(
        vendor=args.vendor,
        product=args.product,
        bios_vendor=args.bios_vendor,
        acpi_oem6=acpi_oem6,
    )
    str_offsets = patch_strings_in_place(buf, rules, args.pad_mode, report)
    modified_offsets.extend(str_offsets)

    # Step 3a: Recompute ACPI 8-bit checksums for ALL captured ACPI tables touched by Step 1 or Step 2
    if modified_offsets and captured_acpi_tables:
        acpi_csum_offsets = recompute_acpi_checksums(
            buf, captured_acpi_tables, modified_offsets, report
        )
        modified_offsets.extend(acpi_csum_offsets)

    # Step 3b: Recompute outer EFI FFS checksums & legacy Option ROM checksums where touched
    if modified_offsets:
        recompute_efi_ffs_checksums(buf, modified_offsets, report)
        recompute_option_rom_checksum(buf, modified_offsets, report)

    # Hard invariant: binary size must NEVER change
    if len(buf) != orig_len:
        print(
            f"[FATAL] Binary size changed ({orig_len} -> {len(buf)}); aborting write!",
            file=sys.stderr,
        )
        return 3

    # Post-patch verification on the in-memory patched image
    verify_rom(bytes(buf), report)

    if not args.dry_run:
        out_path = Path(args.output)
        same_file = out_path.exists() and (out_path.resolve() == in_path.resolve())
        if out_path.exists() and (args.backup or same_file):
            bak_path = out_path.with_suffix(out_path.suffix + ".bak")
            shutil.copy2(out_path, bak_path)
            if not args.json:
                print(f"[ OK ] Backup created: {bak_path}")
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(bytes(buf))

    if args.json:
        print(format_report_json(report))
    else:
        mode = "DRY-RUN" if args.dry_run else "PATCHED"
        print(f"[{mode}] Input: {in_path} ({orig_len} bytes, length invariant preserved)")
        if not args.dry_run:
            print(f"[{mode}] Output: {args.output}")
        print(f"[{mode}] Applied {len(report.patches)} length-preserving patch(es), {len(report.checksums)} checksum update(s).")
        for p in report.patches[:25]:
            print(
                f"  - 0x{p.offset:08X} ({p.length}B, {p.encoding}, {p.category}): "
                f"{p.original_preview!r} -> {p.replacement_preview!r}"
            )
        if len(report.patches) > 25:
            print(f"  ... and {len(report.patches) - 25} more patch(es)")
        for c in report.checksums:
            state = "OK" if c.valid_after else "INVALID"
            print(
                f"  [CSUM:{state}] {c.kind} @ 0x{c.offset:08X} ({c.length}B): "
                f"0x{c.old_checksum:X} -> 0x{c.new_checksum:X} ({c.detail})"
            )
        for w in report.compression_warnings:
            print(f"  [WARN] {w}")
        if report.remaining_findings:
            print(f"  [WARN] {len(report.remaining_findings)} blacklisted string(s) still remain after patch.")
        if report.checksum_errors:
            print(f"  [FAIL] {len(report.checksum_errors)} checksum error(s) detected!")

    return 0 if not report.checksum_errors else 1


if __name__ == "__main__":
    sys.exit(main())

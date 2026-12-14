#!/usr/bin/env python3
"""Patch OVMF edk2-x86_64-code.fd LZMA firmware volume for maximum AvyVM stealth.

Applies five deterministic, byte-verified patches inside the compressed
FVMAIN_COMPACT DXEFV volume, then recompresses with LZMA_ALONE and updates the
outer UEFI FFS/section headers + FFS header checksum cleanly:

1. FirmwareVendor (BdsDxe, SmbiosPlatformDxe, Shell):
   UTF-16LE "EDK II" -> "INSYDE" (fixes SystemBiosVersion = "INSYDE - 10000").
2. ACPI OEM / Table IDs (AcpiTableDxe, BootGraphicsResourceTableDxe, TdTcg2Dxe, TcgDxe):
   "EDK2    " -> "ACRPRDCT" (or "ACRS    " with adjusted GCC `sub rax, imm32`
   delta so OemRevision=2 and CreatorId="    " remain exact) and BGRT OEMID
   "INTEL " -> "ACRSYS" (fixes vm-audit FW-04 BGRT.OEMID="EDK2").
3. LogoDxe HII 256-color palette:
   Remaps the TianoCore orange/blue/white logo palette to dark matte-graphite
   monochrome (changes the BGRT BMP pixel hash; fixes VMAware BOOT_LOGO while
   keeping a valid ACPI BGRT table).
4. QemuVideoDxe PCI ID table (gQemuVideoCardList):
   Pairs with custom QEMU hw/display/vga-pci.c by remapping the two Bochs VGA
   entries (0x1234:0x1111) to Intel UHD Graphics 630 (0x8086:0x3e9b) and
   replacing "QEMU Standard VGA" with "Intel UHD 630 VGA" so UEFI GOP stays at
   1920x1080 while eliminating PCI 1234:1111 from vm-audit HW-01.
"""
from __future__ import annotations

import argparse
import lzma
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path


def patch_exact(buf: bytearray, old: bytes, new: bytes, expected_count: int, label: str) -> None:
    assert len(old) == len(new), f"{label}: length mismatch {len(old)} != {len(new)}"
    count = buf.count(old)
    if count != expected_count:
        raise RuntimeError(f"{label}: expected {expected_count} matches, found {count}")
    pos = 0
    for _ in range(count):
        idx = buf.index(old, pos)
        buf[idx : idx + len(new)] = new
        pos = idx + len(new)
    print(f"[OK] {label}: patched {count} occurrence(s)")


def compute_ffs_header_checksum(hdr24: bytearray) -> int:
    # UEFI PI spec: 8-bit sum of header bytes 0..23 excluding data_csum (17) and state (23) == 0
    total = 0
    for i in range(23):
        if i in (16, 17):
            continue
        total = (total + hdr24[i]) & 0xFF
    return (-total) & 0xFF


def patch_ovmf(src_path: Path, dst_path: Path) -> None:
    orig = src_path.read_bytes()
    fv_len = struct.unpack_from("<Q", orig, 0x20)[0]
    ffs_off = 0x78
    sec_off = 0x90
    sec_size = int.from_bytes(orig[sec_off : sec_off + 3], "little")
    sec_type = orig[sec_off + 3]
    if sec_type != 0x02:
        raise RuntimeError(f"Unexpected section type at 0x90: 0x{sec_type:02x}")

    lz_start = sec_off + 24
    lz_end = sec_off + sec_size
    lz_props = orig[lz_start : lz_start + 5]
    raw_decomp = lzma.decompress(orig[lz_start:lz_end], format=lzma.FORMAT_ALONE)
    buf = bytearray(raw_decomp)
    print(f"[INFO] Decompressed FVMAIN_COMPACT: {lz_end - lz_start:,} -> {len(buf):,} bytes (props={lz_props.hex()})")

    # 1. FirmwareVendor UTF-16LE "EDK II" -> "INSYDE"
    patch_exact(
        buf,
        "EDK II".encode("utf-16le"),
        "INSYDE".encode("utf-16le"),
        expected_count=3,
        label="FirmwareVendor UTF-16LE (EDK II -> INSYDE)",
    )

    # 2a. BootGraphicsResourceTableDxe + TdTcg2Dxe:
    # GCC emitted: mov rax, "EDK2    " ; ... ; sub rax, 0x324B4443 (-> 0x2020202000000002)
    # Replace with: mov rax, "ACRS    " ; ... ; sub rax, 0x5352433F (-> 0x2020202000000002)
    old_bgrt_mov = b"\x48\xb8EDK2    "
    new_bgrt_mov = b"\x48\xb8ACRS    "
    patch_exact(buf, old_bgrt_mov, new_bgrt_mov, expected_count=3, label="DXE mov rax, EDK2 -> ACRS")

    old_sub = b"\x48\x2dCDK2"  # sub rax, 0x324b4443
    new_sub = b"\x48\x2d\x3fCRS"  # sub rax, 0x5352433f
    patch_exact(buf, old_sub, new_sub, expected_count=2, label="BGRT/TdTcg2 sub rax delta")

    # 2b. AcpiTableDxe: mov r12, "EDK2    " -> "ACRPRDCT"
    patch_exact(
        buf,
        b"\x49\xbcEDK2    ",
        b"\x49\xbcACRPRDCT",
        expected_count=1,
        label="AcpiTableDxe mov r12, EDK2 -> ACRPRDCT",
    )

    # 2c. BootGraphicsResourceTableDxe PcdAcpiDefaultOemId: "INTEL " -> "ACRSYS"
    bgrt_oem_marker = b"\x00\x00\x00INTEL \x00\x66\x2e\x0f\x1f"
    bgrt_oem_new = b"\x00\x00\x00ACRSYS\x00\x66\x2e\x0f\x1f"
    patch_exact(buf, bgrt_oem_marker, bgrt_oem_new, expected_count=2, label="BGRT/TdTcg2 OemId INTEL -> ACRSYS")

    # 3. LogoDxe HII 256-color palette (768 bytes starting right after 01 00 00 03 at 0x31e9c9)
    pal_hdr = bytes.fromhex("01000003ffffff0055ff441201dacfcc")
    pal_idx = buf.find(pal_hdr)
    if pal_idx < 0:
        raise RuntimeError("Could not locate LogoDxe HII palette signature")
    pal_data_off = pal_idx + 4  # 768 bytes = 256 RGB triplets
    # Color 0 stays pure black (background); colors 1..255 become clean dark monochrome
    new_pal = bytearray(768)
    new_pal[0:3] = b"\x00\x00\x00"
    for i in range(1, 256):
        # Smooth dark matte-graphite gradient (values 14..38) -> completely distinct BMP hash
        v = 14 + (i % 25)
        new_pal[i * 3 : i * 3 + 3] = bytes((v, v, v))
    buf[pal_data_off : pal_data_off + 768] = new_pal
    print(f"[OK] LogoDxe HII palette @ {hex(pal_data_off)}: remapped 256 RGB entries to matte-graphite")

    # 4. QemuVideoDxe gQemuVideoCardList: 0x1234:0x1111 -> 0x8086:0x3e9b (Intel UHD 630)
    patch_exact(
        buf,
        b"\x34\x12\x11\x11\x00\x00\x04\x00",
        b"\x86\x80\x9b\x3e\x00\x00\x04\x00",
        expected_count=2,
        label="QemuVideoDxe Bochs VGA PCI ID (1234:1111 -> 8086:3e9b)",
    )
    patch_exact(
        buf,
        "QEMU Standard VGA".encode("utf-16le"),
        "Intel UHD 630 VGA".encode("utf-16le"),
        expected_count=2,
        label="QemuVideoDxe adapter name UTF-16LE",
    )

    # Recompress with Igor Pavlov's 7-Zip LZMA encoder (non-EOS raw stream matching
    # EDK2 LzmaCompress / LzmaCustomDecompressLib: props=0x5d [lc=3,lp=0,pb=2], 16 MiB dict)
    seven_zip = shutil.which("7z") or r"C:\Program Files\7-Zip\7z.exe"
    if not Path(seven_zip).is_file():
        raise RuntimeError(f"7-Zip executable not found at {seven_zip}")
    dict_size = 1 << 24  # 16 MiB (exact match to original 5d 00 00 00 01)
    with tempfile.TemporaryDirectory() as td:
        raw_in = Path(td) / "fvmain.bin"
        arc_7z = Path(td) / "fvmain.7z"
        raw_in.write_bytes(buf)
        subprocess.run(
            [seven_zip, "a", "-t7z", "-m0=LZMA:d=16m:lc=3:lp=0:pb=2", "-mhc=off", str(arc_7z), str(raw_in)],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        raw7z = arc_7z.read_bytes()
        if raw7z[:6] != b"7z\xbc\xaf\x27\x1c":
            raise RuntimeError("Unexpected 7z archive header")
        next_hdr_off = struct.unpack_from("<Q", raw7z, 12)[0]
        raw_stream = raw7z[32 : 32 + next_hdr_off]
    comp = struct.pack("<BIQ", 0x5D, dict_size, len(buf)) + raw_stream

    # Round-trip verify before writing!
    rt = lzma.decompress(comp, format=lzma.FORMAT_ALONE)
    if rt != bytes(buf):
        raise RuntimeError("LZMA round-trip verification failed!")

    new_sec_size = 24 + len(comp)
    new_ffs_size = 24 + new_sec_size
    max_ffs_capacity = fv_len - ffs_off
    if new_ffs_size > max_ffs_capacity:
        raise RuntimeError(f"Recompressed FFS ({new_ffs_size}) exceeds outer FV capacity ({max_ffs_capacity})")

    out = bytearray(orig)
    # Fill outer FV payload area with 0xFF (UEFI erased flash state)
    out[ffs_off : fv_len] = b"\xff" * (fv_len - ffs_off)

    # Rebuild outer FFS header (24 bytes)
    ffs_hdr = bytearray(orig[ffs_off : ffs_off + 24])
    ffs_hdr[20:23] = new_ffs_size.to_bytes(3, "little")
    ffs_hdr[16] = compute_ffs_header_checksum(ffs_hdr)
    out[ffs_off : ffs_off + 24] = ffs_hdr

    # Rebuild GUID-defined LZMA section header (24 bytes)
    sec_hdr = bytearray(orig[sec_off : sec_off + 24])
    sec_hdr[0:3] = new_sec_size.to_bytes(3, "little")
    out[sec_off : sec_off + 24] = sec_hdr

    # Write recompressed LZMA payload
    out[lz_start : lz_start + len(comp)] = comp

    dst_path.write_bytes(out)
    print(f"[OK] Wrote stealth OVMF firmware: {dst_path} ({len(out):,} bytes, LZMA={len(comp):,} bytes, hdr_csum=0x{ffs_hdr[16]:02x})")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("src", type=Path, help="Input pristine edk2-x86_64-code.fd")
    ap.add_argument("dst", type=Path, help="Output patched edk2-x86_64-code.fd")
    args = ap.parse_args()
    patch_ovmf(args.src, args.dst)
    return 0


if __name__ == "__main__":
    sys.exit(main())

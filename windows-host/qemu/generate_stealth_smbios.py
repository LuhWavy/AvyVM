#!/usr/bin/env python3
"""Generate DMTF SMBIOS 3.0 binary structure files for QEMU -smbios file=... injection.

Produces 37 realistic Acer Predator PH315-52 OEM SMBIOS structures (Types 7, 8, 9,
11, 12, 20, 22, 26, 27, 28, 39, 41) using non-colliding handles outside QEMU's
built-in ranges. Zero VM/hypervisor strings.
"""
from __future__ import annotations

import argparse
import shutil
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_OUT_DIR = HERE / 'smbios'

BLACKLIST = (b'qemu', b'bochs', b'bxpc', b'vbox', b'vmware', b'virtio', b'red hat', b'edk ii', b'ovmf', b'seabios')


def pack_smbios_struct(stype: int, handle: int, body: bytes, strings: list[str]) -> bytes:
    """Pack a single DMTF SMBIOS structure: header + formatted body + string table + double NUL."""
    length = 4 + len(body)
    header = struct.pack('<BBH', stype, length, handle)
    if strings:
        str_blob = b''.join(s.encode('ascii') + b'\x00' for s in strings) + b'\x00'
    else:
        str_blob = b'\x00\x00'
    raw = header + body + str_blob
    low = raw.lower()
    for tok in BLACKLIST:
        if tok in low:
            raise ValueError(f'Blacklisted token {tok!r} found in SMBIOS Type {stype}')
    return raw


def verify_smbios_blob(raw: bytes) -> tuple[int, int, int]:
    """Validate structure boundaries matching Al-Khaser handle_one_table()."""
    if len(raw) < 6:
        raise ValueError(f'Blob too short: {len(raw)} bytes')
    stype, length, handle = struct.unpack('<BBH', raw[:4])
    if length < 4 or length > len(raw) - 2:
        raise ValueError(f'Invalid structure length {length} for total size {len(raw)}')
    pos = length
    while pos + 1 < len(raw):
        if raw[pos] == 0 and raw[pos + 1] == 0:
            consumed = pos + 2
            if consumed != len(raw):
                raise ValueError(f'Trailing bytes after double-NUL: consumed={consumed}, total={len(raw)}')
            return stype, handle, consumed
        pos += 1
    raise ValueError(f'Missing double-NUL terminator in Type {stype} handle 0x{handle:04x}')


def build_type7(handle: int, socket: str, level: int, max_kb: int, inst_kb: int, cache_type: int, assoc: int) -> bytes:
    # SMBIOS 2.1 Type 7 (19 bytes total -> 15 bytes body)
    # Cache Configuration: bit7=1 (Enabled), bits 9:8=01 (Write-Back), bits 2:0=(level-1)
    cfg = 0x0180 | ((level - 1) & 0x07)
    body = struct.pack(
        '<BHHHHHBBB',
        1,          # Socket Designation (str 1)
        cfg,        # Cache Configuration
        max_kb,     # Maximum Cache Size
        inst_kb,    # Installed Size
        0x0020,     # Supported SRAM Type (Synchronous)
        0x0020,     # Current SRAM Type (Synchronous)
        0,          # Cache Speed
        0x05,       # Error Correction Type (Single-bit ECC)
        cache_type, # System Cache Type (3=Inst, 4=Data, 5=Unified)
    ) + struct.pack('<B', assoc)
    assert len(body) == 15
    return pack_smbios_struct(7, handle, body, [socket])


def build_type8(handle: int, internal_ref: str, ext_ref: str, ext_conn: int, port_type: int) -> bytes:
    # SMBIOS Type 8 (9 bytes total -> 5 bytes body)
    body = struct.pack('<BBBBB', 1, 0x00, 2, ext_conn, port_type)
    assert len(body) == 5
    return pack_smbios_struct(8, handle, body, [internal_ref, ext_ref])


def build_type9(handle: int, designation: str, slot_type: int, bus_width: int, usage: int,
                slot_len: int, slot_id: int) -> bytes:
    # SMBIOS 2.6+ Type 9 (17 bytes total -> 13 bytes body)
    body = struct.pack(
        '<BBBBBHBBHBB',
        1,          # Slot Designation (str 1)
        slot_type,
        bus_width,
        usage,
        slot_len,
        slot_id,
        0x04,       # Slot Characteristics 1 (3.3V)
        0x01,       # Slot Characteristics 2 (PME#)
        0xFFFF,     # Segment Group Number (not applicable/root)
        0xFF,       # Bus Number
        0xFF,       # Device/Function Number
    )
    assert len(body) == 13
    return pack_smbios_struct(9, handle, body, [designation])


def build_type11(handle: int, strings: list[str]) -> bytes:
    body = struct.pack('<B', len(strings))
    assert len(body) == 1
    return pack_smbios_struct(11, handle, body, strings)


def build_type12(handle: int, strings: list[str]) -> bytes:
    body = struct.pack('<B', len(strings))
    assert len(body) == 1
    return pack_smbios_struct(12, handle, body, strings)


def build_type20(handle: int, start_kb: int, end_kb: int, mem_dev_handle: int, mem_arr_map_handle: int) -> bytes:
    # SMBIOS 2.7+ Type 20 (35 bytes total -> 31 bytes body)
    body = struct.pack(
        '<IIHHBBBQQ',
        start_kb,
        end_kb,
        mem_dev_handle,
        mem_arr_map_handle,
        1,  # Partition Row Position
        0,  # Interleave Position
        0,  # Interleaved Data Depth
        0,  # Extended Starting Address
        0,  # Extended Ending Address
    )
    assert len(body) == 31
    return pack_smbios_struct(20, handle, body, [])


def build_type22(handle: int) -> bytes:
    # SMBIOS 2.2+ Type 22 (26 bytes total -> 22 bytes body)
    body = struct.pack(
        '<BBBBBBHBBHHBBI',
        1,      # Location
        2,      # Manufacturer
        3,      # Manufacture Date
        4,      # Serial Number
        5,      # Device Name
        0x06,   # Device Chemistry (Lithium-ion)
        58750,  # Design Capacity (mWh)
        0,      #Wait: Design Voltage is H (WORD), fixed below
        0, 0, 0, 0, 0, 0,
    ) if False else None
    body = struct.pack(
        '<BBBBBBHHBBHHBBI',
        1,      # Location
        2,      # Manufacturer
        3,      # Manufacture Date
        4,      # Serial Number
        5,      # Device Name
        0x06,   # Device Chemistry (Lithium-ion)
        58750,  # Design Capacity (mWh)
        15400,  # Design Voltage (mV)
        6,      # SBDS Version Number
        2,      # Maximum Error in Battery Data (%)
        0x14A2, # SBDS Serial Number
        0x4E85, # SBDS Manufacture Date
        7,      # SBDS Device Chemistry
        1,      # Design Capacity Multiplier
        0,      # OEM-specific
    )
    assert len(body) == 22
    return pack_smbios_struct(22, handle, body, [
        'Primary Battery Bay',
        'SMP-LGC',
        '06/18/2020',
        '14A2-AP18E8M',
        'AP18E8M',
        '1.1',
        'LION',
    ])


def build_type26(handle: int, desc: str, loc_status: int, max_mv: int, min_mv: int, nominal_mv: int) -> bytes:
    # SMBIOS Type 26 (22 bytes total -> 18 bytes body)
    body = struct.pack(
        '<BBHHHHHIH',
        1,          # Description (str 1)
        loc_status, # Location & Status
        max_mv,
        min_mv,
        10,         # Resolution (1.0 mV)
        50,         # Tolerance (50 mV)
        100,        # Accuracy (1.00%)
        0,          # OEM-defined
        nominal_mv,
    )
    assert len(body) == 18
    return pack_smbios_struct(26, handle, body, [desc])


def build_type27(handle: int, temp_probe_handle: int, dev_type_status: int, nominal_rpm: int, desc: str) -> bytes:
    # SMBIOS 2.7+ Type 27 (15 bytes total -> 11 bytes body)
    body = struct.pack(
        '<HBBIHB',
        temp_probe_handle,
        dev_type_status,
        1,              # Cooling Unit Group
        0,              # OEM-defined
        nominal_rpm,    # Nominal Speed (RPM)
        1,              # Description (str 1)
    )
    assert len(body) == 11
    return pack_smbios_struct(27, handle, body, [desc])


def build_type28(handle: int, desc: str, loc_status: int, max_dC: int, min_dC: int, nominal_dC: int) -> bytes:
    # SMBIOS Type 28 (22 bytes total -> 18 bytes body)
    body = struct.pack(
        '<BBHHHHHIH',
        1,          # Description (str 1)
        loc_status, # Location & Status
        max_dC,     # 0.1 C units
        min_dC,     # 0.1 C units
        100,        # Resolution
        10,         # Tolerance (1.0 C)
        100,        # Accuracy (1.00%)
        0,          # OEM-defined
        nominal_dC, # Nominal Value (0.1 C units)
    )
    assert len(body) == 18
    return pack_smbios_struct(28, handle, body, [desc])


def build_type39(handle: int) -> bytes:
    # SMBIOS Type 39 (22 bytes total -> 18 bytes body)
    body = struct.pack(
        '<BBBBBBBBHHHHH',
        1,      # Power Unit Group
        1,      # Location
        2,      # Device Name
        3,      # Manufacturer
        4,      # Serial Number
        5,      # Asset Tag Number
        6,      # Model Part Number
        7,      # Revision Level
        180,    # Max Power Capacity (W)
        0x10C3, # Power Supply Characteristics
        0xFFFF, # Input Voltage Probe Handle
        0xFFFF, # Cooling Device Handle
        0xFFFF, # Input Current Probe Handle
    )
    assert len(body) == 18
    return pack_smbios_struct(39, handle, body, [
        'External DC-In',
        'ADP-180MB K',
        'Delta Electronics',
        'DEL180W0942A1',
        'System Power Brick',
        'KP.18001.002',
        'Rev 1.0',
    ])


def build_type41(handle: int, ref_des: str, dev_type: int, instance: int, bus: int, devfn: int) -> bytes:
    # SMBIOS 2.6+ Type 41 (11 bytes total -> 7 bytes body)
    body = struct.pack(
        '<BBBHBB',
        1,          # Reference Designation (str 1)
        dev_type,   # bit 7 enabled (0x80) | type
        instance,
        0,          # Segment Group Number
        bus,
        devfn,
    )
    assert len(body) == 7
    return pack_smbios_struct(41, handle, body, [ref_des])


def generate_all(out_dir: Path, clean: bool = True, memory_mb: int = 8192, cores: int = 6, l3_kb: int = 12288) -> list[Path]:
    if clean and out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # Scale L1/L2 caches proportionally to core count (32KB L1i + 32KB L1d + 256KB L2 per core)
    l1_kb = max(64, cores * 32)
    l2_kb = max(512, cores * 256)

    # Type 20 memory map: Q35 maps low 2 GiB (0..2097151 KB) below PCI hole, remainder above 4 GiB (4194304 KB)
    low_mb = min(memory_mb, 2048)
    high_mb = max(0, memory_mb - low_mb)
    low_end_kb = low_mb * 1024 - 1
    high_end_kb = 4194304 + high_mb * 1024 - 1

    entries: list[tuple[str, bytes]] = [
        # Type 7: CPU L1/L2/L3 caches (matched to spoofed Coffee Lake / Kaby Lake SKU)
        ('t07_01_l1i.bin', build_type7(0x0700, 'L1 Cache', 1, l1_kb, l1_kb, 0x03, 0x07)),
        ('t07_02_l1d.bin', build_type7(0x0701, 'L1 Cache', 1, l1_kb, l1_kb, 0x04, 0x07)),
        ('t07_03_l2.bin',  build_type7(0x0702, 'L2 Cache', 2, l2_kb, l2_kb, 0x05, 0x05)),
        ('t07_04_l3.bin',  build_type7(0x0703, 'L3 Cache', 3, l3_kb, l3_kb, 0x05, 0x08)),

        # Type 8: Motherboard / Laptop Port Connectors
        ('t08_01_usb1.bin',   build_type8(0x0800, 'JUSB1', 'USB 3.1 Gen1 Port 1', 0x12, 0x10)),
        ('t08_02_usb2.bin',   build_type8(0x0801, 'JUSB2', 'USB 3.1 Gen1 Port 2', 0x12, 0x10)),
        ('t08_03_usb3.bin',   build_type8(0x0802, 'JUSB3', 'USB 3.1 Gen1 Port 3', 0x12, 0x10)),
        ('t08_04_usbc.bin',   build_type8(0x0803, 'JUSBC1', 'USB 3.1 Gen2 Type-C', 0x12, 0x10)),
        ('t08_05_hdmi.bin',   build_type8(0x0804, 'JHDMI1', 'HDMI 2.0b Output', 0xFF, 0x1C)),
        ('t08_06_mdp.bin',    build_type8(0x0805, 'JMDP1', 'Mini DisplayPort 1.4', 0xFF, 0x1C)),
        ('t08_07_lan.bin',    build_type8(0x0806, 'JLAN1', 'RJ-45 Gigabit LAN', 0x0B, 0x1F)),
        ('t08_08_audio.bin',  build_type8(0x0807, 'JAUD1', '3.5mm Headset Combo Jack', 0x1F, 0x1D)),
        ('t08_09_sata.bin',   build_type8(0x0808, 'JSATA1', '2.5-inch SATA III Bay', 0x22, 0x20)),
        ('t08_10_power.bin',  build_type8(0x0809, 'JDCIN1', 'DC Power Jack', 0xFF, 0xFF)),

        # Type 9: System Slots
        ('t09_01_pcie_gpu.bin', build_type9(0x0910, 'PEG0', 0xA5, 0x0D, 0x04, 0x04, 1)),
        ('t09_02_m2_nvme1.bin', build_type9(0x0911, 'M2_SSD1', 0xB1, 0x0A, 0x04, 0x03, 2)),
        ('t09_03_m2_nvme2.bin', build_type9(0x0912, 'M2_SSD2', 0xB1, 0x0A, 0x03, 0x03, 3)),
        ('t09_04_m2_wlan.bin',  build_type9(0x0913, 'M2_WLAN', 0xB0, 0x08, 0x04, 0x03, 4)),

        # Type 11 & Type 12: OEM strings & System Config Options
        ('t11_oem_strings.bin', build_type11(0x0E10, ['Acer System', 'PH315-52-78VL', 'Covini_CFS'])),
        ('t12_sys_config.bin',  build_type12(0x0C00, ['BIOS Recovery: F2 Setup / F12 Boot Menu'])),

        # Type 20: Memory Device Mapped Address (dynamically matched to guest RAM)
        ('t20_01_low.bin',  build_type20(0x1400, 0, low_end_kb, 0x1100, 0x1300)),
        *( [('t20_02_high.bin', build_type20(0x1401, 4194304, high_end_kb, 0x1100, 0x1301))] if high_mb > 0 else [] ),

        # Type 22: Portable Battery
        ('t22_battery.bin', build_type22(0x1600)),

        # Type 26: Voltage Probes (Location: 0x63 Processor OK, 0x6A Motherboard OK, 0x67 Power Unit OK)
        ('t26_01_vcore.bin', build_type26(0x1A00, 'CPU VCore Voltage Probe', 0x63, 1450, 600, 1050)),
        ('t26_02_3v3.bin',   build_type26(0x1A01, 'System +3.3V Rail', 0x6A, 3600, 3000, 3310)),
        ('t26_03_12v.bin',   build_type26(0x1A02, 'System +12V Rail', 0x67, 12600, 11400, 12050)),

        # Type 28: Temperature Probes (must precede/pair with Type 27 handles 0x1C00/0x1C01)
        ('t28_01_cpu.bin', build_type28(0x1C00, 'CPU Package Thermal Sensor', 0x63, 1000, 0, 440)),
        ('t28_02_gpu.bin', build_type28(0x1C01, 'System Board Thermal Sensor', 0x6A, 950, 0, 410)),
        ('t28_03_vrm.bin', build_type28(0x1C02, 'PCH / VRM Thermal Sensor', 0x6A, 950, 0, 430)),

        # Type 27: Cooling Devices (0x63 = OK + Fan)
        ('t27_01_cpufan.bin', build_type27(0x1B00, 0x1C00, 0x63, 2800, 'CPU AeroBlade 3D Fan')),
        ('t27_02_gpufan.bin', build_type27(0x1B01, 0x1C01, 0x63, 2600, 'System Exhaust Fan')),

        # Type 39: System Power Supply
        ('t39_psu.bin', build_type39(0x2700)),

        # Type 41: Onboard Devices Extended Information
        ('t41_01_igpu.bin',  build_type41(0x2910, 'Onboard Intel UHD Graphics 630', 0x83, 1, 0, 0x08)),
        ('t41_02_audio.bin', build_type41(0x2911, 'Realtek High Definition Audio', 0x87, 1, 0, 0xD8)),
        ('t41_03_lan.bin',   build_type41(0x2912, 'Intel Gigabit Network Connection', 0x85, 1, 0, 0x18)),
        ('t41_04_wlan.bin',  build_type41(0x2913, 'Intel Wireless-AC 9560', 0x85, 2, 0, 0xA3)),
        ('t41_05_sata.bin',  build_type41(0x2914, 'Intel AHCI SATA Controller', 0x88, 1, 0, 0xFA)),
    ]

    written: list[Path] = []
    seen_handles: set[int] = set()
    for fname, raw in entries:
        stype, handle, consumed = verify_smbios_blob(raw)
        if handle in seen_handles:
            raise ValueError(f'Duplicate handle 0x{handle:04x} in {fname}')
        seen_handles.add(handle)
        p = out_dir / fname
        p.write_bytes(raw)
        written.append(p)
        _ = (stype, consumed)
    (out_dir / '.profile_sig').write_text(f'{memory_mb}:{cores}:{l3_kb}\n', encoding='ascii')
    return written


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument('--memory', type=int, default=8192, help='Guest RAM in MiB (default 8192).')
    parser.add_argument('--cores', type=int, default=6, help='Physical CPU cores (default 6).')
    parser.add_argument('--l3-kb', type=int, default=12288, help='L3 cache size in KiB (default 12288).')
    parser.add_argument('--no-clean', action='store_true')
    args = parser.parse_args()

    files = generate_all(args.out_dir, clean=not args.no_clean, memory_mb=args.memory, cores=args.cores, l3_kb=args.l3_kb)
    print(f'[OK] Generated and validated {len(files)} SMBIOS binary structures in {args.out_dir} ({args.memory} MiB, {args.cores}C, L3={args.l3_kb} KiB)')
    return 0


if __name__ == '__main__':
    sys.exit(main())

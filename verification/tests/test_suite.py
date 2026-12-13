#!/usr/bin/env python3
"""
Automated Code Quality, Build, Functional & Runtime Verification Suite
for the Undetected Stealth VM project.

Covers all 4 Wave 2 engineering deliverables:
  1. PowerShell 5.1 AST & Compatibility Audit (windows-host/, guest-hardening/, verification/)
  2. Python Syntax & Functional Unit Tests (patch-qemu-source.py, patch-edk2-ovmf.py,
     patch-kvm-kernel.py, patch_vmware_rom.py) against synthetic mock source trees & ROM binaries
  3. Libvirt XML Validation (kvm-qemu/templates/*.xml)
  4. Bash Script Hygiene (kvm-qemu/scripts/*.sh: pure LF, valid shebang, set -euo pipefail)
  5. Live Binary & Read-Only Runtime Verification (vm-audit.exe + PS 5.1 read-only scripts)

Run:
    python verification/tests/test_suite.py
    python verification/tests/test_suite.py -v
"""

from __future__ import annotations

import hashlib
import json
import os
import py_compile
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Tuple

REPO_ROOT = Path(__file__).resolve().parents[2]
KVM_DIR = REPO_ROOT / "kvm-qemu"
WINHOST_DIR = REPO_ROOT / "windows-host"
GUEST_DIR = REPO_ROOT / "guest-hardening"
VERIFY_DIR = REPO_ROOT / "verification"
VM_AUDIT_EXE = VERIFY_DIR / "build" / "vm-audit.exe"


def run_cmd(
    args: List[str],
    cwd: Path = REPO_ROOT,
    timeout: int = 60,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def hash_tree(root: Path) -> Dict[str, str]:
    digests: Dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            rel = p.relative_to(root).as_posix()
            digests[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return digests


def build_acpi_table(
    sig: bytes,
    oem_id: bytes,
    oem_table_id: bytes,
    creator_id: bytes,
    payload: bytes = b"\x00" * 32,
) -> bytes:
    """Build a valid uncompressed ACPI table with 36-byte DESCRIPTION_HEADER and 8-bit checksum."""
    assert len(sig) == 4
    assert len(oem_id) == 6
    assert len(oem_table_id) == 8
    assert len(creator_id) == 4
    total_len = 36 + len(payload)
    header = bytearray(
        struct.pack(
            "<4sIBB6s8sI4sI",
            sig,
            total_len,
            2,            # revision
            0,            # checksum placeholder
            oem_id,
            oem_table_id,
            1,            # oem_revision
            creator_id,
            1,            # creator_revision
        )
    )
    table = bytearray(header + payload)
    table[9] = (-sum(table)) & 0xFF
    assert sum(table) % 256 == 0
    return bytes(table)


def build_legacy_option_rom(body: bytes, size_blocks: int = 4) -> bytes:
    """Build a valid Legacy Option ROM (0x55 0xAA header, size in 512B blocks, 8-bit checksum)."""
    total_len = size_blocks * 512
    assert total_len >= 3 + len(body) + 1
    rom = bytearray(total_len)
    rom[0] = 0x55
    rom[1] = 0xAA
    rom[2] = size_blocks
    rom[3 : 3 + len(body)] = body
    rom[-1] = (-sum(rom[:-1])) & 0xFF
    assert sum(rom) % 256 == 0
    return bytes(rom)


def build_efi_fvh_with_ffs(file_data: bytes) -> bytes:
    """Build a minimal valid EFI Firmware Volume (_FVH) containing one checksummed FFS file."""
    fv_header_len = 0x48  # 72 bytes
    ffs_header_len = 24
    ffs_total_len = ffs_header_len + len(file_data)
    fv_total_len = ((fv_header_len + ffs_total_len + 63) // 64) * 64

    # Construct 72-byte EFI_FIRMWARE_VOLUME_HEADER
    fv = bytearray(fv_total_len)
    # ZeroVector [0..15] = 0
    # FileSystemGuid [16..31] = EFI_FIRMWARE_FILE_SYSTEM2_GUID
    fv[16:32] = bytes.fromhex("78e58c8c3d8a1c4f9935896185c32dd3")
    struct.pack_into("<Q", fv, 32, fv_total_len)  # FvLength
    fv[40:44] = b"_FVH"                           # Signature
    struct.pack_into("<I", fv, 44, 0x0004FEFF)    # Attributes
    struct.pack_into("<H", fv, 48, fv_header_len) # HeaderLength
    struct.pack_into("<H", fv, 50, 0)             # Checksum placeholder
    struct.pack_into("<H", fv, 52, 0)             # ExtHeaderOffset
    fv[54] = 0                                    # Reserved
    fv[55] = 2                                    # Revision
    # BlockMap[0]: NumBlocks=1, Length=fv_total_len; BlockMap[1]: 0, 0
    struct.pack_into("<II", fv, 56, 1, fv_total_len)
    struct.pack_into("<II", fv, 64, 0, 0)
    # 16-bit header checksum so sum of uint16 words mod 65536 == 0
    words = struct.unpack_from(f"<{fv_header_len // 2}H", fv, 0)
    fv_csum = (-sum(words)) & 0xFFFF
    struct.pack_into("<H", fv, 50, fv_csum)
    assert sum(struct.unpack_from(f"<{fv_header_len // 2}H", fv, 0)) % 65536 == 0

    # Construct 24-byte EFI_FFS_FILE_HEADER at offset fv_header_len
    ffs_off = fv_header_len
    fv[ffs_off : ffs_off + 16] = bytes.fromhex("11223344556677889900aabbccddeeff")
    fv[ffs_off + 18] = 0x02  # EFI_FV_FILETYPE_FREEFORM
    fv[ffs_off + 19] = 0x40  # FFS_ATTRIB_CHECKSUM
    fv[ffs_off + 20] = ffs_total_len & 0xFF
    fv[ffs_off + 21] = (ffs_total_len >> 8) & 0xFF
    fv[ffs_off + 22] = (ffs_total_len >> 16) & 0xFF
    fv[ffs_off + 23] = 0xF8  # State (EFI_FILE_DATA_VALID)
    fv[ffs_off + 24 : ffs_off + 24 + len(file_data)] = file_data

    # Header checksum excludes byte 16 (Header), byte 17 (File), byte 23 (State)
    hdr_bytes = fv[ffs_off : ffs_off + 24]
    hdr_sum = sum(b for idx, b in enumerate(hdr_bytes) if idx not in (16, 17, 23))
    fv[ffs_off + 16] = (-hdr_sum) & 0xFF
    # Data checksum: 8-bit sum of file data
    fv[ffs_off + 17] = (-sum(file_data)) & 0xFF
    return bytes(fv)


# ==============================================================================
# 1. PowerShell 5.1 AST & Compatibility Audit
# ==============================================================================
class TestPowerShell51Compatibility(unittest.TestCase):
    PS_ROOTS = (WINHOST_DIR, GUEST_DIR, VERIFY_DIR)

    # Known PS 7-only cmdlet parameter patterns (syntax operators ??, &&, ||, ?: are
    # already rejected directly by Windows PowerShell 5.1 Parser::ParseFile)
    PS7_ONLY_PATTERNS = [
        (re.compile(r"ConvertFrom-Json[^\r\n]*-AsHashtable\b", re.IGNORECASE), "ConvertFrom-Json -AsHashtable (PS 6/7 only)"),
        (re.compile(r"ForEach-Object[^\r\n]*-Parallel\b", re.IGNORECASE), "ForEach-Object -Parallel (PS 7 only)"),
        (re.compile(r"\bJoin-String\b", re.IGNORECASE), "Join-String cmdlet (PS 6.2/7 only)"),
        (re.compile(r"\bTest-Json\b", re.IGNORECASE), "Test-Json cmdlet (PS 6.1/7 only)"),
        (re.compile(r"\bGet-Error\b", re.IGNORECASE), "Get-Error cmdlet (PS 7 only)"),
    ]

    def _collect_ps_files(self) -> List[Path]:
        files: List[Path] = []
        for root in self.PS_ROOTS:
            if root.is_dir():
                files.extend(sorted(root.rglob("*.ps1")))
                files.extend(sorted(root.rglob("*.psm1")))
        return files

    def test_required_ps_deliverables_exist(self) -> None:
        required = [
            WINHOST_DIR / "Disable-HostVBS.ps1",
            WINHOST_DIR / "virtualbox" / "Export-HostDMI.ps1",
            WINHOST_DIR / "virtualbox" / "Harden-VirtualBoxVM.ps1",
            WINHOST_DIR / "vmware" / "Harden-VMwareVM.ps1",
            WINHOST_DIR / "hyperv" / "Harden-HyperVVM.ps1",
            GUEST_DIR / "Harden-GuestVM.ps1",
            GUEST_DIR / "Restore-GuestVM.ps1",
            GUEST_DIR / "modules" / "RegistryScrubber.psm1",
            GUEST_DIR / "modules" / "GuestToolsAudit.psm1",
            GUEST_DIR / "modules" / "TimingAndSystem.psm1",
            GUEST_DIR / "modules" / "HumanizeGuest.psm1",
            GUEST_DIR / "modules" / "OptimizeWin10.psm1",
            VERIFY_DIR / "build.ps1",
            VERIFY_DIR / "Run-VMAudit.ps1",
        ]
        missing = [str(p.relative_to(REPO_ROOT)) for p in required if not p.is_file()]
        self.assertEqual(missing, [], f"Missing required PowerShell deliverable(s): {missing}")

    def test_ps51_ast_parse_zero_errors(self) -> None:
        ps_files = self._collect_ps_files()
        self.assertGreaterEqual(len(ps_files), 14, f"Expected >= 14 PS files, found {len(ps_files)}")

        # Run Windows PowerShell 5.1 Parser::ParseFile over all files in a single fast invocation
        ps_list_json = json.dumps([str(p) for p in ps_files])
        ps_script = r"""
$paths = $env:PS_AUDIT_FILES | ConvertFrom-Json
$results = @()
foreach ($path in $paths) {
    $tokens = $null
    $errors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
    $errList = @()
    foreach ($e in $errors) {
        $errList += ("Line {0}: {1}" -f $e.Extent.StartLineNumber, $e.Message)
    }
    $results += [PSCustomObject]@{
        File   = $path
        Errors = $errList
    }
}
$results | ConvertTo-Json -Depth 4 -Compress
"""
        env = dict(**__import__("os").environ)
        env["PS_AUDIT_FILES"] = ps_list_json
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, f"PowerShell AST parser runner failed: {proc.stderr}")
        parsed = json.loads(proc.stdout)
        if isinstance(parsed, dict):
            parsed = [parsed]

        failures: List[str] = []
        for entry in parsed:
            if entry.get("Errors"):
                rel = Path(entry["File"]).relative_to(REPO_ROOT).as_posix()
                failures.append(f"{rel}: {entry['Errors']}")
        self.assertEqual(failures, [], "PowerShell 5.1 AST parse errors:\n" + "\n".join(failures))

    def test_no_ps7_only_cmdlets_or_switches(self) -> None:
        ps_files = self._collect_ps_files()
        violations: List[str] = []
        for p in ps_files:
            rel = p.relative_to(REPO_ROOT).as_posix()
            for lineno, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                stripped = line.lstrip()
                if stripped.startswith("#"):
                    continue
                for pat, desc in self.PS7_ONLY_PATTERNS:
                    if pat.search(line):
                        violations.append(f"{rel}:{lineno}: {desc}")
        self.assertEqual(violations, [], "PS 7-only features detected:\n" + "\n".join(violations))


# ==============================================================================
# 2. Python Syntax & Functional Unit Tests (Mock Source Trees & Mock ROMs)
# ==============================================================================
class TestPythonPatchers(unittest.TestCase):
    PATCHER_QEMU = KVM_DIR / "scripts" / "patch-qemu-source.py"
    PATCHER_EDK2 = KVM_DIR / "scripts" / "patch-edk2-ovmf.py"
    PATCHER_KVM = KVM_DIR / "scripts" / "patch-kvm-kernel.py"
    PATCHER_ROM = WINHOST_DIR / "vmware" / "patch_vmware_rom.py"

    def test_py_compile_all_python_files(self) -> None:
        py_files = [
            self.PATCHER_QEMU,
            self.PATCHER_EDK2,
            self.PATCHER_KVM,
            self.PATCHER_ROM,
            Path(__file__).resolve(),
        ]
        for p in py_files:
            self.assertTrue(p.is_file(), f"Missing Python script: {p}")
            py_compile.compile(str(p), doraise=True)

    # --- Mock QEMU source tree helpers ---
    def _create_mock_qemu_tree(self, root: Path) -> None:
        mock_files = {
            "include/hw/acpi/aml-build.h": (
                '#define ACPI_BUILD_APPNAME6 "BOCHS "\n'
                '#define ACPI_BUILD_APPNAME8 "BXPC    "\n'
            ),
            "hw/acpi/aml-build.c": (
                'void acpi_table_begin(void) {\n'
                '    build_append_padded_str(table->array, "BXPC", 4, \' \');\n'
                '    const char *id = "BOCHS ";\n'
                '}\n'
            ),
            "hw/acpi/core.c": (
                'static const char dfl_hdr[] = "QEMU  ";\n'
                'static const char dfl_tbl[] = "QEMUTABLE";\n'
            ),
            "hw/i386/x86.c": (
                'static void x86_machine_initfn(Object *obj) {\n'
                '    x86ms->oem_id = g_strndup(ACPI_BUILD_APPNAME6, 6);\n'
                '    x86ms->oem_table_id = g_strndup(ACPI_BUILD_APPNAME8, 8);\n'
                '}\n'
            ),
            "hw/i386/acpi-build.c": (
                'static void build_waet(GArray *table_data, BIOSLinker *linker) {}\n'
                'void acpi_build(void) {\n'
                '    acpi_add_table(table_offsets, tables_blob);\n'
                '    build_waet(tables_blob, tables->linker);\n'
                '    if (pcms->fw_cfg) {\n'
                '        Aml *dev = aml_device("FWCF");\n'
                '        aml_append(dev, aml_name_decl("_HID", aml_string("QEMU0002")));\n'
                '    }\n'
                '}\n'
            ),
            "hw/nvram/fw_cfg-acpi.c": (
                'void fw_cfg_add_acpi_dsdt(Aml *scope, FWCfgState *fw_cfg) {\n'
                '    aml_string("QEMU0002");\n'
                '}\n'
            ),
            "hw/smbios/smbios.c": (
                'static void smbios_build_type_0_table(void) {\n'
                '    t->bios_characteristics_extension_bytes[1] = 0x1c;\n'
                '}\n'
                'static void smbios_build_type_3_table(void) {\n'
                '    t->type = 0x01;\n'
                '}\n'
                'static void smbios_build_type_4_table(void) {\n'
                '    SMBIOS_TABLE_SET_STR(4, processor_manufacturer_str, "QEMU");\n'
                '}\n'
                'static void smbios_build_type_17_table(void) {\n'
                '    SMBIOS_TABLE_SET_STR(17, manufacturer_str, "QEMU");\n'
                '    SMBIOS_TABLE_SET_STR(17, part_number_str, "Not Specified");\n'
                '}\n'
            ),
            "hw/i386/pc_q35.c": (
                'smbios_set_defaults("QEMU", "Standard PC (Q35 + ICH9, 2009)", mc->name);\n'
            ),
            "include/hw/pci/pci.h": (
                '#define PCI_VENDOR_ID_REDHAT_QUMRANET    0x1af4\n'
                '#define PCI_SUBVENDOR_ID_REDHAT_QUMRANET 0x1af4\n'
                '#define PCI_SUBDEVICE_ID_QEMU            0x1100\n'
                '#define PCI_DEVICE_ID_REDHAT_PCIE_RP     0x000c\n'
            ),
            "hw/pci/pci.c": (
                'static void pci_device_class_init(void) {\n'
                '    k->subsystem_vendor_id = PCI_SUBVENDOR_ID_REDHAT_QUMRANET;\n'
                '    k->subsystem_id = PCI_SUBDEVICE_ID_QEMU;\n'
                '}\n'
            ),
            "hw/pci-bridge/gen_pcie_root_port.c": (
                '/* Red Hat, Inc. QEMU PCIe Root Port */\n'
                'static void gen_rp_dev_class_init(void) {\n'
                '    k->vendor_id = PCI_VENDOR_ID_REDHAT;\n'
                '    k->device_id = PCI_DEVICE_ID_REDHAT_PCIE_RP;\n'
                '    dc->desc = "QEMU Generic PCIe Root Port";\n'
                '}\n'
            ),
            "hw/ide/core.c": (
                'const char *hd = "QEMU HARDDISK";\n'
                'const char *cd = "QEMU DVD-ROM";\n'
                'const char *sn = "QM%05d";\n'
            ),
            "hw/ide/atapi.c": (
                'padstr8(buf + 8, 8, "QEMU    ");\n'
                'padstr8(buf + 16, 16, "QEMU DVD-ROM");\n'
            ),
            "hw/scsi/scsi-disk.c": (
                'const char *v = "QEMU";\n'
                'const char *p = "QEMU HARDDISK";\n'
                'const char *c = "QEMU CD-ROM";\n'
            ),
            "hw/nvme/ctrl.c": (
                'const char *m = "QEMU NVMe Ctrl";\n'
                'pc->vendor_id = PCI_VENDOR_ID_REDHAT;\n'
                'pc->device_id = PCI_DEVICE_ID_REDHAT_NVME;\n'
            ),
            "hw/usb/dev-hid.c": (
                'const char *a = "QEMU USB Mouse";\n'
                'const char *b = "QEMU USB Tablet";\n'
                'const char *c = "QEMU USB Keyboard";\n'
                'const char *v = "QEMU";\n'
            ),
            "hw/usb/dev-hub.c": (
                'const char *h = "QEMU USB Hub";\n'
                'const char *v = "QEMU";\n'
            ),
            "hw/usb/dev-storage.c": (
                'const char *s = "QEMU USB HARDDRIVE";\n'
                'const char *v = "QEMU";\n'
                'uc->product_desc = "QEMU USB MSD";\n'
                '.idVendor = 0x46f4, /* CRC16() of "QEMU" */\n'
            ),
            "hw/usb/hcd-xhci-pci.c": (
                'k->vendor_id = PCI_VENDOR_ID_REDHAT;\n'
                'k->device_id = PCI_DEVICE_ID_REDHAT_XHCI;\n'
                'const char *d = "QEMU USB xHCI Host Controller";\n'
            ),
            "hw/input/ps2.c": (
                'const char *k = "QEMU PS/2 Keyboard";\n'
                'const char *m = "QEMU PS/2 Mouse";\n'
            ),
        }
        for rel, content in mock_files.items():
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8", newline="\n")

    def test_qemu_patcher_mock_tree_and_invariants(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mock_qemu_") as td:
            qdir = Path(td)
            self._create_mock_qemu_tree(qdir)
            orig_hashes = hash_tree(qdir)

            # 1. Byte-length & banned-token rejection
            bad_cases = [
                ["--oem-id", "TOOLONG7"],
                ["--oem-table-id", "NINEBYTES"],
                ["--creator-id", "FIVE5"],
                ["--oem-id", "BOCHS "],
                ["--chassis-type", "0x01"],
            ]
            for extra in bad_cases:
                r = run_cmd([sys.executable, str(self.PATCHER_QEMU), "--qemu-dir", str(qdir), "--dry-run", *extra])
                self.assertNotEqual(r.returncode, 0, f"Expected rejection for {extra}, got rc=0")

            # 2. --verify fails on unpatched tree
            r_pre = run_cmd([sys.executable, str(self.PATCHER_QEMU), "--qemu-dir", str(qdir), "--brand", "ACER", "--verify"])
            self.assertNotEqual(r_pre.returncode, 0, "--verify should fail on unpatched mock QEMU tree")

            # 3. --dry-run succeeds and leaves all files completely untouched
            r_dry = run_cmd([
                sys.executable, str(self.PATCHER_QEMU),
                "--qemu-dir", str(qdir),
                "--brand", "ACER",
                "--oem-id", "ACRSYS",
                "--oem-table-id", "ACRPRDCT",
                "--creator-id", "INSY",
                "--chassis-type", "0x0A",
                "--strict-lengths",
                "--strict-all-files",
                "--dry-run",
            ])
            self.assertEqual(r_dry.returncode, 0, f"--dry-run failed:\n{r_dry.stdout}\n{r_dry.stderr}")
            self.assertEqual(hash_tree(qdir), orig_hashes, "--dry-run mutated files on disk!")

            # 4. Real patch succeeds
            r_patch = run_cmd([
                sys.executable, str(self.PATCHER_QEMU),
                "--qemu-dir", str(qdir),
                "--brand", "ACER",
                "--oem-id", "ACRSYS",
                "--oem-table-id", "ACRPRDCT",
                "--creator-id", "INSY",
                "--chassis-type", "0x0A",
                "--strict-lengths",
                "--strict-all-files",
            ])
            self.assertEqual(r_patch.returncode, 0, f"Patch failed:\n{r_patch.stdout}\n{r_patch.stderr}")

            # 5. Assert exact invariants on patched source files
            aml_h = (qdir / "include/hw/acpi/aml-build.h").read_text(encoding="utf-8")
            self.assertIn('#define ACPI_BUILD_APPNAME6 "ACRSYS"', aml_h)
            self.assertIn('#define ACPI_BUILD_APPNAME8 "ACRPRDCT"', aml_h)

            aml_c = (qdir / "hw/acpi/aml-build.c").read_text(encoding="utf-8")
            self.assertNotIn("BXPC", aml_c)
            self.assertNotIn("BOCHS", aml_c)
            self.assertIn('"INSY"', aml_c)

            acpi_build = (qdir / "hw/i386/acpi-build.c").read_text(encoding="utf-8")
            self.assertIn("STEALTH_WAET_DISABLED", acpi_build)
            self.assertIn("STEALTH_FWCFG_HIDDEN", acpi_build)

            smbios_c = (qdir / "hw/smbios/smbios.c").read_text(encoding="utf-8")
            m_ext = re.search(r"t->bios_characteristics_extension_bytes\[1\]\s*=\s*(0x[0-9a-fA-F]+)", smbios_c)
            self.assertIsNotNone(m_ext)
            assert m_ext is not None
            ext_val = int(m_ext.group(1), 16)
            self.assertEqual(ext_val & 0x10, 0, f"SMBIOS Type 0 VM bit 4 (0x10) still set: {hex(ext_val)}")
            self.assertEqual(ext_val & 0x0C, 0x0C, f"Expected UEFI+TCD bits 0x0C preserved: {hex(ext_val)}")
            self.assertIn("t->type = 0x0a;", smbios_c)
            self.assertNotIn('"QEMU"', smbios_c)

            pci_h = (qdir / "include/hw/pci/pci.h").read_text(encoding="utf-8")
            self.assertRegex(pci_h, r'PCI_VENDOR_ID_REDHAT_QUMRANET\s+0x1af4')
            self.assertRegex(pci_h, r'PCI_SUBVENDOR_ID_REDHAT_QUMRANET\s+0x1025')
            self.assertRegex(pci_h, r'PCI_SUBDEVICE_ID_QEMU\s+0x1343')

            rp_c = (qdir / "hw/pci-bridge/gen_pcie_root_port.c").read_text(encoding="utf-8")
            self.assertNotIn("PCI_VENDOR_ID_REDHAT", rp_c)
            self.assertNotIn("0x1b36", rp_c.lower())
            self.assertNotIn("Red Hat", rp_c)

            atapi_c = (qdir / "hw/ide/atapi.c").read_text(encoding="utf-8")
            self.assertNotIn("QEMU", atapi_c)
            usb_storage = (qdir / "hw/usb/dev-storage.c").read_text(encoding="utf-8")
            self.assertIn('/* CRC16() of "QEMU" */', usb_storage)
            self.assertIn('uc->product_desc = "USB Mass Storage";', usb_storage)

            # 6. --verify passes post-patch
            r_post = run_cmd([
                sys.executable, str(self.PATCHER_QEMU),
                "--qemu-dir", str(qdir),
                "--brand", "ACER",
                "--oem-id", "ACRSYS",
                "--oem-table-id", "ACRPRDCT",
                "--creator-id", "INSY",
                "--chassis-type", "0x0A",
                "--strict-all-files",
                "--verify",
            ])
            self.assertEqual(r_post.returncode, 0, f"--verify failed post-patch:\n{r_post.stdout}\n{r_post.stderr}")

            # A second application must leave every file unchanged.
            patched_hashes = hash_tree(qdir)
            r_again = run_cmd([sys.executable, str(self.PATCHER_QEMU), "--qemu-dir", str(qdir),
                               "--brand", "ACER", "--strict-all-files"])
            self.assertEqual(r_again.returncode, 0, r_again.stdout + r_again.stderr)
            self.assertEqual(hash_tree(qdir), patched_hashes)

            # A real source literal must still be rejected even though a comment
            # containing the same word is permitted.
            storage_path = qdir / "hw/usb/dev-storage.c"
            storage_path.write_text(usb_storage + '\nconst char *regression = "QEMU USB MSD";\n', encoding="utf-8")
            r_bad = run_cmd([sys.executable, str(self.PATCHER_QEMU), "--qemu-dir", str(qdir),
                             "--brand", "ACER", "--strict-all-files", "--verify"])
            self.assertNotEqual(r_bad.returncode, 0)

    def test_qemu_patcher_optional_real_source_tree(self) -> None:
        """Set QEMU_REAL_SOURCE_DIR to an unmodified checkout to test its targeted files.

        Copies only patcher targets to a temporary directory; the checkout is never edited.
        This checks source patching, not compilation or VM behavior.
        """
        source = os.environ.get("QEMU_REAL_SOURCE_DIR")
        if not source:
            self.skipTest("QEMU_REAL_SOURCE_DIR not set")
        source_dir = Path(source)
        patcher_text = self.PATCHER_QEMU.read_text(encoding="utf-8")
        targets = re.findall(r'^\s*\("([^"]+)",\s*patch_[^,]+,\s*(?:True|False)\),', patcher_text, re.M)
        self.assertGreaterEqual(len(targets), 20)
        with tempfile.TemporaryDirectory(prefix="real_qemu_subset_") as td:
            copy_dir = Path(td)
            for rel in targets:
                src = source_dir / rel
                if src.is_file():
                    dst = copy_dir / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(src, dst)
            original = hash_tree(copy_dir)
            base = [sys.executable, str(self.PATCHER_QEMU), "--qemu-dir", str(copy_dir),
                    "--brand", "ACER", "--strict-all-files"]
            for extra in (["--dry-run"], [], ["--verify"]):
                result = run_cmd(base + extra)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                if extra == ["--dry-run"]:
                    self.assertEqual(hash_tree(copy_dir), original)
            patched = hash_tree(copy_dir)
            result = run_cmd(base)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(hash_tree(copy_dir), patched)

    # --- Mock EDK2 / OVMF source tree ---
    def _create_mock_edk2_tree(self, root: Path) -> None:
        mock_files = {
            "MdeModulePkg/MdeModulePkg.dec": (
                '[PcdsFixedAtBuild]\n'
                '  gEfiMdeModulePkgTokenSpaceGuid.PcdFirmwareVendor|L"EDK II"|VOID*|0x00010050\n'
                '  gEfiMdeModulePkgTokenSpaceGuid.PcdFirmwareVersionString|L""|VOID*|0x00010052\n'
                '  gEfiMdeModulePkgTokenSpaceGuid.PcdAcpiDefaultOemId|"INTEL "|VOID*|0x30001034\n'
                '  gEfiMdeModulePkgTokenSpaceGuid.PcdAcpiDefaultOemTableId|0x20202020324B4445|UINT64|0x30001035\n'
                '  gEfiMdeModulePkgTokenSpaceGuid.PcdAcpiDefaultCreatorId|0x20202020|UINT32|0x30001037\n'
            ),
            "OvmfPkg/OvmfPkgX64.dsc": (
                '[PcdsFixedAtBuild]\n'
                '  gEfiMdeModulePkgTokenSpaceGuid.PcdStatusCodeMemorySize|1\n'
            ),
            "OvmfPkg/SmbiosPlatformDxe/SmbiosPlatformDxe.c": (
                'STATIC CONST CHAR8 mVendor[] = "EFI Development Kit II / OVMF";\n'
                'STATIC CONST CHAR8 mDate[] = "02/06/2015";\n'
                'void FixType0(SMBIOS_TABLE_TYPE0 *t) {\n'
                '    t->BiosCharacteristicsExtensionBytes[1] = 0x1c;\n'
                '    t->BiosCharacteristicsExtensionBytes[1] |= BIT4;\n'
                '}\n'
            ),
            "OvmfPkg/AcpiTables/Platform.h": (
                "#define EFI_ACPI_OEM_ID           'O','V','M','F',' ',' '\n"
                "#define EFI_ACPI_OEM_TABLE_ID     SIGNATURE_64('O','V','M','F','E','D','K','2')\n"
                "#define EFI_ACPI_CREATOR_ID       SIGNATURE_32('O','V','M','F')\n"
            ),
            "OvmfPkg/Library/PlatformBootManagerLib/BdsPlatform.c": (
                'CONST CHAR16 *Label = L"UEFI QEMU DVD-ROM";\n'
            ),
        }
        for rel, content in mock_files.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8", newline="\n")
        logo = root / "MdeModulePkg/Logo/Logo.bmp"
        logo.parent.mkdir(parents=True, exist_ok=True)
        logo.write_bytes(b"BM" + b"\xAA" * 128)  # Fake TianoCore BMP

    def test_edk2_patcher_mock_tree_and_invariants(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mock_edk2_") as td:
            edir = Path(td)
            self._create_mock_edk2_tree(edir)
            orig_hashes = hash_tree(edir)

            # Reject oversized ACPI fields
            r_bad = run_cmd([sys.executable, str(self.PATCHER_EDK2), "--edk2-dir", str(edir), "--oem-id", "SEVEN77", "--dry-run"])
            self.assertNotEqual(r_bad.returncode, 0)

            # --dry-run must not mutate anything (including Logo.bmp)
            r_dry = run_cmd([
                sys.executable, str(self.PATCHER_EDK2),
                "--edk2-dir", str(edir),
                "--brand", "ACER",
                "--strict-all-files",
                "--dry-run",
            ])
            self.assertEqual(r_dry.returncode, 0, f"EDK2 --dry-run failed:\n{r_dry.stdout}\n{r_dry.stderr}")
            self.assertEqual(hash_tree(edir), orig_hashes, "EDK2 --dry-run mutated files!")

            # Real patch
            r_patch = run_cmd([
                sys.executable, str(self.PATCHER_EDK2),
                "--edk2-dir", str(edir),
                "--brand", "ACER",
                "--strict-all-files",
            ])
            self.assertEqual(r_patch.returncode, 0, f"EDK2 patch failed:\n{r_patch.stdout}\n{r_patch.stderr}")

            # Verify LE hex values: "ACRPRDCT" -> 0x5443445250524341, "INSY" -> 0x59534E49
            expected_tbl_le = f"0x{struct.unpack('<Q', b'ACRPRDCT')[0]:016X}"
            expected_crt_le = f"0x{struct.unpack('<I', b'INSY')[0]:08X}"

            dec = (edir / "MdeModulePkg/MdeModulePkg.dec").read_text(encoding="utf-8")
            self.assertIn('PcdAcpiDefaultOemId|"ACRSYS"', dec)
            self.assertIn(f"PcdAcpiDefaultOemTableId|{expected_tbl_le}", dec)
            self.assertIn(f"PcdAcpiDefaultCreatorId|{expected_crt_le}", dec)
            self.assertIn('PcdFirmwareVendor|L"Insyde Corp."', dec)

            dsc = (edir / "OvmfPkg/OvmfPkgX64.dsc").read_text(encoding="utf-8")
            self.assertIn(f"PcdAcpiDefaultOemTableId|{expected_tbl_le}", dsc)
            self.assertIn(f"PcdAcpiDefaultCreatorId|{expected_crt_le}", dsc)

            smbios_dxe = (edir / "OvmfPkg/SmbiosPlatformDxe/SmbiosPlatformDxe.c").read_text(encoding="utf-8")
            self.assertNotIn("OVMF", smbios_dxe)
            self.assertNotIn("|= BIT4", smbios_dxe)
            self.assertIn("= 0x0c;", smbios_dxe)

            # Logo.bmp replaced with valid 24-bit BMP
            logo_bytes = (edir / "MdeModulePkg/Logo/Logo.bmp").read_bytes()
            self.assertTrue(logo_bytes.startswith(b"BM"))
            self.assertGreaterEqual(len(logo_bytes), 54)
            self.assertNotEqual(logo_bytes, b"BM" + b"\xAA" * 128)

            # --verify passes
            r_ver = run_cmd([
                sys.executable, str(self.PATCHER_EDK2),
                "--edk2-dir", str(edir),
                "--brand", "ACER",
                "--strict-all-files",
                "--verify",
            ])
            self.assertEqual(r_ver.returncode, 0, f"EDK2 --verify failed:\n{r_ver.stdout}\n{r_ver.stderr}")

    # --- Mock Linux 6.x KVM kernel source tree ---
    def _create_mock_kvm_tree(self, root: Path) -> None:
        mock_files = {
            "arch/x86/kvm/vmx/vmx.c": (
                "static int (*const kvm_vmx_exit_handlers[])(struct kvm_vcpu *vcpu) = {\n"
                "    [EXIT_REASON_CPUID] = kvm_emulate_cpuid,\n"
                "};\n"
            ),
            "arch/x86/kvm/svm/svm.c": (
                "static int (*const svm_exit_handlers[])(struct kvm_vcpu *vcpu) = {\n"
                "    [SVM_EXIT_CPUID] = kvm_emulate_cpuid,\n"
                "};\n"
            ),
            "arch/x86/kvm/x86.c": (
                "bool __read_mostly ignore_msrs = true;\n"
                "int kvm_get_msr_common(struct kvm_vcpu *vcpu, struct msr_data *msr_info)\n"
                "{\n"
                "    return 0;\n"
                "}\n"
                "int kvm_set_msr_common(struct kvm_vcpu *vcpu, struct msr_data *msr_info)\n"
                "{\n"
                "    return 0;\n"
                "}\n"
            ),
            "arch/x86/kvm/cpuid.c": (
                "bool kvm_cpuid(struct kvm_vcpu *vcpu, u32 *eax, u32 *ebx, u32 *ecx, u32 *edx, bool exact_only)\n"
                "{\n"
                "    if (best) {\n"
                "        *eax = best->eax;\n"
                "    } else {\n"
                "        *eax = *ebx = *ecx = *edx = 0;\n"
                "    }\n"
                "    return true;\n"
                "}\n"
            ),
        }
        for rel, content in mock_files.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8", newline="\n")

    def test_kvm_kernel_patcher_mock_tree(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mock_kvm_") as td:
            kdir = Path(td)
            self._create_mock_kvm_tree(kdir)
            orig_hashes = hash_tree(kdir)

            # Out-of-range cycles rejected
            r_bad = run_cmd([sys.executable, str(self.PATCHER_KVM), "--kernel-dir", str(kdir), "--synthetic-cpuid-cycles", "5", "--dry-run"])
            self.assertNotEqual(r_bad.returncode, 0)

            # --dry-run does not modify files
            r_dry = run_cmd([sys.executable, str(self.PATCHER_KVM), "--kernel-dir", str(kdir), "--strict-all-files", "--dry-run"])
            self.assertEqual(r_dry.returncode, 0, f"KVM --dry-run failed:\n{r_dry.stdout}\n{r_dry.stderr}")
            self.assertEqual(hash_tree(kdir), orig_hashes, "KVM --dry-run mutated files!")

            # Real patch
            r_patch = run_cmd([sys.executable, str(self.PATCHER_KVM), "--kernel-dir", str(kdir), "--strict-all-files"])
            self.assertEqual(r_patch.returncode, 0, f"KVM patch failed:\n{r_patch.stdout}\n{r_patch.stderr}")

            vmx_c = (kdir / "arch/x86/kvm/vmx/vmx.c").read_text(encoding="utf-8")
            self.assertIn("vmcs_write64(TSC_OFFSET", vmx_c)
            self.assertIn("!is_guest_mode(vcpu)", vmx_c)
            self.assertNotIn("kvm_vcpu_write_tsc_offset", vmx_c)
            self.assertIn("[EXIT_REASON_CPUID] = handle_cpuid_stealth", vmx_c)

            svm_c = (kdir / "arch/x86/kvm/svm/svm.c").read_text(encoding="utf-8")
            self.assertIn("control.tsc_offset", svm_c)
            self.assertIn("vmcb_mark_dirty", svm_c)
            self.assertIn("!is_guest_mode(vcpu)", svm_c)
            self.assertNotIn("kvm_vcpu_write_tsc_offset", svm_c)
            self.assertIn("[SVM_EXIT_CPUID] = svm_cpuid_interception_stealth", svm_c)

            x86_c = (kdir / "arch/x86/kvm/x86.c").read_text(encoding="utf-8")
            self.assertIn("ignore_msrs = false;", x86_c)
            self.assertNotIn("ignore_msrs = true;", x86_c)
            self.assertIn("STEALTH_KVM_MSR_GP_ENFORCED", x86_c)
            self.assertIn("0x4b564d07", x86_c.lower())

            cpuid_c = (kdir / "arch/x86/kvm/cpuid.c").read_text(encoding="utf-8")
            self.assertIn("STEALTH_CPUID_INVALID_LEAF_ALIGNED", cpuid_c)
            self.assertIn("guest_cpuid_is_intel", cpuid_c)

            # --verify passes
            r_ver = run_cmd([sys.executable, str(self.PATCHER_KVM), "--kernel-dir", str(kdir), "--strict-all-files", "--verify"])
            self.assertEqual(r_ver.returncode, 0, f"KVM --verify failed:\n{r_ver.stdout}\n{r_ver.stderr}")

    # --- Mock VMware ROM binaries ---
    def test_vmware_rom_patcher_legacy_acpi_and_efi_fvh(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mock_rom_") as td:
            tdir = Path(td)

            # Case 1: Legacy Option ROM containing uncompressed ACPI FACP + DSDT (with body VMware/440BX strings!) + ASCII strings
            facp = build_acpi_table(b"FACP", b"VMWARE", b"VMW00001", b"VMW ", b"\x00" * 40)
            dsdt_payload = b"AML_DATA_VMware Virtual Platform\x00_440BX_\x00Phoenix Technologies\x00" + b"\x00" * 16
            dsdt = build_acpi_table(b"DSDT", b"VMWARE", b"VMWDSDT ", b"VMW ", dsdt_payload)
            extra_ascii = b"Welcome to the Virtual Machine\x00VMware, Inc.\x00INTEL  440BX\x00440BX\x00"
            legacy_rom = build_legacy_option_rom(facp + b"\x00" * 16 + dsdt + b"\x00" * 16 + extra_ascii, size_blocks=4)

            in_legacy = tdir / "BIOS.440.ROM"
            out_legacy = tdir / "BIOS.440.PATCHED.ROM"
            in_legacy.write_bytes(legacy_rom)

            # Reject invalid ACPI OEM length (>6B)
            r_bad = run_cmd([sys.executable, str(self.PATCHER_ROM), "--input", str(in_legacy), "--acpi-oem", "TOOLONG7", "--dry-run"])
            self.assertNotEqual(r_bad.returncode, 0)

            # --verify fails on dirty ROM
            r_vpre = run_cmd([sys.executable, str(self.PATCHER_ROM), "--input", str(in_legacy), "--verify"])
            self.assertEqual(r_vpre.returncode, 1)

            # --dry-run leaves input untouched and creates no output
            r_dry = run_cmd([
                sys.executable, str(self.PATCHER_ROM),
                "--input", str(in_legacy),
                "--output", str(out_legacy),
                "--vendor", "Acer",
                "--product", "Predator PH315-52",
                "--acpi-oem", "ACRSYS",
                "--acpi-table-id", "ACRPRDCT",
                "--acpi-creator", "INSY",
                "--dry-run",
            ])
            self.assertEqual(r_dry.returncode, 0, f"ROM --dry-run failed:\n{r_dry.stdout}\n{r_dry.stderr}")
            self.assertFalse(out_legacy.exists(), "ROM --dry-run created output file!")
            self.assertEqual(in_legacy.read_bytes(), legacy_rom, "ROM --dry-run mutated input file!")

            # Real patch
            r_patch = run_cmd([
                sys.executable, str(self.PATCHER_ROM),
                "--input", str(in_legacy),
                "--output", str(out_legacy),
                "--vendor", "Acer",
                "--product", "Predator PH315-52",
                "--acpi-oem", "ACRSYS",
                "--acpi-table-id", "ACRPRDCT",
                "--acpi-creator", "INSY",
                "--json",
            ])
            self.assertEqual(r_patch.returncode, 0, f"ROM patch failed:\n{r_patch.stdout}\n{r_patch.stderr}")
            report = json.loads(r_patch.stdout)
            self.assertEqual(report["checksum_errors"], [], f"Checksum errors after ROM patch: {report['checksum_errors']}")
            self.assertEqual(report["remaining_findings"], [], f"Remaining findings after ROM patch: {report['remaining_findings']}")

            patched_bytes = out_legacy.read_bytes()
            self.assertEqual(len(patched_bytes), len(legacy_rom), "ROM byte length changed!")
            self.assertEqual(sum(patched_bytes) % 256, 0, "Legacy Option ROM 8-bit checksum invalid!")

            # Verify BOTH FACP and DSDT (which had body strings patched!) have valid ACPI 8-bit checksums
            facp_off = patched_bytes.index(b"FACP")
            facp_len = struct.unpack_from("<I", patched_bytes, facp_off + 4)[0]
            self.assertEqual(patched_bytes[facp_off + 10 : facp_off + 16], b"ACRSYS")
            self.assertEqual(patched_bytes[facp_off + 16 : facp_off + 24], b"ACRPRDCT")
            self.assertEqual(patched_bytes[facp_off + 28 : facp_off + 32], b"INSY")
            self.assertEqual(sum(patched_bytes[facp_off : facp_off + facp_len]) % 256, 0, "FACP checksum invalid!")

            dsdt_off = patched_bytes.index(b"DSDT")
            dsdt_len = struct.unpack_from("<I", patched_bytes, dsdt_off + 4)[0]
            self.assertEqual(sum(patched_bytes[dsdt_off : dsdt_off + dsdt_len]) % 256, 0, "DSDT checksum invalid after body string patch!")

            # --verify passes on patched legacy ROM
            r_vpost = run_cmd([sys.executable, str(self.PATCHER_ROM), "--input", str(out_legacy), "--verify"])
            self.assertEqual(r_vpost.returncode, 0, f"Patched ROM failed --verify:\n{r_vpost.stdout}\n{r_vpost.stderr}")

            # Case 2: EFI _FVH + FFS containing UTF-16LE VMware strings
            efi_payload = (
                "VMware Virtual Platform\x00VMware, Inc.\x00Phoenix Technologies\x00".encode("utf-16le")
                + b"\x00" * 32
            )
            efi_rom = build_efi_fvh_with_ffs(efi_payload)
            in_efi = tdir / "EFI20-64.ROM"
            out_efi = tdir / "EFI20-64.PATCHED.ROM"
            in_efi.write_bytes(efi_rom)

            r_efi = run_cmd([
                sys.executable, str(self.PATCHER_ROM),
                "--input", str(in_efi),
                "--output", str(out_efi),
                "--vendor", "Acer",
                "--product", "Predator PH315-52",
            ])
            self.assertEqual(r_efi.returncode, 0, f"EFI ROM patch failed:\n{r_efi.stdout}\n{r_efi.stderr}")
            patched_efi = out_efi.read_bytes()
            self.assertEqual(len(patched_efi), len(efi_rom), "EFI ROM byte length changed!")
            self.assertNotIn("VMware".encode("utf-16le"), patched_efi)
            r_efi_ver = run_cmd([sys.executable, str(self.PATCHER_ROM), "--input", str(out_efi), "--verify"])
            self.assertEqual(r_efi_ver.returncode, 0, f"Patched EFI ROM failed --verify:\n{r_efi_ver.stdout}\n{r_efi_ver.stderr}")


# ==============================================================================
# 3. Libvirt XML Validation
# ==============================================================================
class TestLibvirtXmlTemplates(unittest.TestCase):
    TEMPLATES_DIR = KVM_DIR / "templates"
    BANNED_LITERALS = ("QEMU", "BOCHS", "BXPC", "Default string", "To be filled")

    def test_primary_win10_templates_exist(self) -> None:
        self.assertTrue((self.TEMPLATES_DIR / "stealth-win10-desktop-q35.xml").is_file())
        self.assertTrue((self.TEMPLATES_DIR / "stealth-win10-ph315-52-vfio.xml").is_file())

    def test_all_xml_templates_stealth_invariants(self) -> None:
        xml_files = sorted(self.TEMPLATES_DIR.glob("*.xml"))
        self.assertGreaterEqual(len(xml_files), 2, "Expected at least 2 libvirt XML templates")

        for xml_path in xml_files:
            with self.subTest(template=xml_path.name):
                raw_text = xml_path.read_text(encoding="utf-8")
                tree = ET.parse(xml_path)
                root = tree.getroot()
                self.assertEqual(root.tag, "domain")

                # NO <hyperv> element and NO hypervclock timer
                self.assertIsNone(root.find(".//hyperv"), f"{xml_path.name} must NOT contain <hyperv>")
                timers = [t.get("name") for t in root.findall(".//clock/timer")]
                self.assertNotIn("hypervclock", timers, f"{xml_path.name} must NOT contain hypervclock")

                # <kvm><hidden state='on'/></kvm> MUST be present
                hidden = root.find(".//features/kvm/hidden")
                self.assertIsNotNone(hidden, f"{xml_path.name} missing <features><kvm><hidden state='on'/></kvm>")
                assert hidden is not None
                self.assertEqual(hidden.get("state"), "on")

                # If <smm state='on'/> is enabled, pflash <loader> must declare secure='yes'
                smm = root.find(".//features/smm")
                loader = root.find(".//os/loader")
                if smm is not None and smm.get("state") == "on" and loader is not None:
                    self.assertEqual(
                        loader.get("secure"),
                        "yes",
                        f"{xml_path.name} enables <smm state='on'/> but <loader> lacks secure='yes'",
                    )

                # CPU features: hypervisor disabled, invtsc required, NO topoext on Intel templates
                features = {f.get("name"): f.get("policy") for f in root.findall(".//cpu/feature")}
                self.assertEqual(features.get("hypervisor"), "disable")
                self.assertEqual(features.get("invtsc"), "require")
                self.assertNotIn("topoext", features, f"{xml_path.name} must NOT include AMD-only topoext on Intel template")

                # Zero leaked VM/placeholder strings in raw XML (case-sensitive) and guest-visible elements/attributes
                for banned in self.BANNED_LITERALS:
                    self.assertNotIn(
                        banned,
                        raw_text,
                        f"Leaked string {banned!r} found in {xml_path.name}",
                    )

                # Host-only libvirt tags whose values are host filesystem/driver paths, never exposed to guest
                host_only_text_tags = {"nvram", "emulator"}
                for elem in root.iter():
                    local_tag = elem.tag.split("}", 1)[-1]
                    if elem.text and elem.text.strip() and local_tag not in host_only_text_tags:
                        for banned in self.BANNED_LITERALS:
                            self.assertNotIn(
                                banned.lower(),
                                elem.text.lower(),
                                f"Leaked {banned!r} in <{local_tag}> text {elem.text!r} of {xml_path.name}",
                            )
                    for attr_k, attr_v in elem.attrib.items():
                        # Allow libvirt namespace URIs, emulator binary paths, and mandatory libvirt <driver name='qemu'>
                        if attr_k.startswith("{") or "libvirt.org" in attr_v or "qemu-system-x86_64" in attr_v:
                            continue
                        if local_tag == "driver" and attr_k == "name" and attr_v == "qemu":
                            continue
                        for banned in self.BANNED_LITERALS:
                            self.assertNotIn(
                                banned.lower(),
                                attr_v.lower(),
                                f"Leaked {banned!r} in attribute {attr_k}={attr_v!r} of <{local_tag}> in {xml_path.name}",
                            )

                # PH315-52 VFIO templates must pass through all 4 RTX 2060 Mobile PCI functions (01:00.0..3)
                if "ph315-52" in xml_path.name:
                    hostdev_funcs = {
                        (
                            src.get("bus"),
                            src.get("slot"),
                            src.get("function"),
                        )
                        for src in root.findall(".//devices/hostdev[@type='pci']/source/address")
                    }
                    expected_funcs = {
                        ("0x01", "0x00", "0x0"),
                        ("0x01", "0x00", "0x1"),
                        ("0x01", "0x00", "0x2"),
                        ("0x01", "0x00", "0x3"),
                    }
                    self.assertTrue(
                        expected_funcs.issubset(hostdev_funcs),
                        f"{xml_path.name} missing RTX 2060 Mobile PCI functions: expected {expected_funcs}, got {hostdev_funcs}",
                    )


# ==============================================================================
# 4. Bash Script Hygiene
# ==============================================================================
class TestBashScriptHygiene(unittest.TestCase):
    SCRIPTS_DIR = KVM_DIR / "scripts"

    def test_all_bash_scripts_lf_shebang_strict_mode(self) -> None:
        sh_files = sorted(self.SCRIPTS_DIR.glob("*.sh"))
        self.assertGreaterEqual(len(sh_files), 5, f"Expected >= 5 .sh scripts, found {len(sh_files)}")

        for sh_path in sh_files:
            with self.subTest(script=sh_path.name):
                raw = sh_path.read_bytes()
                self.assertNotIn(b"\r\n", raw, f"{sh_path.name} contains CRLF (\\r\\n) bytes!")
                self.assertNotIn(b"\r", raw, f"{sh_path.name} contains stray CR (\\r) bytes!")

                text = raw.decode("utf-8")
                first_line = text.splitlines()[0] if text else ""
                self.assertIn(
                    first_line,
                    ("#!/usr/bin/env bash", "#!/bin/bash"),
                    f"{sh_path.name} has invalid shebang: {first_line!r}",
                )
                self.assertIn(
                    "set -euo pipefail",
                    text,
                    f"{sh_path.name} missing 'set -euo pipefail'",
                )


# ==============================================================================
# 5. Live Binary & Read-Only Runtime Verification
# ==============================================================================
class TestLiveBinaryAndRuntime(unittest.TestCase):
    def test_vm_audit_exe_exists_and_runs_cleanly(self) -> None:
        self.assertTrue(VM_AUDIT_EXE.is_file(), f"Compiled binary missing: {VM_AUDIT_EXE}")

        # 1. Human-readable mode exits cleanly
        r_text = run_cmd([str(VM_AUDIT_EXE)], timeout=60)
        self.assertEqual(r_text.returncode, 0, f"vm-audit.exe exited with rc={r_text.returncode}: {r_text.stderr}")
        self.assertGreater(len(r_text.stdout.strip()), 100, "vm-audit.exe produced unexpectedly empty output")

        # 2. --json mode parses as valid JSON and has zero false-positive HARD_VM_DETECT on real Acer PH315-52 host
        r_json = run_cmd([str(VM_AUDIT_EXE), "--json"], timeout=60)
        self.assertEqual(r_json.returncode, 0, f"vm-audit.exe --json exited with rc={r_json.returncode}: {r_json.stderr}")
        data = json.loads(r_json.stdout)
        self.assertIsInstance(data, dict, "vm-audit.exe --json root must be a JSON object")

        summary = data.get("summary", {})
        self.assertEqual(summary.get("hard_detect_count"), 0, f"Unexpected hard_detect_count: {summary}")
        self.assertEqual(summary.get("vmp_verdict"), "PASS", f"Expected VMP PASS on real host: {summary}")
        self.assertEqual(summary.get("general_verdict"), "PASS", f"Expected General PASS on real host: {summary}")

        checks = data.get("checks", [])
        self.assertIsInstance(checks, list)
        self.assertGreaterEqual(len(checks), 20, f"Expected >= 20 checks, got {len(checks)}")

        hard_detects = [
            c for c in checks
            if str(c.get("severity", "")).upper() == "HARD_VM_DETECT" and c.get("detected", True)
        ]
        self.assertEqual(
            hard_detects,
            [],
            f"False-positive HARD_VM_DETECT on real bare-metal Acer PH315-52 host:\n{json.dumps(hard_detects, indent=2)}",
        )

        # 3. --vmp-only --json also parses cleanly with zero hard detects
        r_vmp = run_cmd([str(VM_AUDIT_EXE), "--vmp-only", "--json"], timeout=60)
        self.assertEqual(r_vmp.returncode, 0, f"vm-audit.exe --vmp-only --json failed: {r_vmp.stderr}")
        vmp_data = json.loads(r_vmp.stdout)
        self.assertEqual(vmp_data.get("summary", {}).get("hard_detect_count"), 0)
        self.assertGreaterEqual(len(vmp_data.get("checks", [])), 13)

    def test_disable_host_vbs_audit_only_live(self) -> None:
        script = WINHOST_DIR / "Disable-HostVBS.ps1"
        r = run_cmd(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script), "-AuditOnly"])
        self.assertEqual(r.returncode, 0, f"Disable-HostVBS.ps1 -AuditOnly failed:\n{r.stdout}\n{r.stderr}")
        self.assertIn("VBS Status", r.stdout)

    def test_export_host_dmi_print_only_live(self) -> None:
        script = WINHOST_DIR / "virtualbox" / "Export-HostDMI.ps1"
        r = run_cmd(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script), "-PrintOnly"])
        self.assertEqual(r.returncode, 0, f"Export-HostDMI.ps1 -PrintOnly failed:\n{r.stdout}\n{r.stderr}")
        profile = json.loads(r.stdout)
        self.assertIn("BIOS", profile)
        self.assertIn("System", profile)
        self.assertIn("ACPI", profile)
        self.assertEqual(len(profile["ACPI"]["OemIdRaw6Bytes"].encode("ascii")), 6)

    def test_winhost_vmware_audit_and_vbox_dump_commands(self) -> None:
        vmx_script = WINHOST_DIR / "vmware" / "Harden-VMwareVM.ps1"
        vmx_tpl = WINHOST_DIR / "vmware" / "stealth-template.vmx"
        r_vmx = run_cmd([
            "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass",
            "-File", str(vmx_script), "-VmxPath", str(vmx_tpl), "-AuditOnly",
        ])
        self.assertEqual(r_vmx.returncode, 0, f"Harden-VMwareVM.ps1 -AuditOnly failed:\n{r_vmx.stdout}\n{r_vmx.stderr}")

        vbox_script = WINHOST_DIR / "virtualbox" / "Harden-VirtualBoxVM.ps1"
        r_vbox = run_cmd([
            "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass",
            "-File", str(vbox_script), "-VmName", "TestStealthVM", "-DumpCommandsOnly",
        ])
        self.assertEqual(r_vbox.returncode, 0, f"Harden-VirtualBoxVM.ps1 -DumpCommandsOnly failed:\n{r_vbox.stdout}\n{r_vbox.stderr}")
        self.assertIn("--paravirt-provider=none", r_vbox.stdout)

    def test_guest_hardening_safety_guards_and_win10_optimizer(self) -> None:
        ps_check = rf"""
Import-Module '{GUEST_DIR / "modules" / "RegistryScrubber.psm1"}' -Force
Import-Module '{GUEST_DIR / "modules" / "OptimizeWin10.psm1"}' -Force
Test-SafeEnumPropertyName -PropertyName 'FriendlyName'
Test-SafeEnumPropertyName -PropertyName 'DeviceDesc'
$blocked = 0
foreach ($bad in @('HardwareID', 'CompatibleIDs', 'Service', 'ClassGUID')) {{
    try {{
        Test-SafeEnumPropertyName -PropertyName $bad
    }} catch {{
        $blocked++
    }}
}}
$notes = Get-Win10SetupNotes
if ($blocked -ne 4 -or $notes.Count -lt 3) {{ exit 1 }}
Write-Output "SAFETY_OK blocked=$blocked notes=$($notes.Count)"
"""
        r = run_cmd(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_check])
        self.assertEqual(r.returncode, 0, f"Guest safety guard / OptimizeWin10 check failed:\n{r.stdout}\n{r.stderr}")
        self.assertIn("SAFETY_OK blocked=4", r.stdout)

    def test_harden_guest_vm_audit_only_live(self) -> None:
        script = GUEST_DIR / "Harden-GuestVM.ps1"
        self.assertTrue(script.is_file(), f"Missing {script}")
        r = run_cmd(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script), "-AuditOnly"], timeout=90)
        self.assertEqual(r.returncode, 0, f"Harden-GuestVM.ps1 -AuditOnly failed:\n{r.stdout}\n{r.stderr}")

    def test_run_vm_audit_ps1_live(self) -> None:
        script = VERIFY_DIR / "Run-VMAudit.ps1"
        self.assertTrue(script.is_file(), f"Missing {script}")
        r = run_cmd(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script), "-Json"], timeout=90)
        self.assertEqual(r.returncode, 0, f"Run-VMAudit.ps1 -Json failed:\n{r.stdout}\n{r.stderr}")
        parsed = json.loads(r.stdout)
        self.assertIsInstance(parsed, dict)
        summary = parsed.get("summary", {})
        self.assertEqual(summary.get("hard_detect_count"), 0, f"Unexpected hard_detect_count in Run-VMAudit.ps1: {summary}")


if __name__ == "__main__":
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromModule(sys.modules[__name__])
    verbosity = 2 if "-v" in sys.argv or "--verbose" in sys.argv else 2
    runner = unittest.TextTestRunner(verbosity=verbosity)
    result = runner.run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)

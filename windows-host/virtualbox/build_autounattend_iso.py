#!/usr/bin/env python3
"""
Pure-Python ISO-9660 (Level 2) + Joliet (UCS-2 Level 3) Unattended Windows 10 IoT LTSC
Answer-File & Payload ISO Builder.

Zero external dependencies (Python 3 stdlib only). Produces a spec-compliant optical
image that mounts natively on Windows 10/11 (cdfs.sys) and Windows Setup (WinPE) with:
  - /autounattend.xml   (UEFI/GPT Disk 0 layout, Windows 10 IoT Enterprise LTSC 2021 Index 2,
                         local admin user, OOBE bypass, FirstLogonCommands -> SetupInsideVM.ps1)
  - /Payload/...        (SetupInsideVM.ps1, guest-hardening/, vm-audit.exe, Run-VMAudit.ps1,
                         vm_ed25519.pub, offline OpenSSH-Win64.zip, optional Install-DebugTools.ps1)
"""

from __future__ import annotations

import argparse
import datetime
import os
import re
import secrets
import string
import struct
import subprocess
import sys
from xml.sax.saxutils import escape as xml_escape
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

SECTOR_SIZE = 2048


# ==============================================================================
# autounattend.xml Generator (Windows 10 IoT Enterprise LTSC 2021 x64 UEFI/GPT)
# ==============================================================================

def generate_strong_password(length: int = 24) -> str:
    """Generate a cryptographically random Windows-complex password (XML-safe)."""
    # Exclude XML-special / shell-awkward characters (& < > " ' %) while keeping high entropy.
    upper = string.ascii_uppercase
    lower = string.ascii_lowercase
    digits = string.digits
    symbols = "!@#$^*()-_=+[]{}.,:;"
    alphabet = upper + lower + digits + symbols
    required = [
        secrets.choice(upper),
        secrets.choice(lower),
        secrets.choice(digits),
        secrets.choice(symbols),
    ]
    rest = [secrets.choice(alphabet) for _ in range(max(12, length) - len(required))]
    chars = required + rest
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def write_restricted_secret_file(path: Path, secret_text: str) -> None:
    """Write a secret file restricted to the current user (best-effort icacls on Windows)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(secret_text + "\n", encoding="utf-8")
    if os.name == "nt":
        user = os.environ.get("USERNAME")
        if user:
            subprocess.run(
                ["icacls.exe", str(path), "/inheritance:r", "/grant:r", f"{user}:(R,W)"],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
    else:
        os.chmod(path, 0o600)


def generate_autounattend_xml(
    image_index: int = 2,
    computer_name: str = "DESKTOP-7K9M2P4",
    username: str = "Alex",
    password: Optional[str] = None,
    timezone: str = "Eastern Standard Time",
    product_key: str = "QPM6N-7J2WJ-P88HH-P3YRH-YY74H",
) -> str:
    """Return a validated UEFI/GPT autounattend.xml for Windows 10 IoT Enterprise LTSC 2021."""
    if not password:
        raise ValueError(
            "A non-empty admin password is required (pass --password, --password-file, "
            "VM_ADMIN_PASSWORD env var, or --generate-password)."
        )
    password_xml = xml_escape(password)
    # FirstLogonCommands scans all optical/removable drives for \Payload\SetupInsideVM.ps1
    ps_launch_cmd = (
        r'powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "'
        r"$found = $false; "
        r"foreach ($d in [System.IO.DriveInfo]::GetDrives()) { "
        r"  $p = Join-Path $d.RootDirectory.FullName 'Payload\SetupInsideVM.ps1'; "
        r"  if (Test-Path -LiteralPath $p) { "
        r"    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $p; "
        r"    $found = $true; break "
        r"  } "
        r"}; "
        r"if (-not $found) { "
        r"  New-Item -ItemType Directory -Force -Path 'C:\Tools\StealthVM' | Out-Null; "
        r"  'ERROR: Payload\SetupInsideVM.ps1 not found on any drive' | Out-File 'C:\Tools\StealthVM\SETUP_ERROR.txt' "
        r'}"'
    )
    # Escape XML entities in CommandLine
    ps_launch_cmd_xml = (
        ps_launch_cmd.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )

    product_key_block = ""
    if product_key:
        product_key_block = f"""                <ProductKey>
                    <Key>{product_key}</Key>
                    <WillShowUI>OnError</WillShowUI>
                </ProductKey>"""
    else:
        product_key_block = """                <ProductKey>
                    <WillShowUI>Never</WillShowUI>
                </ProductKey>"""

    return f"""<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend"
          xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State"
          xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">

    <!-- ================================================================== -->
    <!-- Pass 1: windowsPE (UEFI/GPT Partitioning + Image Index Selection)  -->
    <!-- ================================================================== -->
    <settings pass="windowsPE">
        <component name="Microsoft-Windows-International-Core-WinPE"
                   processorArchitecture="amd64"
                   publicKeyToken="31bf3856ad364e35"
                   language="neutral"
                   versionScope="nonSxS">
            <SetupUILanguage>
                <UILanguage>en-US</UILanguage>
            </SetupUILanguage>
            <InputLocale>0409:00000409</InputLocale>
            <SystemLocale>en-US</SystemLocale>
            <UILanguage>en-US</UILanguage>
            <UserLocale>en-US</UserLocale>
        </component>

        <component name="Microsoft-Windows-Setup"
                   processorArchitecture="amd64"
                   publicKeyToken="31bf3856ad364e35"
                   language="neutral"
                   versionScope="nonSxS">
            <DiskConfiguration>
                <Disk wcm:action="add">
                    <DiskID>0</DiskID>
                    <WillWipeDisk>true</WillWipeDisk>
                    <CreatePartitions>
                        <CreatePartition wcm:action="add">
                            <Order>1</Order>
                            <Type>EFI</Type>
                            <Size>100</Size>
                        </CreatePartition>
                        <CreatePartition wcm:action="add">
                            <Order>2</Order>
                            <Type>MSR</Type>
                            <Size>16</Size>
                        </CreatePartition>
                        <CreatePartition wcm:action="add">
                            <Order>3</Order>
                            <Type>Primary</Type>
                            <Extend>true</Extend>
                        </CreatePartition>
                    </CreatePartitions>
                    <ModifyPartitions>
                        <ModifyPartition wcm:action="add">
                            <Order>1</Order>
                            <PartitionID>1</PartitionID>
                            <Format>FAT32</Format>
                            <Label>System</Label>
                        </ModifyPartition>
                        <ModifyPartition wcm:action="add">
                            <Order>2</Order>
                            <PartitionID>3</PartitionID>
                            <Format>NTFS</Format>
                            <Label>Windows</Label>
                            <Letter>C</Letter>
                        </ModifyPartition>
                    </ModifyPartitions>
                </Disk>
                <WillShowUI>OnError</WillShowUI>
            </DiskConfiguration>

            <ImageInstall>
                <OSImage>
                    <InstallFrom>
                        <MetaData wcm:action="add">
                            <Key>/IMAGE/INDEX</Key>
                            <Value>{image_index}</Value>
                        </MetaData>
                    </InstallFrom>
                    <InstallTo>
                        <DiskID>0</DiskID>
                        <PartitionID>3</PartitionID>
                    </InstallTo>
                    <WillShowUI>OnError</WillShowUI>
                </OSImage>
            </ImageInstall>

            <UserData>
                <AcceptEula>true</AcceptEula>
                <FullName>{username}</FullName>
                <Organization>Workgroup</Organization>
{product_key_block}
            </UserData>
        </component>
    </settings>

    <!-- ================================================================== -->
    <!-- Pass 2: specialize (Hostname, Timezone, Telemetry Suppression)     -->
    <!-- ================================================================== -->
    <settings pass="specialize">
        <component name="Microsoft-Windows-Shell-Setup"
                   processorArchitecture="amd64"
                   publicKeyToken="31bf3856ad364e35"
                   language="neutral"
                   versionScope="nonSxS">
            <ComputerName>{computer_name}</ComputerName>
            <TimeZone>{timezone}</TimeZone>
        </component>

        <component name="Microsoft-Windows-Security-SPP-UX"
                   processorArchitecture="amd64"
                   publicKeyToken="31bf3856ad364e35"
                   language="neutral"
                   versionScope="nonSxS">
            <SkipAutoActivation>true</SkipAutoActivation>
        </component>

        <component name="Microsoft-Windows-SQMAPI"
                   processorArchitecture="amd64"
                   publicKeyToken="31bf3856ad364e35"
                   language="neutral"
                   versionScope="nonSxS">
            <CEIPEnabled>0</CEIPEnabled>
        </component>
    </settings>

    <!-- ================================================================== -->
    <!-- Pass 3: oobeSystem (Skip OOBE, Local Admin, FirstLogon Setup)      -->
    <!-- ================================================================== -->
    <settings pass="oobeSystem">
        <component name="Microsoft-Windows-International-Core"
                   processorArchitecture="amd64"
                   publicKeyToken="31bf3856ad364e35"
                   language="neutral"
                   versionScope="nonSxS">
            <InputLocale>0409:00000409</InputLocale>
            <SystemLocale>en-US</SystemLocale>
            <UILanguage>en-US</UILanguage>
            <UserLocale>en-US</UserLocale>
        </component>

        <component name="Microsoft-Windows-Shell-Setup"
                   processorArchitecture="amd64"
                   publicKeyToken="31bf3856ad364e35"
                   language="neutral"
                   versionScope="nonSxS">
            <OOBE>
                <HideEULAPage>true</HideEULAPage>
                <HideLocalAccountScreen>true</HideLocalAccountScreen>
                <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>
                <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
                <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
                <NetworkLocation>Work</NetworkLocation>
                <ProtectYourPC>3</ProtectYourPC>
                <SkipMachineOOBE>true</SkipMachineOOBE>
                <SkipUserOOBE>true</SkipUserOOBE>
            </OOBE>

            <UserAccounts>
                <LocalAccounts>
                    <LocalAccount wcm:action="add">
                        <Name>{username}</Name>
                        <DisplayName>{username}</DisplayName>
                        <Description>Primary Workstation Account</Description>
                        <Group>Administrators</Group>
                        <Password>
                            <Value>{password_xml}</Value>
                            <PlainText>true</PlainText>
                        </Password>
                    </LocalAccount>
                </LocalAccounts>
            </UserAccounts>

            <AutoLogon>
                <Enabled>true</Enabled>
                <LogonCount>1</LogonCount>
                <Username>{username}</Username>
                <Password>
                    <Value>{password_xml}</Value>
                    <PlainText>true</PlainText>
                </Password>
            </AutoLogon>

            <FirstLogonCommands>
                <SynchronousCommand wcm:action="add">
                    <Order>1</Order>
                    <Description>Configure OpenSSH Server, Guest Hardening, and Initial VM Audit</Description>
                    <CommandLine>{ps_launch_cmd_xml}</CommandLine>
                    <RequiresUserInput>false</RequiresUserInput>
                </SynchronousCommand>
            </FirstLogonCommands>
        </component>
    </settings>
</unattend>
"""


# ==============================================================================
# Pure-Python ISO-9660 + Joliet (UCS-2 Level 3) Writer
# ==============================================================================

def _both16(val: int) -> bytes:
    return struct.pack("<H", val) + struct.pack(">H", val)


def _both32(val: int) -> bytes:
    return struct.pack("<I", val) + struct.pack(">I", val)


def _rec_datetime(dt: datetime.datetime) -> bytes:
    return bytes([
        max(0, dt.year - 1900),
        dt.month,
        dt.day,
        dt.hour,
        dt.minute,
        dt.second,
        0,  # UTC offset in 15-min intervals
    ])


def _pvd_datetime(dt: datetime.datetime) -> bytes:
    return dt.strftime("%Y%m%d%H%M%S00").encode("ascii") + b"\x00"


def _pad_ascii(text: str, length: int) -> bytes:
    raw = text.encode("ascii", errors="replace")[:length]
    return raw.ljust(length, b" ")


def _pad_utf16be(text: str, length: int) -> bytes:
    # length must be even
    max_chars = length // 2
    raw = text[:max_chars].encode("utf-16-be")
    pad_chars = max_chars - (len(raw) // 2)
    return raw + (b"\x00 " * pad_chars)


def _sanitize_iso_name(name: str, is_dir: bool, existing: set[str]) -> str:
    """Create a unique ISO-9660 Level 2 compliant name (<=31 chars, uppercase A-Z0-9_)."""
    def clean(s: str) -> str:
        return re.sub(r"[^A-Z0-9_]", "_", s.upper())

    if is_dir:
        base = clean(name)[:28] or "DIR"
        cand = base
        idx = 1
        while cand in existing:
            suffix = f"_{idx}"
            cand = base[: 28 - len(suffix)] + suffix
            idx += 1
        existing.add(cand)
        return cand
    else:
        if "." in name:
            stem, ext = name.rsplit(".", 1)
            c_stem = clean(stem)[:20] or "FILE"
            c_ext = clean(ext)[:8]
        else:
            c_stem = clean(name)[:24] or "FILE"
            c_ext = ""
        base_cand = f"{c_stem}.{c_ext}" if c_ext else c_stem
        cand = base_cand
        idx = 1
        while cand in existing:
            suffix = f"_{idx}"
            trimmed_stem = c_stem[: max(1, 20 - len(suffix))] + suffix
            cand = f"{trimmed_stem}.{c_ext}" if c_ext else trimmed_stem
            idx += 1
        existing.add(cand)
        return f"{cand};1"


def _joliet_name(name: str, is_dir: bool) -> bytes:
    """Encode a Joliet UCS-2 Level 3 (UTF-16BE) file or directory identifier."""
    if is_dir:
        return name[:64].encode("utf-16-be")
    # Joliet filenames may be up to 64 UCS-2 characters including ';1'
    if len(name) > 62:
        if "." in name:
            stem, ext = name.rsplit(".", 1)
            ext = ext[:12]
            name = f"{stem[:61 - len(ext)]}.{ext}"
        else:
            name = name[:62]
    return f"{name};1".encode("utf-16-be")


@dataclass
class IsoFile:
    name: str
    data: Optional[bytes] = None
    src_path: Optional[Path] = None
    size: int = 0
    extent_lba: int = 0
    iso_name: str = ""
    joliet_bytes: bytes = b""

    def read_bytes(self) -> bytes:
        if self.data is not None:
            return self.data
        assert self.src_path is not None
        return self.src_path.read_bytes()


@dataclass
class IsoDir:
    name: str
    parent: Optional["IsoDir"] = None
    subdirs: Dict[str, "IsoDir"] = field(default_factory=dict)
    files: Dict[str, IsoFile] = field(default_factory=dict)

    # ISO-9660 tree metadata
    iso_name: str = ""
    iso_lba: int = 0
    iso_size: int = 0
    iso_dir_num: int = 0

    # Joliet tree metadata
    joliet_bytes: bytes = b""
    joliet_lba: int = 0
    joliet_size: int = 0
    joliet_dir_num: int = 0


class Iso9660JolietBuilder:
    def __init__(self, volume_id: str = "OEM_STEALTH") -> None:
        self.volume_id = re.sub(r"[^A-Z0-9_]", "_", volume_id.upper())[:32] or "OEM_STEALTH"
        self.root = IsoDir(name="")
        self.root.parent = self.root
        self.now = datetime.datetime.now(datetime.timezone.utc)

    def _ensure_dir(self, parts: List[str]) -> IsoDir:
        cur = self.root
        for part in parts:
            if not part:
                continue
            if part not in cur.subdirs:
                cur.subdirs[part] = IsoDir(name=part, parent=cur)
            cur = cur.subdirs[part]
        return cur

    def add_bytes(self, iso_path: str, data: bytes) -> None:
        parts = [p for p in iso_path.replace("\\", "/").split("/") if p]
        if not parts:
            raise ValueError("Empty iso_path")
        parent = self._ensure_dir(parts[:-1])
        fname = parts[-1]
        parent.files[fname] = IsoFile(name=fname, data=data, size=len(data))

    def add_file(self, iso_path: str, src_path: Path) -> None:
        if not src_path.is_file():
            raise FileNotFoundError(f"Source file not found: {src_path}")
        parts = [p for p in iso_path.replace("\\", "/").split("/") if p]
        parent = self._ensure_dir(parts[:-1])
        fname = parts[-1]
        parent.files[fname] = IsoFile(
            name=fname, src_path=src_path, size=src_path.stat().st_size
        )

    def add_directory(self, iso_prefix: str, src_dir: Path) -> int:
        if not src_dir.is_dir():
            raise FileNotFoundError(f"Source directory not found: {src_dir}")
        count = 0
        for root_str, dirs, files in os.walk(src_dir):
            # Skip transient cache / backup folders
            dirs[:] = [
                d for d in sorted(dirs)
                if d not in ("__pycache__", "backups", ".git")
            ]
            rel = Path(root_str).relative_to(src_dir)
            for f in sorted(files):
                if f.endswith(".pyc"):
                    continue
                rel_posix = (rel / f).as_posix() if str(rel) != "." else f
                target = f"{iso_prefix.strip('/')}/{rel_posix}" if iso_prefix.strip("/") else rel_posix
                self.add_file(target, Path(root_str) / f)
                count += 1
        return count

    def _make_dir_record(
        self, extent_lba: int, data_len: int, flags: int, file_id: bytes
    ) -> bytes:
        id_len = len(file_id)
        pad = b"\x00" if (id_len % 2 == 0) else b""
        rec_len = 33 + id_len + len(pad)
        if rec_len > 255:
            raise ValueError(f"Directory record too long ({rec_len} bytes)")
        return (
            struct.pack("<BB", rec_len, 0)
            + _both32(extent_lba)
            + _both32(data_len)
            + _rec_datetime(self.now)
            + struct.pack("<BBB", flags, 0, 0)
            + _both16(1)  # volume sequence number
            + struct.pack("<B", id_len)
            + file_id
            + pad
        )

    def _pack_dir_records(self, records: List[bytes]) -> bytes:
        """Pack directory records into 2048-byte sectors without crossing sector boundaries."""
        out = bytearray()
        for rec in records:
            rem = SECTOR_SIZE - (len(out) % SECTOR_SIZE)
            if len(rec) > rem and (len(out) % SECTOR_SIZE) != 0:
                out.extend(b"\x00" * rem)
            out.extend(rec)
        if len(out) == 0:
            out.extend(b"\x00" * SECTOR_SIZE)
        elif len(out) % SECTOR_SIZE != 0:
            out.extend(b"\x00" * (SECTOR_SIZE - (len(out) % SECTOR_SIZE)))
        return bytes(out)

    def _assign_names(self, node: IsoDir) -> None:
        used_iso: set[str] = set()
        for d in node.subdirs.values():
            d.iso_name = _sanitize_iso_name(d.name, is_dir=True, existing=used_iso)
            d.joliet_bytes = _joliet_name(d.name, is_dir=True)
            self._assign_names(d)
        for f in node.files.values():
            f.iso_name = _sanitize_iso_name(f.name, is_dir=False, existing=used_iso)
            f.joliet_bytes = _joliet_name(f.name, is_dir=False)

    def _bfs_dirs(self, joliet: bool) -> List[IsoDir]:
        result: List[IsoDir] = []
        queue: List[IsoDir] = [self.root]
        while queue:
            cur = queue.pop(0)
            result.append(cur)
            children = list(cur.subdirs.values())
            if joliet:
                children.sort(key=lambda d: d.joliet_bytes)
            else:
                children.sort(key=lambda d: d.iso_name.encode("ascii"))
            queue.extend(children)
        for idx, d in enumerate(result, start=1):
            if joliet:
                d.joliet_dir_num = idx
            else:
                d.iso_dir_num = idx
        return result

    def _build_dir_bytes(self, d: IsoDir, joliet: bool) -> bytes:
        parent = d.parent or d
        self_lba = d.joliet_lba if joliet else d.iso_lba
        self_size = d.joliet_size if joliet else d.iso_size
        par_lba = parent.joliet_lba if joliet else parent.iso_lba
        par_size = parent.joliet_size if joliet else parent.iso_size

        records: List[bytes] = [
            self._make_dir_record(self_lba, self_size, 0x02, b"\x00"),
            self._make_dir_record(par_lba, par_size, 0x02, b"\x01"),
        ]

        entries: List[Tuple[bytes, int, int, int]] = []
        for sub in d.subdirs.values():
            ident = sub.joliet_bytes if joliet else sub.iso_name.encode("ascii")
            lba = sub.joliet_lba if joliet else sub.iso_lba
            sz = sub.joliet_size if joliet else sub.iso_size
            entries.append((ident, lba, sz, 0x02))
        for fl in d.files.values():
            ident = fl.joliet_bytes if joliet else fl.iso_name.encode("ascii")
            entries.append((ident, fl.extent_lba, fl.size, 0x00))

        entries.sort(key=lambda x: x[0])
        for ident, lba, sz, flags in entries:
            records.append(self._make_dir_record(lba, sz, flags, ident))

        return self._pack_dir_records(records)

    def _build_path_tables(self, dirs: List[IsoDir], joliet: bool) -> Tuple[bytes, bytes]:
        l_tbl = bytearray()
        m_tbl = bytearray()
        for d in dirs:
            if d is self.root:
                ident = b"\x00"
                parent_num = 1
            else:
                ident = d.joliet_bytes if joliet else d.iso_name.encode("ascii")
                assert d.parent is not None
                parent_num = d.parent.joliet_dir_num if joliet else d.parent.iso_dir_num
            lba = d.joliet_lba if joliet else d.iso_lba
            pad = b"\x00" if (len(ident) % 2 == 1) else b""
            l_tbl.extend(struct.pack("<BBIH", len(ident), 0, lba, parent_num) + ident + pad)
            m_tbl.extend(struct.pack(">BBIH", len(ident), 0, lba, parent_num) + ident + pad)
        return bytes(l_tbl), bytes(m_tbl)

    def _build_volume_descriptor(
        self,
        vd_type: int,
        vol_space_sectors: int,
        path_table_size: int,
        l_table_lba: int,
        m_table_lba: int,
        root_record: bytes,
        joliet: bool,
    ) -> bytes:
        vd = bytearray(SECTOR_SIZE)
        vd[0] = vd_type
        vd[1:6] = b"CD001"
        vd[6] = 1  # version

        if joliet:
            vd[8:40] = _pad_utf16be("WIN32", 32)
            vd[40:72] = _pad_utf16be(self.volume_id, 32)
            # Joliet UCS-2 Level 3 escape sequence
            vd[88:91] = b"%/E"
            vd[190:318] = _pad_utf16be("", 128)
            vd[318:446] = _pad_utf16be("STEALTHVM", 128)
            vd[446:574] = _pad_utf16be("BUILD_AUTOUNATTEND_ISO", 128)
            vd[574:702] = _pad_utf16be("PYTHON_STDLIB_ISO9660", 128)
            vd[702:738] = _pad_utf16be("", 36)
            vd[738] = 0x20
            vd[739:775] = _pad_utf16be("", 36)
            vd[775] = 0x20
            vd[776:812] = _pad_utf16be("", 36)
            vd[812] = 0x20
        else:
            vd[8:40] = _pad_ascii("WIN32", 32)
            vd[40:72] = _pad_ascii(self.volume_id, 32)
            vd[190:318] = _pad_ascii("", 128)
            vd[318:446] = _pad_ascii("STEALTHVM", 128)
            vd[446:574] = _pad_ascii("BUILD_AUTOUNATTEND_ISO", 128)
            vd[574:702] = _pad_ascii("PYTHON_STDLIB_ISO9660", 128)
            vd[702:739] = _pad_ascii("", 37)
            vd[739:776] = _pad_ascii("", 37)
            vd[776:813] = _pad_ascii("", 37)

        vd[80:88] = _both32(vol_space_sectors)
        vd[120:124] = _both16(1)  # volume set size
        vd[124:128] = _both16(1)  # volume sequence number
        vd[128:132] = _both16(SECTOR_SIZE)
        vd[132:140] = _both32(path_table_size)
        vd[140:144] = struct.pack("<I", l_table_lba)
        vd[148:152] = struct.pack(">I", m_table_lba)
        assert len(root_record) == 34
        vd[156:190] = root_record

        dt_bytes = _pvd_datetime(self.now)
        vd[813:830] = dt_bytes  # creation
        vd[830:847] = dt_bytes  # modification
        vd[847:864] = b"0" * 16 + b"\x00"  # expiration
        vd[864:881] = dt_bytes  # effective
        vd[881] = 1  # file structure version
        return bytes(vd)

    def write_iso(self, output_path: Path) -> Tuple[int, int]:
        """Write complete ISO-9660 + Joliet image. Returns (file_count, total_bytes)."""
        self._assign_names(self.root)
        iso_dirs = self._bfs_dirs(joliet=False)
        jol_dirs = self._bfs_dirs(joliet=True)

        # Compute exact directory sizes (independent of LBAs because record lengths are constant)
        for d in iso_dirs:
            d.iso_size = len(self._build_dir_bytes(d, joliet=False))
        for d in jol_dirs:
            d.joliet_size = len(self._build_dir_bytes(d, joliet=True))

        # Layout sectors:
        #   0..15  : System Area (16 sectors)
        #   16     : Primary Volume Descriptor (PVD)
        #   17     : Supplementary Volume Descriptor (Joliet SVD)
        #   18     : Volume Descriptor Set Terminator
        #   19..   : ISO L-Path Table, ISO M-Path Table, Joliet L-Path Table, Joliet M-Path Table
        #   next   : ISO Directory Extents
        #   next   : Joliet Directory Extents
        #   next   : Shared File Data Extents
        cur_lba = 19

        iso_l_tmp, _ = self._build_path_tables(iso_dirs, joliet=False)
        iso_pt_sectors = (len(iso_l_tmp) + SECTOR_SIZE - 1) // SECTOR_SIZE
        iso_l_lba = cur_lba
        cur_lba += iso_pt_sectors
        iso_m_lba = cur_lba
        cur_lba += iso_pt_sectors

        jol_l_tmp, _ = self._build_path_tables(jol_dirs, joliet=True)
        jol_pt_sectors = (len(jol_l_tmp) + SECTOR_SIZE - 1) // SECTOR_SIZE
        jol_l_lba = cur_lba
        cur_lba += jol_pt_sectors
        jol_m_lba = cur_lba
        cur_lba += jol_pt_sectors

        for d in iso_dirs:
            d.iso_lba = cur_lba
            cur_lba += d.iso_size // SECTOR_SIZE

        for d in jol_dirs:
            d.joliet_lba = cur_lba
            cur_lba += d.joliet_size // SECTOR_SIZE

        all_files: List[IsoFile] = []
        for d in iso_dirs:
            for fl in sorted(d.files.values(), key=lambda x: x.iso_name):
                fl.extent_lba = cur_lba if fl.size > 0 else 0
                if fl.size > 0:
                    cur_lba += (fl.size + SECTOR_SIZE - 1) // SECTOR_SIZE
                all_files.append(fl)

        total_sectors = cur_lba
        # Add 150-sector post-gap pad? Not required for virtual optical drives, 2 sectors is plenty.
        total_sectors += 2

        iso_l_tbl, iso_m_tbl = self._build_path_tables(iso_dirs, joliet=False)
        jol_l_tbl, jol_m_tbl = self._build_path_tables(jol_dirs, joliet=True)

        pvd_root_rec = self._make_dir_record(self.root.iso_lba, self.root.iso_size, 0x02, b"\x00")
        svd_root_rec = self._make_dir_record(self.root.joliet_lba, self.root.joliet_size, 0x02, b"\x00")

        pvd = self._build_volume_descriptor(
            vd_type=1,
            vol_space_sectors=total_sectors,
            path_table_size=len(iso_l_tbl),
            l_table_lba=iso_l_lba,
            m_table_lba=iso_m_lba,
            root_record=pvd_root_rec,
            joliet=False,
        )
        svd = self._build_volume_descriptor(
            vd_type=2,
            vol_space_sectors=total_sectors,
            path_table_size=len(jol_l_tbl),
            l_table_lba=jol_l_lba,
            m_table_lba=jol_m_lba,
            root_record=svd_root_rec,
            joliet=True,
        )
        term = bytearray(SECTOR_SIZE)
        term[0] = 255
        term[1:6] = b"CD001"
        term[6] = 1

        def pad_sector(b: bytes) -> bytes:
            rem = len(b) % SECTOR_SIZE
            return b if rem == 0 else b + b"\x00" * (SECTOR_SIZE - rem)

        output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "wb") as f:
            # Sectors 0..15
            f.write(b"\x00" * (16 * SECTOR_SIZE))
            # Sectors 16..18
            f.write(pvd)
            f.write(svd)
            f.write(bytes(term))
            # Path tables
            f.write(pad_sector(iso_l_tbl))
            f.write(pad_sector(iso_m_tbl))
            f.write(pad_sector(jol_l_tbl))
            f.write(pad_sector(jol_m_tbl))
            # ISO directory extents
            for d in iso_dirs:
                f.write(self._build_dir_bytes(d, joliet=False))
            # Joliet directory extents
            for d in jol_dirs:
                f.write(self._build_dir_bytes(d, joliet=True))
            # File data extents
            for fl in all_files:
                if fl.size > 0:
                    data = fl.read_bytes()
                    assert len(data) == fl.size
                    f.write(pad_sector(data))
            # Trailing 2-sector pad
            f.write(b"\x00" * (2 * SECTOR_SIZE))

        total_bytes = output_path.stat().st_size
        assert total_bytes == total_sectors * SECTOR_SIZE, (
            f"Size mismatch: {total_bytes} != {total_sectors * SECTOR_SIZE}"
        )
        return len(all_files), total_bytes


# ==============================================================================
# CLI Entrypoint
# ==============================================================================

def main() -> int:
    script_dir = Path(__file__).resolve().parent
    project_root = script_dir.parent.parent

    parser = argparse.ArgumentParser(
        description="Build unattended Windows 10 IoT Enterprise LTSC 2021 + Payload ISO."
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=script_dir / "oem-autounattend.iso",
        help="Destination ISO path (default: windows-host/virtualbox/oem-autounattend.iso)",
    )
    parser.add_argument(
        "--image-index",
        type=int,
        default=2,
        help="WIM image index (default: 2 = Windows 10 IoT Enterprise LTSC 2021)",
    )
    parser.add_argument("--hostname", default="DESKTOP-7K9M2P4", help="Guest hostname")
    parser.add_argument("--username", default="Alex", help="Local admin username")
    parser.add_argument(
        "--password",
        default=None,
        help="Local admin password (prefer --password-file, VM_ADMIN_PASSWORD env var, or --generate-password)",
    )
    parser.add_argument(
        "--password-file",
        type=Path,
        default=None,
        help="Read local admin password from a local restricted-ACL text file (first line)",
    )
    parser.add_argument(
        "--generate-password",
        action="store_true",
        help="Generate a random 24-character password and save it to --password-out (never printed to stdout)",
    )
    parser.add_argument(
        "--password-out",
        type=Path,
        default=project_root / "ai-control" / "keys" / "guest_password.local.txt",
        help="Destination restricted-ACL file when --generate-password is used",
    )
    parser.add_argument("--timezone", default="Eastern Standard Time", help="Windows timezone")
    parser.add_argument(
        "--product-key",
        default="QPM6N-7J2WJ-P88HH-P3YRH-YY74H",
        help="OEM/setup product key for Windows 10 IoT Enterprise LTSC 2021 (empty string to omit)",
    )
    parser.add_argument(
        "--ssh-pubkey",
        type=Path,
        default=project_root / "ai-control" / "keys" / "vm_ed25519.pub",
        help="Path to Ed25519 SSH public key",
    )
    parser.add_argument(
        "--openssh-zip",
        type=Path,
        default=script_dir / "payload-cache" / "OpenSSH-Win64.zip",
        help="Path to offline OpenSSH-Win64.zip (optional but strongly recommended)",
    )
    parser.add_argument(
        "--dump-xml",
        type=Path,
        default=None,
        help="Optional path to also write autounattend.xml for inspection",
    )
    parser.add_argument(
        "--include-avyvm-tools",
        action="store_true",
        help="Bundle AvyVM guest tools (deskbridge, AVYHOOK, AvyWiperShield, anti-debug-audit, Install-AvyVMTools.ps1)",
    )
    args = parser.parse_args()

    resolved_password = args.password or os.environ.get("VM_ADMIN_PASSWORD")
    if not resolved_password and args.password_file:
        if not args.password_file.is_file():
            print(f"[ERROR] Password file not found: {args.password_file}", file=sys.stderr)
            return 1
        resolved_password = args.password_file.read_text(encoding="utf-8").splitlines()[0].strip()
    if not resolved_password and args.generate_password:
        resolved_password = generate_strong_password(24)
        write_restricted_secret_file(args.password_out, resolved_password)
        print(f"[ OK ] Generated random admin password and saved to restricted file: {args.password_out}")
    if not resolved_password:
        print(
            "[ERROR] Admin password required. Supply --password-file <path>, VM_ADMIN_PASSWORD env var, "
            "--generate-password (writes restricted file), or --password.",
            file=sys.stderr,
        )
        return 2

    xml_text = generate_autounattend_xml(
        image_index=args.image_index,
        computer_name=args.hostname,
        username=args.username,
        password=resolved_password,
        timezone=args.timezone,
        product_key=args.product_key,
    )
    if args.dump_xml:
        args.dump_xml.parent.mkdir(parents=True, exist_ok=True)
        args.dump_xml.write_text(xml_text, encoding="utf-8")

    builder = Iso9660JolietBuilder(volume_id="OEM_STEALTH")
    builder.add_bytes("autounattend.xml", xml_text.encode("utf-8"))

    # Add SetupInsideVM.ps1
    setup_ps1 = script_dir / "SetupInsideVM.ps1"
    if not setup_ps1.is_file():
        print(f"[ERROR] Missing required script: {setup_ps1}", file=sys.stderr)
        return 1
    builder.add_file("Payload/SetupInsideVM.ps1", setup_ps1)

    # Add SSH public key
    if not args.ssh_pubkey.is_file():
        print(f"[ERROR] Missing SSH public key: {args.ssh_pubkey}", file=sys.stderr)
        return 1
    builder.add_file("Payload/vm_ed25519.pub", args.ssh_pubkey)

    # Add guest-hardening suite
    guest_hardening_dir = project_root / "guest-hardening"
    if guest_hardening_dir.is_dir():
        n = builder.add_directory("Payload/guest-hardening", guest_hardening_dir)
        print(f"[ OK ] Bundled guest-hardening/ ({n} files)")
    else:
        print(f"[WARN] guest-hardening/ not found at {guest_hardening_dir}")

    # Add vm-audit.exe and Run-VMAudit.ps1
    vm_audit = project_root / "verification" / "build" / "vm-audit.exe"
    if vm_audit.is_file():
        builder.add_file("Payload/vm-audit.exe", vm_audit)
        print(f"[ OK ] Bundled vm-audit.exe ({vm_audit.stat().st_size:,} bytes)")
    else:
        print(f"[WARN] vm-audit.exe not found at {vm_audit}")

    run_audit = project_root / "verification" / "Run-VMAudit.ps1"
    if run_audit.is_file():
        builder.add_file("Payload/Run-VMAudit.ps1", run_audit)
        print("[ OK ] Bundled Run-VMAudit.ps1")

    # Add Install-DebugTools.ps1 if already present from ai-bridge
    dbg_script = project_root / "ai-control" / "Install-DebugTools.ps1"
    if dbg_script.is_file():
        builder.add_file("Payload/Install-DebugTools.ps1", dbg_script)
        print("[ OK ] Bundled Install-DebugTools.ps1")

    # Add offline OpenSSH-Win64.zip if cached
    if args.openssh_zip and args.openssh_zip.is_file():
        builder.add_file("Payload/OpenSSH-Win64.zip", args.openssh_zip)
        print(f"[ OK ] Bundled offline OpenSSH-Win64.zip ({args.openssh_zip.stat().st_size:,} bytes)")
    else:
        print("[WARN] Offline OpenSSH-Win64.zip not found; SetupInsideVM will fall back to Windows Capability.")

    # Optional AvyVM full malware-lab payload (deskbridge, AVYHOOK, AvyWiperShield, anti-debug-audit)
    if args.include_avyvm_tools:
        avy_files = [
            ("Payload/Install-AvyVMTools.ps1", project_root / "windows-host" / "qemu" / "Install-AvyVMTools.ps1"),
            ("Payload/deskbridge.exe", project_root / "windows-host" / "qemu" / "deskbridge" / "deskbridge.exe"),
            ("Payload/anti-debug-audit.exe", project_root / "debug-audit" / "build" / "anti-debug-audit.exe"),
            ("Payload/avyhook/AVYHOOK.dp64", project_root / "windows-host" / "qemu" / "avyhook" / "AVYHOOK.dp64"),
            ("Payload/avyhook/AVYHOOK.dp32", project_root / "windows-host" / "qemu" / "avyhook" / "AVYHOOK.dp32"),
            ("Payload/avyhook/AVYHOOK_run.exe", project_root / "windows-host" / "qemu" / "avyhook" / "AVYHOOK_run.exe"),
            ("Payload/avyhook/avyhook_scrub.exe", project_root / "windows-host" / "qemu" / "avyhook" / "avyhook_scrub.exe"),
            ("Payload/avy-wiper-shield/AvyWiperShield.dll", project_root / "tools" / "avy-wiper-shield" / "AvyWiperShield.dll"),
            ("Payload/avy-wiper-shield/AvySafeLaunch.exe", project_root / "tools" / "avy-wiper-shield" / "AvySafeLaunch.exe"),
            ("Payload/avy-wiper-shield/AvyDllHarness.exe", project_root / "tools" / "avy-wiper-shield" / "AvyDllHarness.exe"),
        ]
        bundled = 0
        for iso_dst, src_file in avy_files:
            if src_file.is_file():
                builder.add_file(iso_dst, src_file)
                bundled += 1
            else:
                print(f"[WARN] Optional AvyVM tool missing: {src_file}")
        print(f"[ OK ] Bundled AvyVM guest suite ({bundled}/{len(avy_files)} files)")

    file_count, total_bytes = builder.write_iso(args.output)
    print(f"[ OK ] Built ISO-9660+Joliet image: {args.output}")
    print(f"       Files: {file_count} | Size: {total_bytes:,} bytes ({total_bytes / (1024 * 1024):.2f} MB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Host-to-VM AI Control, Out-of-Band Input/Memory, RE Triage & Remote Debugging Controller.

Supports Native Windows/WHPX QEMU 11.1.3 (QMP + launcher/snapshot/clipboard bridges),
Oracle VirtualBox (VBoxManage.exe), and KVM/QEMU libvirt (virsh + QMP), paired with
Windows/POSIX OpenSSH for in-band command execution, file transfers, workspace management,
binary static triage (DIE/FLOSS/PE), process/socket inspection, stealth auditing,
ScyllaHide profile tuning, Session 1 GUI launching, and headless/remote WinDbg/CDB.

Pure Python 3 standard library — zero external dependencies.
"""

from __future__ import annotations

import argparse
import base64
import importlib.util
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import time
import zlib
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent
DEFAULT_PROFILE_PATH = SCRIPT_DIR / "vm_profile.json"
DEFAULT_SSH_KEY_PATH = SCRIPT_DIR / "keys" / "vm_ed25519"

DEFAULT_VBOXMANAGE_CANDIDATES = [
    r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe",
    r"C:\Program Files (x86)\Oracle\VirtualBox\VBoxManage.exe",
]

QMP_ALLOWED_COMMANDS = {
    "query-status",
    "query-name",
    "screendump",
    "send-key",
    "input-send-event",
    "system_powerdown",
    "system_reset",
    "quit",
    "dump-guest-memory",
    "query-block",
    "query-cpus-fast",
    "cont",
}

# XT Set 1 make/break scancodes for VirtualBox `keyboardputscancode`.
VBOX_KEY_SCANCODES: Dict[str, List[str]] = {
    "esc": ["01", "81"],
    "escape": ["01", "81"],
    "1": ["02", "82"],
    "2": ["03", "83"],
    "3": ["04", "84"],
    "4": ["05", "85"],
    "5": ["06", "86"],
    "6": ["07", "87"],
    "7": ["08", "88"],
    "8": ["09", "89"],
    "9": ["0a", "8a"],
    "0": ["0b", "8b"],
    "minus": ["0c", "8c"],
    "equal": ["0d", "8d"],
    "backspace": ["0e", "8e"],
    "tab": ["0f", "8f"],
    "q": ["10", "90"],
    "w": ["11", "91"],
    "e": ["12", "92"],
    "r": ["13", "93"],
    "t": ["14", "94"],
    "y": ["15", "95"],
    "u": ["16", "96"],
    "i": ["17", "97"],
    "o": ["18", "98"],
    "p": ["19", "99"],
    "enter": ["1c", "9c"],
    "return": ["1c", "9c"],
    "ctrl": ["1d", "9d"],
    "lctrl": ["1d", "9d"],
    "a": ["1e", "9e"],
    "s": ["1f", "9f"],
    "d": ["20", "a0"],
    "f": ["21", "a1"],
    "g": ["22", "a2"],
    "h": ["23", "a3"],
    "j": ["24", "a4"],
    "k": ["25", "a5"],
    "l": ["26", "a6"],
    "lshift": ["2a", "aa"],
    "shift": ["2a", "aa"],
    "z": ["2c", "ac"],
    "x": ["2d", "ad"],
    "c": ["2e", "ae"],
    "v": ["2f", "af"],
    "b": ["30", "b0"],
    "n": ["31", "b1"],
    "m": ["32", "b2"],
    "rshift": ["36", "b6"],
    "alt": ["38", "b8"],
    "lalt": ["38", "b8"],
    "space": ["39", "b9"],
    "capslock": ["3a", "ba"],
    "f1": ["3b", "bb"],
    "f2": ["3c", "bc"],
    "f3": ["3d", "bd"],
    "f4": ["3e", "be"],
    "f5": ["3f", "bf"],
    "f6": ["40", "c0"],
    "f7": ["41", "c1"],
    "f8": ["42", "c2"],
    "f9": ["43", "c3"],
    "f10": ["44", "c4"],
    "f11": ["57", "d7"],
    "f12": ["58", "d8"],
    "home": ["e0", "47", "e0", "c7"],
    "up": ["e0", "48", "e0", "c8"],
    "pageup": ["e0", "49", "e0", "c9"],
    "left": ["e0", "4b", "e0", "cb"],
    "right": ["e0", "4d", "e0", "cd"],
    "end": ["e0", "4f", "e0", "cf"],
    "down": ["e0", "50", "e0", "d0"],
    "pagedown": ["e0", "51", "e0", "d1"],
    "insert": ["e0", "52", "e0", "d2"],
    "delete": ["e0", "53", "e0", "d3"],
    "del": ["e0", "53", "e0", "d3"],
    "win": ["e0", "5b", "e0", "db"],
    "lwin": ["e0", "5b", "e0", "db"],
    "super": ["e0", "5b", "e0", "db"],
    "rwin": ["e0", "5c", "e0", "dc"],
    "menu": ["e0", "5d", "e0", "dd"],
    "rctrl": ["e0", "1d", "e0", "9d"],
    "ralt": ["e0", "38", "e0", "b8"],
}

VBOX_MODIFIER_PAIRS: Dict[str, Tuple[List[str], List[str]]] = {
    "ctrl": (["1d"], ["9d"]),
    "lctrl": (["1d"], ["9d"]),
    "rctrl": (["e0", "1d"], ["e0", "9d"]),
    "alt": (["38"], ["b8"]),
    "lalt": (["38"], ["b8"]),
    "ralt": (["e0", "38"], ["e0", "b8"]),
    "shift": (["2a"], ["aa"]),
    "lshift": (["2a"], ["aa"]),
    "rshift": (["36"], ["b6"]),
    "win": (["e0", "5b"], ["e0", "db"]),
    "lwin": (["e0", "5b"], ["e0", "db"]),
    "super": (["e0", "5b"], ["e0", "db"]),
}

# Linux KEY_* names for `virsh send-key --codeset linux`
VIRSH_LINUX_KEYMAP: Dict[str, str] = {
    "esc": "KEY_ESC",
    "escape": "KEY_ESC",
    "enter": "KEY_ENTER",
    "return": "KEY_ENTER",
    "tab": "KEY_TAB",
    "space": "KEY_SPACE",
    "backspace": "KEY_BACKSPACE",
    "ctrl": "KEY_LEFTCTRL",
    "lctrl": "KEY_LEFTCTRL",
    "rctrl": "KEY_RIGHTCTRL",
    "alt": "KEY_LEFTALT",
    "lalt": "KEY_LEFTALT",
    "ralt": "KEY_RIGHTALT",
    "shift": "KEY_LEFTSHIFT",
    "lshift": "KEY_LEFTSHIFT",
    "rshift": "KEY_RIGHTSHIFT",
    "win": "KEY_LEFTMETA",
    "lwin": "KEY_LEFTMETA",
    "super": "KEY_LEFTMETA",
    "up": "KEY_UP",
    "down": "KEY_DOWN",
    "left": "KEY_LEFT",
    "right": "KEY_RIGHT",
    "home": "KEY_HOME",
    "end": "KEY_END",
    "pageup": "KEY_PAGEUP",
    "pagedown": "KEY_PAGEDOWN",
    "insert": "KEY_INSERT",
    "delete": "KEY_DELETE",
    "del": "KEY_DELETE",
}
for _i in range(1, 13):
    VIRSH_LINUX_KEYMAP[f"f{_i}"] = f"KEY_F{_i}"
for _ch in "abcdefghijklmnopqrstuvwxyz0123456789":
    VIRSH_LINUX_KEYMAP[_ch] = f"KEY_{_ch.upper()}"

# QEMU QKeyCode mapping for ASCII characters & named keys / chords
QMP_PLAIN_CHARS: Dict[str, str] = {
    " ": "spc",
    "\n": "ret",
    "\r": "ret",
    "\t": "tab",
    "-": "minus",
    "=": "equal",
    ";": "semicolon",
    "'": "apostrophe",
    ",": "comma",
    ".": "dot",
    "/": "slash",
    "[": "bracket_left",
    "]": "bracket_right",
    "\\": "backslash",
    "`": "grave_accent",
}

QMP_SHIFT_CHARS: Dict[str, str] = {
    "!": "1",
    "@": "2",
    "#": "3",
    "$": "4",
    "%": "5",
    "^": "6",
    "&": "7",
    "*": "8",
    "(": "9",
    ")": "0",
    "_": "minus",
    "+": "equal",
    ":": "semicolon",
    '"': "apostrophe",
    "<": "comma",
    ">": "dot",
    "?": "slash",
    "{": "bracket_left",
    "}": "bracket_right",
    "|": "backslash",
    "~": "grave_accent",
}

QMP_NAMED_KEYS: Dict[str, str] = {
    "esc": "esc",
    "escape": "esc",
    "enter": "ret",
    "return": "ret",
    "ret": "ret",
    "tab": "tab",
    "backspace": "backspace",
    "space": "spc",
    "spc": "spc",
    "up": "up",
    "down": "down",
    "left": "left",
    "right": "right",
    "home": "home",
    "end": "end",
    "pageup": "pgup",
    "pgup": "pgup",
    "pagedown": "pgdn",
    "pgdn": "pgdn",
    "insert": "insert",
    "ins": "insert",
    "delete": "delete",
    "del": "delete",
    "ctrl": "ctrl",
    "lctrl": "ctrl",
    "rctrl": "ctrl_r",
    "alt": "alt",
    "lalt": "alt",
    "ralt": "alt_r",
    "shift": "shift",
    "lshift": "shift",
    "rshift": "shift_r",
    "win": "meta_l",
    "lwin": "meta_l",
    "super": "meta_l",
    "meta": "meta_l",
    "rwin": "meta_r",
    "capslock": "caps_lock",
    "print": "print",
    "prtsc": "print",
    "sysrq": "sysrq",
    "menu": "menu",
    "pause": "pause",
    "minus": "minus",
    "equal": "equal",
    "plus": "equal",
    "slash": "slash",
    "backslash": "backslash",
    "dot": "dot",
    "comma": "comma",
}
for _i in range(1, 13):
    QMP_NAMED_KEYS[f"f{_i}"] = f"f{_i}"
for _ch in "abcdefghijklmnopqrstuvwxyz0123456789":
    QMP_NAMED_KEYS[_ch] = _ch

GUI_APP_ALIASES: Dict[str, str] = {
    "avyhook": r"C:\Users\Alex\Tools\AVYHOOK\x64\AVYHOOK.exe",
    "avyhook64": r"C:\Users\Alex\Tools\AVYHOOK\x64\AVYHOOK.exe",
    "avyhook32": r"C:\Users\Alex\Tools\AVYHOOK\x32\AVYHOOK32.exe",
    "avyhook-die": r"C:\Users\Alex\Tools\AVYHOOK\die\AVYHOOK_die.exe",
    "avyhook-pe": r"C:\Users\Alex\Tools\AVYHOOK\pebear\AVYHOOK_pe.exe",
    "avyhook-mon": r"C:\Users\Alex\Tools\AVYHOOK\tools\AVYHOOK_mon.exe",
    "avyhook-exp": r"C:\Users\Alex\Tools\AVYHOOK\tools\AVYHOOK_exp.exe",
    "avyhook-net": r"C:\Users\Alex\Tools\AVYHOOK\tools\AVYHOOK_net.exe",
    "x64dbg": r"C:\Users\Alex\Tools\AVYHOOK\x64\AVYHOOK.exe",
    "x64dbg-stealth": r"C:\Users\Alex\Tools\AVYHOOK\x64\AVYHOOK.exe",
    "labdbg64": r"C:\Users\Alex\Tools\AVYHOOK\x64\AVYHOOK.exe",
    "x32dbg": r"C:\Users\Alex\Tools\AVYHOOK\x32\AVYHOOK32.exe",
    "windbg": r"C:\Users\Alex\Tools\WinDbg\x64\windbg.exe",
    "die": r"C:\Users\Alex\Tools\AVYHOOK\die\AVYHOOK_die.exe",
    "pe-bear": r"C:\Users\Alex\Tools\AVYHOOK\pebear\AVYHOOK_pe.exe",
    "procmon": r"C:\Users\Alex\Tools\AVYHOOK\tools\AVYHOOK_mon.exe",
    "procexp": r"C:\Users\Alex\Tools\AVYHOOK\tools\AVYHOOK_exp.exe",
    "autoruns": r"C:\Users\Alex\Tools\Sysinternals\Autoruns\Autoruns64.exe",
    "tcpview": r"C:\Users\Alex\Tools\AVYHOOK\tools\AVYHOOK_net.exe",
    "winobj": r"C:\Users\Alex\Tools\Sysinternals\WinObj\Winobj64.exe",
    "brave": r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
    "notepad": r"C:\Windows\System32\notepad.exe",
    "cmd": r"C:\Windows\System32\cmd.exe",
    "powershell": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
    "explorer": r"C:\Windows\explorer.exe",
}

EDITABLE_PROFILE_FIELDS = {
    "vm_name",
    "ssh_host",
    "ssh_port",
    "ssh_user",
    "ssh_key",
    "debug_port",
    "kdnet_port",
    "qmp_port",
    "audit_exe",
    "debug_tools_dir",
    "ai_work_dir",
    "benchmarks_dir",
    "qemu_memory_mb",
    "qemu_cpu_brand",
    "qemu_stealth",
    "qemu_usb_tablet",
    "qemu_oem_tables",
    "qemu_debug_port_forward",
}


class ControllerError(RuntimeError):
    """Raised when a VM controller operation fails."""

    def __init__(self, message: str, details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(message)
        self.details: Dict[str, Any] = details or {}


def detect_vboxmanage(configured: Optional[str] = None) -> str:
    """Auto-detect VBoxManage executable path."""
    if configured and Path(configured).is_file():
        return configured
    found = shutil.which("VBoxManage") or shutil.which("VBoxManage.exe")
    if found:
        return found
    env_dir = os.environ.get("VBOX_MSI_INSTALL_PATH") or os.environ.get("VBOX_INSTALL_PATH")
    if env_dir:
        candidate = Path(env_dir) / "VBoxManage.exe"
        if candidate.is_file():
            return str(candidate)
    for path_str in DEFAULT_VBOXMANAGE_CANDIDATES:
        if Path(path_str).is_file():
            return path_str
    return configured or "VBoxManage.exe"


def detect_executable(name: str, windows_fallbacks: Sequence[str] = ()) -> str:
    """Locate an executable via PATH or known Windows locations."""
    found = shutil.which(name)
    if found:
        return found
    for fallback in windows_fallbacks:
        if Path(fallback).is_file():
            return fallback
    return name


def _ppm_p6_to_png_bytes(ppm_data: bytes) -> bytes:
    """Convert raw binary PPM (P6, maxval 255) to PNG using Python stdlib only."""
    idx = 0
    n = len(ppm_data)

    def next_token() -> bytes:
        nonlocal idx
        while idx < n:
            b = ppm_data[idx]
            if b in (9, 10, 13, 32):
                idx += 1
            elif b == 35:  # '#' comment
                while idx < n and ppm_data[idx] != 10:
                    idx += 1
            else:
                break
        start = idx
        while idx < n and ppm_data[idx] not in (9, 10, 13, 32, 35):
            idx += 1
        return ppm_data[start:idx]

    magic = next_token()
    if magic != b"P6":
        raise ControllerError(f"Unsupported PPM format: {magic!r}")
    width = int(next_token())
    height = int(next_token())
    maxval = int(next_token())
    if maxval != 255 or width <= 0 or height <= 0:
        raise ControllerError(f"Unsupported PPM header: {width}x{height} maxval={maxval}")
    if idx < n and ppm_data[idx] in (9, 10, 13, 32):
        idx += 1
    expected = width * height * 3
    pixels = ppm_data[idx : idx + expected]
    if len(pixels) != expected:
        raise ControllerError(f"Truncated PPM pixel data ({len(pixels)} != {expected})")

    stride = width * 3
    raw_rows = bytearray()
    for y in range(height):
        raw_rows.append(0)
        row_start = y * stride
        raw_rows.extend(pixels[row_start : row_start + stride])

    def png_chunk(chunk_type: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(raw_rows), level=6)
    return b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", ihdr) + png_chunk(b"IDAT", idat) + png_chunk(b"IEND", b"")


def encode_powershell_command(script: str) -> str:
    """Encode a PowerShell script as UTF-16LE Base64 for -EncodedCommand."""
    return base64.b64encode(script.encode("utf-16-le")).decode("ascii")


def _ps_b64_utf8(value: str) -> str:
    """Encode a plain string as UTF-8 Base64 for safe interpolation inside PowerShell."""
    return base64.b64encode(value.encode("utf-8")).decode("ascii")


def split_key_scancodes(key_spec: str) -> List[str]:
    """Resolve a key name, chord (e.g. ctrl+alt+del), or hex scancodes for VirtualBox."""
    spec = key_spec.strip().lower()
    if not spec:
        raise ControllerError("Empty key specification.")

    tokens = re.split(r"[\s,]+", spec)
    if all(re.fullmatch(r"(?:0x)?[0-9a-f]{2}", tok) for tok in tokens):
        return [tok[-2:] for tok in tokens]

    if "+" not in spec:
        if spec in VBOX_KEY_SCANCODES:
            return list(VBOX_KEY_SCANCODES[spec])
        raise ControllerError(
            f"Unknown key name '{key_spec}'. Use a known key (enter, esc, tab, win, f1..f12, "
            "ctrl+alt+del, etc.) or space-separated hex XT Set-1 scancodes (e.g. '1c 9c')."
        )

    parts = [p.strip() for p in spec.split("+") if p.strip()]
    if len(parts) < 2:
        raise ControllerError(f"Invalid key chord '{key_spec}'.")

    makes: List[str] = []
    breaks: List[str] = []
    for mod in parts[:-1]:
        if mod in VBOX_MODIFIER_PAIRS:
            m_make, m_break = VBOX_MODIFIER_PAIRS[mod]
            makes.extend(m_make)
            breaks = m_break + breaks
        elif mod in VBOX_KEY_SCANCODES:
            seq = VBOX_KEY_SCANCODES[mod]
            half = len(seq) // 2
            makes.extend(seq[:half])
            breaks = seq[half:] + breaks
        else:
            raise ControllerError(f"Unknown modifier key '{mod}' in chord '{key_spec}'.")

    final_key = parts[-1]
    if final_key not in VBOX_KEY_SCANCODES:
        raise ControllerError(f"Unknown key '{final_key}' in chord '{key_spec}'.")

    return makes + list(VBOX_KEY_SCANCODES[final_key]) + breaks


def _qmp_key_objects_for_spec(key_spec: str) -> List[Dict[str, str]]:
    """Resolve a key name or shortcut chord (e.g. 'win+r') to QMP KeyValue dicts."""
    spec = key_spec.strip().lower()
    if not spec:
        raise ControllerError("Empty key specification.")
    parts = [p.strip() for p in spec.split("+") if p.strip()]
    if not parts:
        raise ControllerError(f"Invalid key specification: {key_spec}")
    keys: List[Dict[str, str]] = []
    for part in parts:
        qcode = QMP_NAMED_KEYS.get(part)
        if not qcode:
            raise ControllerError(f"Unknown QMP key '{part}' in '{key_spec}'.")
        keys.append({"type": "qcode", "data": qcode})
    return keys


def _qmp_key_sequences_for_text(text: str) -> List[List[Dict[str, str]]]:
    """Convert printable ASCII text into a sequence of QMP send-key KeyValue lists."""
    seqs: List[List[Dict[str, str]]] = []
    for ch in text:
        if ch in QMP_PLAIN_CHARS:
            seqs.append([{"type": "qcode", "data": QMP_PLAIN_CHARS[ch]}])
        elif ch in QMP_SHIFT_CHARS:
            seqs.append([
                {"type": "qcode", "data": "shift"},
                {"type": "qcode", "data": QMP_SHIFT_CHARS[ch]},
            ])
        elif "A" <= ch <= "Z":
            seqs.append([
                {"type": "qcode", "data": "shift"},
                {"type": "qcode", "data": ch.lower()},
            ])
        elif ("a" <= ch <= "z") or ("0" <= ch <= "9"):
            seqs.append([{"type": "qcode", "data": ch}])
    return seqs


@dataclass
class VMProfile:
    """Connection, hypervisor, and customization profile for the controlled VM."""

    backend: str = "virtualbox"
    vm_name: str = "Win10-LTSC-Stealth"
    ssh_host: str = "127.0.0.1"
    ssh_port: int = 2222
    ssh_user: str = "Alex"
    ssh_key: str = str(DEFAULT_SSH_KEY_PATH)
    debug_port: int = 5005
    kdnet_port: int = 50000
    vboxmanage: str = r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
    virsh: str = "virsh"
    qmp_port: int = 4445
    audit_exe: str = r"C:\Tools\StealthVM\vm-audit.exe"
    debug_tools_dir: str = r"C:\Tools\Debug"
    ai_work_dir: str = r"C:\Users\Alex\Desktop\ai work"
    benchmarks_dir: str = r"C:\Users\Alex\Tools\Benchmarks"
    qemu_launcher: str = str(PROJECT_ROOT / "windows-host" / "qemu" / "launch.py")
    qemu_snapshot_manager: str = str(PROJECT_ROOT / "windows-host" / "qemu" / "snapshot_manager.py")
    qemu_clipboard_bridge: str = str(PROJECT_ROOT / "windows-host" / "qemu" / "clipboard_bridge.py")
    qemu_memory_mb: int = 6144
    qemu_cpu_brand: str = "Intel(R) Core(TM) i7-9750H CPU @ 2.60GHz"
    qemu_stealth: bool = True
    qemu_usb_tablet: bool = True
    qemu_oem_tables: bool = True
    qemu_debug_port_forward: Optional[int] = 5005

    @classmethod
    def load(cls, profile_path: Optional[Path] = None, auto_create: bool = True) -> "VMProfile":
        path = Path(profile_path) if profile_path else DEFAULT_PROFILE_PATH
        if path.is_file():
            raw = json.loads(path.read_text(encoding="utf-8"))
            known_fields = {f.name for f in cls.__dataclass_fields__.values()}
            filtered = {k: v for k, v in raw.items() if k in known_fields}
            profile = cls(**filtered)
        else:
            profile = cls()
            profile.vboxmanage = detect_vboxmanage(profile.vboxmanage)
            if auto_create:
                profile.save(path)

        def _resolve_rel(raw_val: str, default_rel: str) -> str:
            if raw_val:
                p = Path(raw_val)
                if p.is_absolute() and p.exists():
                    return str(p)
                if not p.is_absolute():
                    cand = PROJECT_ROOT / p
                    if cand.exists():
                        return str(cand)
            return str(PROJECT_ROOT / default_rel)

        profile.ssh_key = _resolve_rel(profile.ssh_key, "ai-control/keys/vm_ed25519")
        profile.qemu_launcher = _resolve_rel(profile.qemu_launcher, "windows-host/qemu/launch.py")
        profile.qemu_snapshot_manager = _resolve_rel(profile.qemu_snapshot_manager, "windows-host/qemu/snapshot_manager.py")
        profile.qemu_clipboard_bridge = _resolve_rel(profile.qemu_clipboard_bridge, "windows-host/qemu/clipboard_bridge.py")
        profile.vboxmanage = detect_vboxmanage(profile.vboxmanage)
        return profile

    def save(self, profile_path: Optional[Path] = None) -> Path:
        path = Path(profile_path) if profile_path else DEFAULT_PROFILE_PATH
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(asdict(self), indent=2) + "\n", encoding="utf-8")
        return path


class VMController:
    """Unified Host-to-VM controller supporting Native QEMU, VirtualBox, and libvirt + OpenSSH."""

    def __init__(self, profile: Optional[VMProfile] = None, profile_path: Optional[Path] = None) -> None:
        self.profile_path = Path(profile_path) if profile_path else DEFAULT_PROFILE_PATH
        self.profile = profile if profile is not None else VMProfile.load(self.profile_path)
        self.ssh_bin = detect_executable("ssh", [r"C:\Windows\System32\OpenSSH\ssh.exe"])
        self.scp_bin = detect_executable("scp", [r"C:\Windows\System32\OpenSSH\scp.exe"])

    # ------------------------------------------------------------------
    # Low-level process & QMP helpers
    # ------------------------------------------------------------------

    def _run(
        self,
        cmd: Sequence[str],
        timeout: int = 60,
        check: bool = False,
        stdin_text: Optional[str] = None,
    ) -> Dict[str, Any]:
        started = time.monotonic()
        try:
            proc = subprocess.run(
                list(cmd),
                input=stdin_text,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            elapsed = round(time.monotonic() - started, 3)
            result = {
                "ok": proc.returncode == 0,
                "exit_code": proc.returncode,
                "stdout": proc.stdout,
                "stderr": proc.stderr,
                "duration_sec": elapsed,
                "cmd": list(cmd),
            }
            if check and proc.returncode != 0:
                msg = (proc.stderr or proc.stdout or f"Command exited with {proc.returncode}").strip()
                raise ControllerError(msg, details=result)
            return result
        except FileNotFoundError as exc:
            raise ControllerError(
                f"Executable not found: {cmd[0]}",
                details={"cmd": list(cmd), "error": str(exc)},
            ) from exc
        except subprocess.TimeoutExpired as exc:
            elapsed = round(time.monotonic() - started, 3)
            raise ControllerError(
                f"Command timed out after {timeout}s: {' '.join(cmd[:4])}",
                details={
                    "cmd": list(cmd),
                    "timeout": timeout,
                    "duration_sec": elapsed,
                    "stdout": exc.stdout.decode("utf-8", errors="replace")
                    if isinstance(exc.stdout, bytes)
                    else (exc.stdout or ""),
                    "stderr": exc.stderr.decode("utf-8", errors="replace")
                    if isinstance(exc.stderr, bytes)
                    else (exc.stderr or ""),
                },
            ) from exc

    def _vbox(self, *args: str, timeout: int = 60, check: bool = True) -> Dict[str, Any]:
        return self._run([self.profile.vboxmanage, *args], timeout=timeout, check=check)

    def _virsh(self, *args: str, timeout: int = 60, check: bool = True) -> Dict[str, Any]:
        return self._run([self.profile.virsh, *args], timeout=timeout, check=check)

    def _backend(self) -> str:
        b = (self.profile.backend or "virtualbox").strip().lower()
        if b not in ("virtualbox", "libvirt", "qemu"):
            raise ControllerError(f"Unsupported backend '{b}'. Expected 'virtualbox', 'libvirt', or 'qemu'.")
        return b

    def _qmp_batch(
        self,
        commands: Sequence[Tuple[str, Optional[Dict[str, Any]], float]],
        socket_timeout: float = 10.0,
    ) -> List[Any]:
        """Run an allowlisted batch of QMP commands over loopback after checking VM name."""
        for cmd_name, _, _ in commands:
            if cmd_name not in QMP_ALLOWED_COMMANDS:
                raise ControllerError(f"QMP command '{cmd_name}' is not allowed by this bridge.")
        try:
            port = int(self.profile.qmp_port)
            if not 1 <= port <= 65535:
                raise ValueError("invalid port")
            sock = socket.create_connection(("127.0.0.1", port), timeout=socket_timeout)
        except (OSError, ValueError, TypeError) as exc:
            raise ControllerError(f"Cannot connect to local QEMU monitor: {exc}", {"kind": "unreachable"}) from exc

        try:
            with sock:
                sock.settimeout(socket_timeout)
                with sock.makefile("rwb", buffering=0) as stream:
                    greeting_raw = stream.readline()
                    if not greeting_raw:
                        raise ControllerError("QEMU monitor closed connection.", {"kind": "unreachable"})
                    greeting = json.loads(greeting_raw)
                    if "QMP" not in greeting:
                        raise ControllerError("Unexpected QMP greeting.")

                    def call(name: str, args: Optional[Dict[str, Any]] = None) -> Any:
                        payload: Dict[str, Any] = {"execute": name}
                        if args is not None:
                            payload["arguments"] = args
                        stream.write((json.dumps(payload) + "\n").encode("utf-8"))
                        while True:
                            line = stream.readline(1024 * 1024)
                            if not line:
                                raise ControllerError("QMP connection closed unexpectedly.")
                            message = json.loads(line)
                            if "error" in message:
                                raise ControllerError(f"QMP error: {message['error']}")
                            if "return" in message:
                                return message["return"]

                    call("qmp_capabilities")
                    actual_name = call("query-name").get("name", "")
                    if actual_name != self.profile.vm_name:
                        raise ControllerError(
                            f"QMP VM name mismatch: expected {self.profile.vm_name!r}, got {actual_name!r}."
                        )
                    results: List[Any] = []
                    for cmd_name, cmd_args, sleep_after in commands:
                        results.append(call(cmd_name, cmd_args))
                        if sleep_after > 0:
                            time.sleep(sleep_after)
                    return results
        except ControllerError:
            raise
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError) as exc:
            raise ControllerError(f"QEMU monitor disconnected: {exc}", {"kind": "unreachable"}) from exc
        except (OSError, ValueError, TypeError) as exc:
            raise ControllerError(f"QMP protocol error: {exc}") from exc

    def _qmp(
        self,
        command: str,
        arguments: Optional[Dict[str, Any]] = None,
        timeout: float = 10.0,
    ) -> Any:
        return self._qmp_batch([(command, arguments, 0.0)], socket_timeout=timeout)[0]

    def _ssh_base_args(self, connect_timeout: int = 10) -> List[str]:
        args = [
            self.ssh_bin,
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            f"ConnectTimeout={connect_timeout}",
            "-o",
            "ServerAliveInterval=15",
            "-o",
            "ServerAliveCountMax=3",
            "-p",
            str(self.profile.ssh_port),
        ]
        if self.profile.ssh_key:
            key_path = Path(self.profile.ssh_key)
            if not key_path.is_file():
                raise ControllerError(
                    f"SSH private key not found at '{key_path}'. "
                    "Generate it with: ssh-keygen -t ed25519 -N \"\" -f \"" + str(key_path) + "\""
                )
            args.extend(["-i", str(key_path)])
        return args

    def _tcp_probe(self, host: str, port: int, timeout: float = 1.5) -> bool:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except OSError:
            return False

    def _load_clipboard_module(self) -> Any:
        bridge_path = Path(self.profile.qemu_clipboard_bridge)
        if not bridge_path.is_file():
            raise ControllerError(f"Clipboard bridge script not found: {bridge_path}")
        spec = importlib.util.spec_from_file_location("qemu_clipboard_bridge", bridge_path)
        if spec is None or spec.loader is None:
            raise ControllerError(f"Failed to import clipboard bridge from {bridge_path}")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    # ------------------------------------------------------------------
    # Status & Lifecycle
    # ------------------------------------------------------------------

    def _parse_vbox_machinereadable(self, text: str) -> Dict[str, str]:
        data: Dict[str, str] = {}
        for line in text.splitlines():
            line = line.strip()
            if "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip().strip('"')
            v = v.strip()
            if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
                v = v[1:-1]
            data[k] = v
        return data

    def get_power_state(self) -> Dict[str, Any]:
        backend = self._backend()
        if backend == "qemu":
            try:
                info = self._qmp("query-status")
            except ControllerError as exc:
                if exc.details.get("kind") == "unreachable":
                    return {"exists": True, "power_state": "stopped", "raw_state": str(exc)}
                raise
            return {
                "exists": True,
                "power_state": info.get("status", "unknown"),
                "running": info.get("running", False),
            }
        if backend == "virtualbox":
            res = self._vbox("showvminfo", self.profile.vm_name, "--machinereadable", check=False)
            if not res["ok"]:
                stderr = res["stderr"].strip()
                if "Could not find a registered machine" in stderr or "VBOX_E_OBJECT_NOT_FOUND" in stderr:
                    return {"exists": False, "power_state": "not_found", "raw_state": stderr}
                raise ControllerError(stderr or "Failed to query VirtualBox VM state", details=res)
            info = self._parse_vbox_machinereadable(res["stdout"])
            return {
                "exists": True,
                "power_state": info.get("VMState", "unknown"),
                "vm_uuid": info.get("UUID", ""),
                "memory_mb": int(info["memory"]) if info.get("memory", "").isdigit() else None,
                "cpus": int(info["cpus"]) if info.get("cpus", "").isdigit() else None,
                "ostype": info.get("ostype", ""),
                "firmware": info.get("firmware", ""),
                "session_type": info.get("SessionName", ""),
            }
        res = self._virsh("domstate", self.profile.vm_name, check=False)
        if not res["ok"]:
            return {"exists": False, "power_state": "not_found", "raw_state": res["stderr"].strip()}
        return {"exists": True, "power_state": res["stdout"].strip().lower().replace(" ", "_")}

    def status(self, check_ssh: bool = True) -> Dict[str, Any]:
        vm_info = self.get_power_state()
        snapshots: List[Dict[str, Any]] = []
        if vm_info.get("exists"):
            try:
                snapshots = self.snapshot_list()["snapshots"]
            except ControllerError:
                snapshots = []

        ssh_port_open = self._tcp_probe(self.profile.ssh_host, self.profile.ssh_port, timeout=1.5)
        ssh_ready = False
        ssh_guest_hostname = None
        ssh_error = None

        if check_ssh and ssh_port_open and vm_info.get("power_state") == "running":
            try:
                probe = self.exec("hostname", powershell=False, timeout=8)
                if probe["ok"]:
                    ssh_ready = True
                    ssh_guest_hostname = probe["stdout"].strip()
                else:
                    ssh_error = (probe["stderr"] or f"exit {probe['exit_code']}").strip()
            except ControllerError as exc:
                ssh_error = str(exc)

        return {
            "ok": True,
            "backend": self._backend(),
            "vm_name": self.profile.vm_name,
            "vm": vm_info,
            "ssh": {
                "host": self.profile.ssh_host,
                "port": self.profile.ssh_port,
                "user": self.profile.ssh_user,
                "key_exists": Path(self.profile.ssh_key).is_file() if self.profile.ssh_key else False,
                "port_open": ssh_port_open,
                "reachable": ssh_ready,
                "guest_hostname": ssh_guest_hostname,
                "error": ssh_error,
            },
            "snapshots": snapshots,
            "snapshot_count": len(snapshots),
        }

    def start(
        self,
        headless: bool = False,
        separate: bool = False,
        memory_mb: Optional[int] = None,
        cpu_brand: Optional[str] = None,
        wait_for_ssh: bool = False,
        wait_timeout: int = 90,
    ) -> Dict[str, Any]:
        backend = self._backend()
        state = self.get_power_state()
        if state.get("power_state") == "running":
            return {
                "ok": True,
                "action": "start",
                "already_running": True,
                "power_state": "running",
                "vm_name": self.profile.vm_name,
            }

        if backend == "qemu":
            launcher = Path(self.profile.qemu_launcher)
            if not launcher.is_file():
                raise ControllerError(f"QEMU launcher script not found: {launcher}")
            args: List[str] = [str(launcher)]
            if self.profile.qemu_stealth:
                args.append("--stealth")
            else:
                args.extend(["--runtime", "custom-11.1.3"])
            mem = int(memory_mb or self.profile.qemu_memory_mb or 0)
            if mem >= 2048:
                args.extend(["--memory", str(mem)])
            brand = cpu_brand if cpu_brand is not None else self.profile.qemu_cpu_brand
            if brand and str(brand).lower() != "auto":
                args.extend(["--cpu-brand", str(brand)])
            args.extend(["--ssh-port", str(self.profile.ssh_port)])
            args.extend(["--qmp-port", str(self.profile.qmp_port)])
            dbg_fwd = self.profile.qemu_debug_port_forward
            if dbg_fwd is not None:
                args.extend(["--debug-port", str(dbg_fwd)])
            if headless:
                args.append("--headless")
            if not self.profile.qemu_usb_tablet:
                args.append("--no-usb-tablet")
            if not self.profile.qemu_oem_tables:
                args.append("--no-oem-tables")

            py_exe = sys.executable or "python.exe"
            cmd_parts = [subprocess.list2cmdline([py_exe, *args])]
            ps_script = (
                f"$cmdLine = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{_ps_b64_utf8(cmd_parts[0])}')); "
                "$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $cmdLine }; "
                "if ($r.ReturnValue -ne 0 -or -not $r.ProcessId) { throw ('Win32_Process Create failed: ' + $r.ReturnValue) }; "
                "Write-Output $r.ProcessId"
            )
            spawn_res = self._run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-EncodedCommand",
                    encode_powershell_command(ps_script),
                ],
                timeout=30,
                check=True,
            )
            launcher_pid = spawn_res["stdout"].strip()

            qmp_ready = False
            ssh_ready = False
            deadline = time.monotonic() + max(10, wait_timeout)
            while time.monotonic() < deadline:
                if not qmp_ready and self._tcp_probe("127.0.0.1", int(self.profile.qmp_port), timeout=1.0):
                    qmp_ready = True
                    if not wait_for_ssh:
                        break
                if wait_for_ssh and qmp_ready and self._tcp_probe(self.profile.ssh_host, self.profile.ssh_port, timeout=1.0):
                    try:
                        if self.exec("hostname", powershell=False, timeout=5)["ok"]:
                            ssh_ready = True
                            break
                    except ControllerError:
                        pass
                time.sleep(1.5)

            return {
                "ok": True,
                "action": "start",
                "backend": backend,
                "vm_name": self.profile.vm_name,
                "launcher_pid": int(launcher_pid) if launcher_pid.isdigit() else launcher_pid,
                "memory_mb": mem,
                "cpu_brand": brand,
                "headless": headless,
                "qmp_ready": qmp_ready,
                "ssh_ready": ssh_ready if wait_for_ssh else None,
            }

        if backend == "virtualbox":
            vm_type = "headless" if headless else ("separate" if separate else "gui")
            res = self._vbox("startvm", self.profile.vm_name, "--type", vm_type, timeout=60)
            return {
                "ok": True,
                "action": "start",
                "backend": backend,
                "vm_name": self.profile.vm_name,
                "start_type": vm_type,
                "stdout": res["stdout"].strip(),
            }
        res = self._virsh("start", self.profile.vm_name, timeout=60)
        return {
            "ok": True,
            "action": "start",
            "backend": backend,
            "vm_name": self.profile.vm_name,
            "start_type": "libvirt",
            "stdout": res["stdout"].strip(),
        }

    def stop(self, acpi: bool = False, wait: bool = False, wait_timeout: int = 90) -> Dict[str, Any]:
        backend = self._backend()
        state = self.get_power_state()
        if state.get("power_state") in ("poweroff", "shut_off", "saved", "aborted", "stopped"):
            return {
                "ok": True,
                "action": "stop",
                "already_stopped": True,
                "power_state": state.get("power_state"),
                "vm_name": self.profile.vm_name,
            }

        stdout = ""
        if backend == "qemu":
            if acpi:
                method = "qmp_system_powerdown"
                if self._tcp_probe(self.profile.ssh_host, self.profile.ssh_port, timeout=1.5):
                    try:
                        res = self.exec("shutdown /s /t 0", powershell=False, timeout=15)
                        if res["ok"]:
                            method = "ssh_shutdown"
                            stdout = res["stdout"].strip()
                    except ControllerError:
                        pass
                if method == "qmp_system_powerdown":
                    self._qmp("system_powerdown")
            else:
                method = "qmp_quit"
                try:
                    self._qmp("quit")
                except ControllerError as exc:
                    if exc.details.get("kind") != "unreachable":
                        raise
            mode = method
        elif backend == "virtualbox":
            mode = "acpipowerbutton" if acpi else "poweroff"
            res = self._vbox("controlvm", self.profile.vm_name, mode, timeout=60)
            stdout = res["stdout"].strip()
        else:
            mode = "shutdown" if acpi else "destroy"
            res = self._virsh(mode, self.profile.vm_name, timeout=60)
            stdout = res["stdout"].strip()

        final_state = None
        if wait:
            deadline = time.monotonic() + wait_timeout
            while time.monotonic() < deadline:
                cur = self.get_power_state().get("power_state")
                if cur in ("poweroff", "shut_off", "aborted", "stopped"):
                    final_state = cur
                    break
                time.sleep(1.5)
            if final_state is None:
                final_state = self.get_power_state().get("power_state")

        return {
            "ok": True,
            "action": "stop",
            "backend": backend,
            "vm_name": self.profile.vm_name,
            "mode": mode,
            "final_state": final_state,
            "stdout": stdout,
        }

    def reboot(self, hard: bool = False) -> Dict[str, Any]:
        backend = self._backend()
        if not hard and self._tcp_probe(self.profile.ssh_host, self.profile.ssh_port, timeout=1.5):
            try:
                res = self.exec("shutdown /r /t 0", powershell=False, timeout=15)
                if res["ok"]:
                    return {
                        "ok": True,
                        "action": "reboot",
                        "backend": backend,
                        "method": "ssh_shutdown",
                        "vm_name": self.profile.vm_name,
                        "stdout": res["stdout"].strip(),
                    }
            except ControllerError:
                pass

        if backend == "qemu":
            self._qmp("system_reset")
            return {
                "ok": True,
                "action": "reboot",
                "backend": backend,
                "method": "qmp_system_reset",
                "vm_name": self.profile.vm_name,
            }
        if backend == "virtualbox":
            res = self._vbox("controlvm", self.profile.vm_name, "reset", timeout=60)
            method = "vbox_reset"
        else:
            res = self._virsh("reboot" if not hard else "reset", self.profile.vm_name, timeout=60)
            method = "virsh_reboot" if not hard else "virsh_reset"

        return {
            "ok": True,
            "action": "reboot",
            "backend": backend,
            "method": method,
            "vm_name": self.profile.vm_name,
            "stdout": res["stdout"].strip(),
        }

    def resume(self) -> Dict[str, Any]:
        """Resume a paused QEMU or VirtualBox VM."""
        backend = self._backend()
        if backend == "qemu":
            self._qmp("cont")
            return {
                "ok": True,
                "action": "resume",
                "backend": "qemu",
                "vm_name": self.profile.vm_name,
                "power_state": self.get_power_state().get("power_state"),
            }
        if backend == "virtualbox":
            res = self._vbox("controlvm", self.profile.vm_name, "resume", timeout=30)
            return {
                "ok": True,
                "action": "resume",
                "backend": "virtualbox",
                "vm_name": self.profile.vm_name,
                "power_state": self.get_power_state().get("power_state"),
                "stdout": res["stdout"].strip(),
            }
        res = self._virsh("resume", self.profile.vm_name, timeout=30)
        return {
            "ok": True,
            "action": "resume",
            "backend": backend,
            "vm_name": self.profile.vm_name,
            "power_state": self.get_power_state().get("power_state"),
            "stdout": res["stdout"].strip(),
        }

    # ------------------------------------------------------------------
    # In-Band OpenSSH Execution & File Transfer
    # ------------------------------------------------------------------

    def exec(
        self,
        command: str,
        powershell: bool = False,
        timeout: int = 60,
    ) -> Dict[str, Any]:
        target = f"{self.profile.ssh_user}@{self.profile.ssh_host}"
        stdin_text: Optional[str] = None
        extra_ssh: List[str] = []

        if powershell:
            encoded = encode_powershell_command(command)
            encoded_cmd = (
                f"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass "
                f"-EncodedCommand {encoded}"
            )
            if len(encoded_cmd) <= 6500:
                remote_cmd = encoded_cmd
            else:
                # Stream large scripts cleanly via a single stdin line to bypass cmd.exe's 8191-char limit.
                extra_ssh = ["-T"]
                remote_cmd = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command -"
                b64_utf8 = _ps_b64_utf8(command)
                stdin_text = (
                    f"$s=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{b64_utf8}')); "
                    "& ([scriptblock]::Create($s)); if ($LASTEXITCODE) { exit $LASTEXITCODE }\n"
                )
        else:
            remote_cmd = command

        cmd = [*self._ssh_base_args(connect_timeout=min(15, max(5, timeout))), *extra_ssh, target, remote_cmd]
        res = self._run(cmd, timeout=timeout, check=False, stdin_text=stdin_text)
        return {
            "ok": res["ok"],
            "exit_code": res["exit_code"],
            "stdout": res["stdout"],
            "stderr": res["stderr"],
            "duration_sec": res["duration_sec"],
            "powershell": powershell,
            "command": command,
        }

    def _format_scp_remote(self, remote_path: str) -> str:
        normalized = remote_path.replace("\\", "/")
        return f"{self.profile.ssh_user}@{self.profile.ssh_host}:{normalized}"

    def _scp_base_args(self, recursive: bool = False, connect_timeout: int = 15) -> List[str]:
        args = [
            self.scp_bin,
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            f"ConnectTimeout={connect_timeout}",
            "-P",
            str(self.profile.ssh_port),
        ]
        if recursive:
            args.append("-r")
        if self.profile.ssh_key:
            key_path = Path(self.profile.ssh_key)
            if not key_path.is_file():
                raise ControllerError(f"SSH private key not found at '{key_path}'.")
            args.extend(["-i", str(key_path)])
        return args

    def upload(self, local_path: str, remote_path: str, timeout: int = 180) -> Dict[str, Any]:
        src = Path(local_path)
        if not src.exists():
            raise ControllerError(f"Local upload path does not exist: {src}")
        recursive = src.is_dir()
        cmd = [*self._scp_base_args(recursive=recursive), str(src), self._format_scp_remote(remote_path)]
        res = self._run(cmd, timeout=timeout, check=True)
        return {
            "ok": True,
            "action": "upload",
            "local_path": str(src.resolve()),
            "remote_path": remote_path,
            "recursive": recursive,
            "duration_sec": res["duration_sec"],
        }

    def download(
        self,
        remote_path: str,
        local_path: str,
        recursive: bool = False,
        timeout: int = 180,
    ) -> Dict[str, Any]:
        dst = Path(local_path)
        dst.parent.mkdir(parents=True, exist_ok=True)
        cmd = [*self._scp_base_args(recursive=recursive), self._format_scp_remote(remote_path), str(dst)]
        res = self._run(cmd, timeout=timeout, check=True)
        return {
            "ok": True,
            "action": "download",
            "remote_path": remote_path,
            "local_path": str(dst.resolve()),
            "recursive": recursive,
            "size_bytes": dst.stat().st_size if dst.is_file() else None,
            "duration_sec": res["duration_sec"],
        }

    # ------------------------------------------------------------------
    # Out-of-Band Framebuffer, Memory Dump & HID Keyboard/Mouse
    # ------------------------------------------------------------------

    def screenshot(self, out_path: str, include_base64: bool = False) -> Dict[str, Any]:
        out = Path(out_path).resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        backend = self._backend()

        if backend == "qemu":
            if out.suffix.lower() != ".png":
                raise ControllerError("Native QEMU screenshots require a .png path.")
            if out.exists():
                raise ControllerError(f"Screenshot destination already exists: {out}")
            try:
                self._qmp("screendump", {"filename": str(out), "format": "png"})
            except ControllerError as exc:
                if "libpng" not in str(exc).lower() and "png" not in str(exc).lower():
                    raise
                ppm_tmp = out.with_suffix(".ppm.tmp")
                try:
                    self._qmp("screendump", {"filename": str(ppm_tmp), "format": "ppm"})
                    png_bytes = _ppm_p6_to_png_bytes(ppm_tmp.read_bytes())
                    out.write_bytes(png_bytes)
                finally:
                    if ppm_tmp.exists():
                        ppm_tmp.unlink()
        elif backend == "virtualbox":
            self._vbox("controlvm", self.profile.vm_name, "screenshotpng", str(out), timeout=30)
        else:
            self._virsh("screenshot", self.profile.vm_name, str(out), timeout=30)

        if not out.is_file():
            raise ControllerError(f"Screenshot command succeeded but file was not created: {out}")

        size_bytes = out.stat().st_size
        result: Dict[str, Any] = {
            "ok": True,
            "action": "screenshot",
            "backend": backend,
            "path": str(out),
            "size_bytes": size_bytes,
            "guest_footprint": "zero (out-of-band framebuffer)",
        }
        if include_base64:
            result["mime_type"] = "image/png" if out.suffix.lower() == ".png" else "application/octet-stream"
            result["base64"] = base64.b64encode(out.read_bytes()).decode("ascii")
        return result

    def memory_dump(
        self,
        out_path: str,
        fmt: str = "elf",
        paging: bool = False,
        timeout: int = 180,
    ) -> Dict[str, Any]:
        if self._backend() != "qemu":
            raise ControllerError("Out-of-band dump-guest-memory is supported on backend='qemu'.")
        out = Path(out_path).resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        if out.exists():
            raise ControllerError(f"Memory dump destination already exists: {out}")
        args: Dict[str, Any] = {
            "paging": bool(paging),
            "protocol": f"file:{out}",
        }
        if fmt and fmt != "elf":
            args["format"] = fmt
        self._qmp("dump-guest-memory", args, timeout=float(timeout))
        if not out.is_file():
            raise ControllerError(f"QMP dump-guest-memory completed but file was not created: {out}")
        return {
            "ok": True,
            "action": "memory_dump",
            "backend": "qemu",
            "path": str(out),
            "format": fmt,
            "paging": bool(paging),
            "size_bytes": out.stat().st_size,
            "guest_footprint": "zero (out-of-band hypervisor memory dump)",
        }

    def type_text(self, text: str) -> Dict[str, Any]:
        backend = self._backend()
        if not text:
            return {"ok": True, "action": "type", "length": 0}

        if backend == "qemu":
            seqs = _qmp_key_sequences_for_text(text)
            batch: List[Tuple[str, Optional[Dict[str, Any]], float]] = [
                ("send-key", {"keys": keys, "hold-time": 18}, 0.012) for keys in seqs
            ]
            # Chunk batch into segments of 64 keys so QMP socket remains responsive
            for idx in range(0, len(batch), 64):
                self._qmp_batch(batch[idx : idx + 64], socket_timeout=20.0)
            return {
                "ok": True,
                "action": "type",
                "backend": backend,
                "chars_typed": len(seqs),
                "length": len(text),
                "guest_footprint": "zero (out-of-band QMP HID)",
            }

        if backend == "virtualbox":
            chunk_size = 128
            for idx in range(0, len(text), chunk_size):
                chunk = text[idx : idx + chunk_size]
                self._vbox("controlvm", self.profile.vm_name, "keyboardputstring", chunk, timeout=30)
            return {"ok": True, "action": "type", "backend": backend, "length": len(text)}

        for keys in _qmp_key_sequences_for_text(text):
            qmp_cmd = json.dumps({"execute": "send-key", "arguments": {"keys": keys}})
            self._virsh("qemu-monitor-command", self.profile.vm_name, qmp_cmd, timeout=15)
        return {"ok": True, "action": "type", "backend": backend, "length": len(text)}

    def send_key(self, key_spec: str) -> Dict[str, Any]:
        backend = self._backend()
        if backend == "qemu":
            keys = _qmp_key_objects_for_spec(key_spec)
            self._qmp("send-key", {"keys": keys, "hold-time": 25})
            return {
                "ok": True,
                "action": "key",
                "backend": backend,
                "key": key_spec,
                "qcodes": [k["data"] for k in keys],
                "guest_footprint": "zero (out-of-band QMP HID)",
            }
        if backend == "virtualbox":
            scancodes = split_key_scancodes(key_spec)
            self._vbox("controlvm", self.profile.vm_name, "keyboardputscancode", *scancodes, timeout=30)
            return {
                "ok": True,
                "action": "key",
                "backend": backend,
                "key": key_spec,
                "scancodes": scancodes,
            }
        parts = [p.strip().lower() for p in key_spec.split("+") if p.strip()]
        linux_keys: List[str] = []
        for p in parts:
            if p.upper().startswith("KEY_"):
                linux_keys.append(p.upper())
            elif p in VIRSH_LINUX_KEYMAP:
                linux_keys.append(VIRSH_LINUX_KEYMAP[p])
            else:
                raise ControllerError(f"Unknown libvirt key name '{p}' in '{key_spec}'.")
        self._virsh("send-key", self.profile.vm_name, "--codeset", "linux", *linux_keys, timeout=30)
        return {"ok": True, "action": "key", "backend": backend, "key": key_spec, "linux_keys": linux_keys}

    @staticmethod
    def _to_tablet_abs(x: float, y: float, screen_width: int, screen_height: int) -> Tuple[int, int]:
        if 0.0 <= x <= 1.0 and 0.0 <= y <= 1.0 and (isinstance(x, float) or isinstance(y, float)) and not (x in (0, 1) and y in (0, 1)):
            nx, ny = float(x), float(y)
        else:
            w = max(1, int(screen_width))
            h = max(1, int(screen_height))
            nx = min(1.0, max(0.0, float(x) / w))
            ny = min(1.0, max(0.0, float(y) / h))
        return max(0, min(32767, int(round(nx * 32767)))), max(0, min(32767, int(round(ny * 32767))))

    def mouse(
        self,
        action: str,
        x: Optional[float] = None,
        y: Optional[float] = None,
        button: str = "left",
        screen_width: int = 1920,
        screen_height: int = 1080,
        x2: Optional[float] = None,
        y2: Optional[float] = None,
        scroll_clicks: int = 3,
    ) -> Dict[str, Any]:
        if self._backend() != "qemu":
            raise ControllerError("Out-of-band QMP mouse injection is supported on backend='qemu'.")
        act = action.strip().lower()
        btn = button.strip().lower()
        if btn not in ("left", "middle", "right"):
            raise ControllerError(f"Invalid mouse button '{button}'. Use left|middle|right.")

        def abs_move_ev(ax: int, ay: int) -> Dict[str, Any]:
            return {
                "events": [
                    {"type": "abs", "data": {"axis": "x", "value": ax}},
                    {"type": "abs", "data": {"axis": "y", "value": ay}},
                ]
            }

        def btn_ev(bname: str, down: bool) -> Dict[str, Any]:
            return {"events": [{"type": "btn", "data": {"button": bname, "down": down}}]}

        batch: List[Tuple[str, Optional[Dict[str, Any]], float]] = []
        abs_coords: Optional[Tuple[int, int]] = None
        if x is not None and y is not None:
            abs_coords = self._to_tablet_abs(x, y, screen_width, screen_height)
            batch.append(("input-send-event", abs_move_ev(*abs_coords), 0.03))
        elif act in ("move", "drag"):
            raise ControllerError(f"Mouse action '{act}' requires x and y coordinates.")

        if act == "move":
            pass
        elif act == "click":
            batch.append(("input-send-event", btn_ev(btn, True), 0.03))
            batch.append(("input-send-event", btn_ev(btn, False), 0.02))
        elif act == "right_click":
            batch.append(("input-send-event", btn_ev("right", True), 0.03))
            batch.append(("input-send-event", btn_ev("right", False), 0.02))
        elif act == "double_click":
            for _ in range(2):
                batch.append(("input-send-event", btn_ev(btn, True), 0.025))
                batch.append(("input-send-event", btn_ev(btn, False), 0.04))
        elif act == "down":
            batch.append(("input-send-event", btn_ev(btn, True), 0.02))
        elif act == "up":
            batch.append(("input-send-event", btn_ev(btn, False), 0.02))
        elif act == "drag":
            if x2 is None or y2 is None:
                raise ControllerError("Mouse 'drag' requires x2 and y2 target coordinates.")
            ax2, ay2 = self._to_tablet_abs(x2, y2, screen_width, screen_height)
            batch.append(("input-send-event", btn_ev(btn, True), 0.04))
            steps = 6
            ax1, ay1 = abs_coords  # type: ignore[misc]
            for s in range(1, steps + 1):
                ix = int(round(ax1 + (ax2 - ax1) * (s / steps)))
                iy = int(round(ay1 + (ay2 - ay1) * (s / steps)))
                batch.append(("input-send-event", abs_move_ev(ix, iy), 0.02))
            batch.append(("input-send-event", btn_ev(btn, False), 0.02))
        elif act in ("scroll_up", "scroll_down"):
            wbtn = "wheel-up" if act == "scroll_up" else "wheel-down"
            for _ in range(max(1, min(20, int(scroll_clicks)))):
                batch.append(("input-send-event", btn_ev(wbtn, True), 0.02))
                batch.append(("input-send-event", btn_ev(wbtn, False), 0.02))
        else:
            raise ControllerError(
                f"Unknown mouse action '{action}'. Use move|click|double_click|right_click|down|up|drag|scroll_up|scroll_down."
            )

        self._qmp_batch(batch, socket_timeout=10.0)
        return {
            "ok": True,
            "action": "mouse",
            "mouse_action": act,
            "button": btn,
            "tablet_abs": {"x": abs_coords[0], "y": abs_coords[1]} if abs_coords else None,
            "guest_footprint": "zero (out-of-band QMP HID usb-tablet)",
        }

    # ------------------------------------------------------------------
    # Clipboard Bridge (Session 1 On-Demand Tasks / QMP Fallback)
    # ------------------------------------------------------------------

    def clipboard(self, action: str, text: Optional[str] = None) -> Dict[str, Any]:
        if self._backend() != "qemu":
            raise ControllerError("Clipboard bridge actions are currently wired for backend='qemu'.")
        act = action.strip().lower()
        mod = self._load_clipboard_module()
        cfg = {
            "host": self.profile.ssh_host,
            "port": int(self.profile.ssh_port),
            "user": self.profile.ssh_user,
            "key": str(self.profile.ssh_key),
            "qmp_host": "127.0.0.1",
            "qmp_port": int(self.profile.qmp_port),
        }

        if act == "set_vm":
            if text is None:
                raise ControllerError("clipboard action 'set_vm' requires 'text'.")
            ok, msg = mod.host_to_vm(cfg, text=text)
            if not ok:
                raise ControllerError(msg)
            return {"ok": True, "action": "clipboard_set_vm", "chars": len(text), "message": msg}

        if act == "get_vm":
            ps = r"""
$t = Join-Path $env:LOCALAPPDATA 'Temp'
$outF = Join-Path $t 'clip_out.b64'
$dnF = Join-Path $t 'clip_out.done'
Remove-Item -Path $dnF -Force -ErrorAction SilentlyContinue
$r = & schtasks.exe /Run /TN '\UserClipRead' 2>&1
if ($LASTEXITCODE -ne 0) { throw ($r -join ' ') }
for ($i = 0; $i -lt 40; $i++) {
    if (Test-Path $dnF) {
        $st = (Get-Content -Raw -Path $dnF).Trim()
        $b64 = if (Test-Path $outF) { (Get-Content -Raw -Path $outF).Trim() } else { '' }
        Write-Output "CLIP_STATUS=$st"
        Write-Output "CLIP_B64=$b64"
        exit 0
    }
    Start-Sleep -Milliseconds 100
}
throw 'Timed out waiting for UserClipRead'
"""
            res = self.exec(ps, powershell=True, timeout=20)
            if not res["ok"]:
                raise ControllerError((res["stderr"] or res["stdout"] or "UserClipRead failed").strip(), details=res)
            status_val = ""
            b64_val = ""
            for line in res["stdout"].splitlines():
                if line.startswith("CLIP_STATUS="):
                    status_val = line.split("=", 1)[1].strip()
                elif line.startswith("CLIP_B64="):
                    b64_val = line.split("=", 1)[1].strip()
            if status_val == "EMPTY":
                return {"ok": True, "action": "clipboard_get_vm", "empty": True, "text": ""}
            if status_val != "OK":
                raise ControllerError(f"Unexpected UserClipRead status: {status_val!r}")
            decoded = base64.b64decode(b64_val).decode("utf-8") if b64_val else ""
            return {"ok": True, "action": "clipboard_get_vm", "empty": False, "chars": len(decoded), "text": decoded}

        if act == "host_to_vm":
            ok, msg = mod.host_to_vm(cfg, text=text)
            if not ok:
                raise ControllerError(msg)
            return {"ok": True, "action": "clipboard_host_to_vm", "message": msg}

        if act == "vm_to_host":
            ok, msg, copied = mod.vm_to_host(cfg)
            if not ok:
                raise ControllerError(msg)
            return {"ok": True, "action": "clipboard_vm_to_host", "message": msg, "text": copied or ""}

        if act == "type_host":
            ok, msg = mod.type_host_qmp(cfg, text=text)
            if not ok:
                raise ControllerError(msg)
            return {"ok": True, "action": "clipboard_type_host", "message": msg}

        raise ControllerError(
            f"Unknown clipboard action '{action}'. Use get_vm|set_vm|host_to_vm|vm_to_host|type_host."
        )

    # ------------------------------------------------------------------
    # Snapshots
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_qemu_img_snapshots(raw_text: str, vars_backups: Dict[str, Any]) -> List[Dict[str, Any]]:
        snapshots: List[Dict[str, Any]] = []
        for line in raw_text.splitlines():
            s = line.strip()
            if not s or s.startswith("Snapshot list:") or s.startswith("ID"):
                continue
            parts = s.split()
            if len(parts) >= 2 and parts[0].isdigit():
                tag = parts[1]
                # qemu-img snapshot -l emits VM SIZE as "<num> B|KiB|MiB|GiB" (2 tokens) before YYYY-MM-DD HH:MM:SS
                if len(parts) >= 6 and parts[3] in ("B", "KiB", "MiB", "GiB", "TiB", "KB", "MB", "GB"):
                    vm_size = f"{parts[2]} {parts[3]}"
                    date_str = f"{parts[4]} {parts[5]}"
                else:
                    vm_size = parts[2] if len(parts) > 2 else ""
                    date_str = " ".join(parts[3:5]) if len(parts) >= 5 else ""
                snapshots.append({
                    "id": parts[0],
                    "name": tag,
                    "vm_size": vm_size,
                    "date": date_str,
                    "uefi_vars_synced": tag in vars_backups,
                    "current": False,
                })
        return snapshots

    def snapshot_list(self) -> Dict[str, Any]:
        backend = self._backend()
        if backend == "qemu":
            mgr = Path(self.profile.qemu_snapshot_manager)
            if not mgr.is_file():
                raise ControllerError(f"QEMU snapshot manager not found: {mgr}")
            py_exe = sys.executable or "python.exe"
            res = self._run([py_exe, str(mgr), "--json", "list"], timeout=30, check=False)
            if not res["ok"]:
                raise ControllerError((res["stderr"] or res["stdout"] or "Failed to list QEMU snapshots").strip(), details=res)
            data = json.loads(res["stdout"] or "{}")
            vars_backups = data.get("uefi_vars_backups", {})
            snaps = self._parse_qemu_img_snapshots(data.get("raw_snapshot_list", ""), vars_backups)
            return {
                "ok": True,
                "backend": backend,
                "overlay": data.get("overlay"),
                "snapshots": snaps,
                "uefi_vars_backups": vars_backups,
            }

        if backend == "virtualbox":
            res = self._vbox("snapshot", self.profile.vm_name, "list", "--machinereadable", check=False)
            if not res["ok"]:
                combined = f"{res['stdout']}\n{res['stderr']}"
                if "does not have any snapshots" in combined.lower():
                    return {"ok": True, "backend": backend, "snapshots": []}
                raise ControllerError(res["stderr"].strip() or "Failed to list snapshots", details=res)

            kv = self._parse_vbox_machinereadable(res["stdout"])
            current_uuid = kv.get("CurrentSnapshotUUID", "")
            by_key: Dict[str, Dict[str, Any]] = {}
            for k, v in kv.items():
                m = re.match(r"^Snapshot(Name|UUID|Description)(-[0-9-]+)?$", k)
                if not m:
                    continue
                field = m.group(1).lower()
                suffix = m.group(2) or ""
                entry = by_key.setdefault(suffix, {"name": "", "uuid": "", "description": "", "current": False})
                entry[field] = v
            snapshots = list(by_key.values())
            for snap in snapshots:
                snap["current"] = bool(current_uuid and snap["uuid"] == current_uuid)
            return {"ok": True, "backend": backend, "snapshots": snapshots}

        res = self._virsh("snapshot-list", self.profile.vm_name, "--name", check=True)
        names = [line.strip() for line in res["stdout"].splitlines() if line.strip()]
        return {
            "ok": True,
            "backend": backend,
            "snapshots": [{"name": n, "uuid": "", "description": "", "current": False} for n in names],
        }

    def snapshot_take(self, name: str, description: str = "") -> Dict[str, Any]:
        backend = self._backend()
        if backend == "qemu":
            mgr = Path(self.profile.qemu_snapshot_manager)
            py_exe = sys.executable or "python.exe"
            res = self._run([py_exe, str(mgr), "--json", "create", name], timeout=300, check=True)
            data = json.loads(res["stdout"] or "{}")
            return {
                "ok": True,
                "action": "snapshot_take",
                "backend": backend,
                "name": name,
                "description": description,
                **data,
            }
        if backend == "virtualbox":
            args = ["snapshot", self.profile.vm_name, "take", name]
            if description:
                args.extend(["--description", description])
            res = self._vbox(*args, timeout=300)
        else:
            args = ["snapshot-create-as", self.profile.vm_name, "--name", name]
            if description:
                args.extend(["--description", description])
            res = self._virsh(*args, timeout=300)
        return {
            "ok": True,
            "action": "snapshot_take",
            "backend": backend,
            "name": name,
            "description": description,
            "stdout": res["stdout"].strip(),
        }

    def snapshot_restore(self, name: str) -> Dict[str, Any]:
        backend = self._backend()
        if backend == "qemu":
            mgr = Path(self.profile.qemu_snapshot_manager)
            py_exe = sys.executable or "python.exe"
            res = self._run([py_exe, str(mgr), "--json", "restore", name], timeout=300, check=True)
            data = json.loads(res["stdout"] or "{}")
            return {"ok": True, "action": "snapshot_restore", "backend": backend, "name": name, **data}
        if backend == "virtualbox":
            res = self._vbox("snapshot", self.profile.vm_name, "restore", name, timeout=300)
        else:
            res = self._virsh("snapshot-revert", self.profile.vm_name, "--snapshotname", name, timeout=300)
        return {
            "ok": True,
            "action": "snapshot_restore",
            "backend": backend,
            "name": name,
            "stdout": res["stdout"].strip(),
        }

    def snapshot_delete(self, name: str) -> Dict[str, Any]:
        backend = self._backend()
        if backend == "qemu":
            mgr = Path(self.profile.qemu_snapshot_manager)
            py_exe = sys.executable or "python.exe"
            res = self._run([py_exe, str(mgr), "--json", "delete", name], timeout=300, check=True)
            data = json.loads(res["stdout"] or "{}")
            return {"ok": True, "action": "snapshot_delete", "backend": backend, "name": name, **data}
        if backend == "virtualbox":
            res = self._vbox("snapshot", self.profile.vm_name, "delete", name, timeout=300)
        else:
            res = self._virsh("snapshot-delete", self.profile.vm_name, "--snapshotname", name, timeout=300)
        return {
            "ok": True,
            "action": "snapshot_delete",
            "backend": backend,
            "name": name,
            "stdout": res["stdout"].strip(),
        }

    # ------------------------------------------------------------------
    # Stealth Audits & Benchmarks
    # ------------------------------------------------------------------

    def audit(self, vmp_only: bool = False, timeout: int = 60) -> Dict[str, Any]:
        exe = self.profile.audit_exe
        flags = "--json --vmp-only" if vmp_only else "--json"
        ps_script = f"& '{exe}' {flags}"
        res = self.exec(ps_script, powershell=True, timeout=timeout)

        stdout = res["stdout"].strip()
        if not stdout:
            raise ControllerError(
                f"vm-audit.exe returned no output (exit_code={res['exit_code']}): {res['stderr'].strip()}",
                details=res,
            )

        json_start = stdout.find("{")
        if json_start < 0:
            raise ControllerError("Failed to locate JSON payload in vm-audit.exe output.", details=res)
        try:
            report = json.loads(stdout[json_start:])
        except json.JSONDecodeError as exc:
            raise ControllerError(f"Invalid JSON from vm-audit.exe: {exc}", details=res) from exc

        checks = report.get("checks", [])
        hard_detects = [c for c in checks if c.get("severity") == "HARD_VM_DETECT"]
        soft_warnings = [c for c in checks if c.get("severity") == "SOFT_WARNING"]

        return {
            "ok": True,
            "audit_exit_code": res["exit_code"],
            "vmp_only": vmp_only,
            "summary": report.get("summary", {}),
            "host_profile": report.get("host_profile", {}),
            "hard_detects": hard_detects,
            "soft_warnings": soft_warnings,
            "report": report,
        }

    def run_benchmark(
        self,
        suite: str = "vm-audit",
        checks: Optional[Sequence[str]] = None,
        sleep_sec: int = 2,
        timeout: int = 240,
    ) -> Dict[str, Any]:
        s = suite.strip().lower()
        bm_dir = self.profile.benchmarks_dir
        if s == "vm-audit":
            return self.audit(vmp_only=False, timeout=timeout)

        if s == "anti-debug-audit":
            exe = f"{bm_dir}\\anti-debug-audit.exe"
            res = self.exec(f"& '{exe}' --json", powershell=True, timeout=timeout)
            stdout = res["stdout"].strip()
            j_idx = stdout.find("{")
            if j_idx < 0:
                raise ControllerError("anti-debug-audit.exe produced no JSON output.", details=res)
            report = json.loads(stdout[j_idx:])
            return {
                "ok": True,
                "suite": "anti-debug-audit",
                "summary": report.get("summary", {}),
                "environment": report.get("environment", {}),
                "detected_checks": [c for c in report.get("checks", []) if c.get("detected")],
                "report": report,
            }

        if s == "vmaware":
            exe = f"{bm_dir}\\vmaware.exe"
            res = self.exec(f"& '{exe}' --json 2>&1; if ($LASTEXITCODE -ne 0 -and -not $?) {{ & '{exe}' }}", powershell=True, timeout=timeout)
            raw = res["stdout"].strip()
            j_idx = raw.find("{")
            if j_idx >= 0:
                try:
                    return {"ok": True, "suite": "vmaware", "report": json.loads(raw[j_idx:])}
                except json.JSONDecodeError:
                    pass
            return {"ok": True, "suite": "vmaware", "exit_code": res["exit_code"], "stdout": raw}

        if s == "al-khaser":
            exe = f"{bm_dir}\\al-khaser.exe"
            arg_list: List[str] = ["--sleep", str(max(1, int(sleep_sec)))]
            if checks:
                valid = {
                    "TLS", "DEBUG", "INJECTION", "GEN_SANDBOX", "VBOX", "VMWARE",
                    "VPC", "QEMU", "KVM", "XEN", "WINE", "PARALLELS", "HYPERV",
                    "CODE_INJECTIONS", "TIMING_ATTACKS", "DUMPING_CHECK",
                    "ANALYSIS_TOOLS", "ANTI_DISASSM",
                }
                for chk in checks:
                    cu = chk.strip().upper()
                    if cu not in valid:
                        raise ControllerError(f"Invalid al-khaser check name '{chk}'.")
                    arg_list.extend(["--check", cu])
            arg_array_ps = "@(" + ", ".join("'" + a + "'" for a in arg_list) + ")"
            ps = (
                f"$exe = '{exe}'; "
                "$inF = [System.IO.Path]::GetTempFileName(); "
                "$outF = [System.IO.Path]::GetTempFileName(); "
                "$errF = [System.IO.Path]::GetTempFileName(); "
                "try { "
                f"  $p = Start-Process -FilePath $exe -ArgumentList {arg_array_ps} "
                "    -RedirectStandardInput $inF -RedirectStandardOutput $outF -RedirectStandardError $errF "
                "    -NoNewWindow -Wait -PassThru; "
                "  if (Test-Path $outF) { Get-Content -Path $outF }; "
                "  if (Test-Path $errF) { Get-Content -Path $errF }; "
                "  exit ([int]$p.ExitCode) "
                "} finally { "
                "  Remove-Item -Force -ErrorAction SilentlyContinue $inF, $outF, $errF "
                "}"
            )
            res = self.exec(ps, powershell=True, timeout=timeout)
            good_items: List[str] = []
            bad_items: List[str] = []
            for line in res["stdout"].splitlines():
                if re.search(r"\[\s*GOOD\s*\]", line):
                    good_items.append(line.strip())
                elif re.search(r"\[\s*BAD\s*\]", line):
                    bad_items.append(line.strip())
            total = len(good_items) + len(bad_items)
            return {
                "ok": True,
                "suite": "al-khaser",
                "checks": list(checks) if checks else ["DEFAULT_ALL"],
                "total": total,
                "good": len(good_items),
                "bad": len(bad_items),
                "clean_rate_pct": round((len(good_items) / total * 100.0), 2) if total else 0.0,
                "bad_items": bad_items,
            }

        raise ControllerError(f"Unknown benchmark suite '{suite}'. Use vm-audit|anti-debug-audit|vmaware|al-khaser.")

    # ------------------------------------------------------------------
    # Guest Interactive GUI Launcher (Session 1)
    # ------------------------------------------------------------------

    def gui_launch(
        self,
        target: str,
        args: str = "",
        workdir: str = "",
        wait_sec: float = 1.5,
        screenshot_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        resolved = GUI_APP_ALIASES.get(target.strip().lower(), target.strip())
        req_json = json.dumps({
            "exe": resolved,
            "args": args,
            "workdir": workdir,
            "window_style": "Normal",
        })
        ps = f"""
$ErrorActionPreference = 'Stop'
$qu = (& query user 2>&1) -join "`n"
if ($qu -notmatch '(?i){re.escape(self.profile.ssh_user)}.*Active') {{
    throw "No Active desktop session for user '{self.profile.ssh_user}'."
}}
$t = Join-Path $env:LOCALAPPDATA 'Temp'
$reqF = Join-Path $t 'gui_launch.json'
$dnF = Join-Path $t 'gui_launch.done'
Remove-Item -Path $dnF -Force -ErrorAction SilentlyContinue
$raw = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{_ps_b64_utf8(req_json)}'))
Set-Content -Path $reqF -Value $raw -Encoding Utf8
$r = & schtasks.exe /Run /TN '\\UserGuiLaunch' 2>&1
if ($LASTEXITCODE -ne 0) {{ throw ($r -join ' ') }}
for ($i = 0; $i -lt 50; $i++) {{
    if (Test-Path -LiteralPath $dnF) {{
        Get-Content -Raw -Path $dnF -Encoding Utf8
        exit 0
    }}
    Start-Sleep -Milliseconds 100
}}
throw 'Timed out waiting for UserGuiLaunch helper.'
"""
        res = self.exec(ps, powershell=True, timeout=25)
        if not res["ok"]:
            raise ControllerError((res["stderr"] or res["stdout"] or "gui_launch failed").strip(), details=res)
        raw = res["stdout"].strip()
        j_idx = raw.find("{")
        if j_idx < 0:
            raise ControllerError("UserGuiLaunch returned non-JSON result.", details=res)
        info = json.loads(raw[j_idx:])
        if not info.get("ok"):
            raise ControllerError(info.get("error") or "GUI launch failed in Session 1", details=info)
        if wait_sec > 0:
            time.sleep(float(wait_sec))
        out: Dict[str, Any] = {
            "ok": True,
            "action": "gui_launch",
            "target": target,
            "exe": info.get("exe", resolved),
            "pid": info.get("pid"),
            "session": "Session 1 (Interactive)",
        }
        if screenshot_path:
            out["screenshot"] = self.screenshot(screenshot_path, include_base64=False)
        return out

    # ------------------------------------------------------------------
    # Reverse-Engineering Triage, Processes & AI Workspace
    # ------------------------------------------------------------------

    def re_triage(
        self,
        path: str,
        run_floss: bool = False,
        max_strings: int = 40,
        timeout: int = 120,
    ) -> Dict[str, Any]:
        tdir = self.profile.debug_tools_dir
        ps = f"""
$ErrorActionPreference = 'Stop'
$p = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{_ps_b64_utf8(path)}'))
if (-not (Test-Path -LiteralPath $p -PathType Leaf)) {{ throw "File not found: $p" }}
$fi = Get-Item -LiteralPath $p
$sha = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash
$md5 = (Get-FileHash -LiteralPath $p -Algorithm MD5).Hash
$sig = Get-AuthenticodeSignature -LiteralPath $p
$sigObj = [PSCustomObject]@{{
    status = $sig.Status.ToString()
    signer = if ($sig.SignerCertificate) {{ $sig.SignerCertificate.Subject }} else {{ $null }}
}}
$pe = $null
try {{
    $fs = [System.IO.File]::OpenRead($p)
    $br = New-Object System.IO.BinaryReader($fs)
    if ($fs.Length -ge 64 -and $br.ReadUInt16() -eq 0x5A4D) {{
        $fs.Position = 0x3C; $lfanew = $br.ReadInt32()
        if ($lfanew -gt 0 -and ($lfanew + 24) -le $fs.Length) {{
            $fs.Position = $lfanew
            if ($br.ReadUInt32() -eq 0x00004550) {{
                $mach = $br.ReadUInt16(); $nsec = $br.ReadUInt16(); $ts = $br.ReadUInt32()
                $fs.Position += 8; $optSz = $br.ReadUInt16(); $chars = $br.ReadUInt16()
                $optStart = $fs.Position; $magic = $br.ReadUInt16()
                $fs.Position = $optStart + 16; $ep = $br.ReadUInt32()
                $secOff = $optStart + $optSz; $secs = @()
                for ($i = 0; $i -lt [Math]::Min($nsec, 32); $i++) {{
                    $fs.Position = $secOff + ($i * 40)
                    $nb = $br.ReadBytes(8); $sName = ([Text.Encoding]::ASCII.GetString($nb)).Trim([char]0)
                    $vsz = $br.ReadUInt32(); $va = $br.ReadUInt32(); $rsz = $br.ReadUInt32(); $rptr = $br.ReadUInt32()
                    $fs.Position += 12; $sch = $br.ReadUInt32()
                    $ent = $null
                    if ($rsz -gt 0 -and $rptr -ge 0 -and ($rptr + $rsz) -le $fs.Length) {{
                        $fs.Position = $rptr; $data = $br.ReadBytes([int][Math]::Min($rsz, 4194304))
                        $cnt = New-Object int[] 256
                        foreach ($b in $data) {{ $cnt[$b]++ }}
                        $h = 0.0; $n = [double]$data.Length
                        for ($k = 0; $k -lt 256; $k++) {{
                            if ($cnt[$k] -gt 0) {{ $pr = $cnt[$k] / $n; $h -= $pr * [Math]::Log($pr, 2) }}
                        }}
                        $ent = [Math]::Round($h, 3)
                    }}
                    $secs += [PSCustomObject]@{{ name = $sName; vsize = $vsz; va = ('0x{{0:X}}' -f $va); rsize = $rsz; entropy = $ent; chars = ('0x{{0:X}}' -f $sch) }}
                }}
                $pe = [PSCustomObject]@{{
                    machine = ('0x{{0:X4}}' -f $mach); pe_type = if ($magic -eq 0x20B) {{ 'PE32+' }} elseif ($magic -eq 0x10B) {{ 'PE32' }} else {{ ('0x{{0:X}}' -f $magic) }}
                    timestamp_utc = ([DateTimeOffset]::FromUnixTimeSeconds($ts).UtcDateTime.ToString('o'))
                    entry_rva = ('0x{{0:X}}' -f $ep); characteristics = ('0x{{0:X4}}' -f $chars); sections = $secs
                }}
            }}
        }}
    }}
    $br.Close(); $fs.Close()
}} catch {{}}
$diePath = '{tdir}\\DIE\\diec.exe'
$dieJson = $null
if (Test-Path -LiteralPath $diePath) {{
    try {{
        $dOut = (& $diePath -j $p 2>$null) -join "`n"
        $ji = $dOut.IndexOf('{{')
        if ($ji -ge 0) {{ $dieJson = $dOut.Substring($ji) | ConvertFrom-Json }}
    }} catch {{}}
}}
$strings = @()
$maxStr = {max(5, min(200, int(max_strings)))}
$flossPath = '{tdir}\\FLOSS\\floss.exe'
$strPath = '{tdir}\\Sysinternals\\Strings\\strings64.exe'
if ({'$true' if run_floss else '$false'} -and (Test-Path -LiteralPath $flossPath)) {{
    $strings = @((& $flossPath -n 6 -- $p 2>$null) | Where-Object {{ $_ -and $_ -notmatch '^(INFO|WARNING|---)' }} | Select-Object -First $maxStr)
}} elseif (Test-Path -LiteralPath $strPath) {{
    $strings = @((& $strPath -accepteula -n 6 $p 2>$null) | Select-Object -First $maxStr)
}}
[PSCustomObject]@{{
    ok = $true
    path = $fi.FullName
    size_bytes = [int64]$fi.Length
    sha256 = $sha
    md5 = $md5
    signature = $sigObj
    pe = $pe
    die = $dieJson
    strings_sample = $strings
}} | ConvertTo-Json -Depth 8 -Compress
"""
        res = self.exec(ps, powershell=True, timeout=timeout)
        if not res["ok"]:
            raise ControllerError((res["stderr"] or res["stdout"] or "re_triage failed").strip(), details=res)
        raw = res["stdout"].strip()
        j_idx = raw.find("{")
        if j_idx < 0:
            raise ControllerError("re_triage produced no JSON output.", details=res)
        return json.loads(raw[j_idx:])

    def proc_list(
        self,
        filter_name: str = "",
        include_network: bool = True,
        include_cmdline: bool = True,
    ) -> Dict[str, Any]:
        flt_b64 = _ps_b64_utf8(filter_name.strip())
        ps = f"""
$ErrorActionPreference = 'Stop'
$flt = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{flt_b64}'))
$procs = Get-CimInstance Win32_Process | Where-Object {{
    [string]::IsNullOrEmpty($flt) -or $_.Name -like "*$flt*"
}} | Sort-Object ProcessId | ForEach-Object {{
    [PSCustomObject]@{{
        pid = [int]$_.ProcessId
        ppid = [int]$_.ParentProcessId
        name = $_.Name
        path = $_.ExecutablePath
        ws_mb = [Math]::Round($_.WorkingSetSize / 1MB, 1)
        cmdline = if ({'$true' if include_cmdline else '$false'}) {{ $_.CommandLine }} else {{ $null }}
    }}
}}
$tcp = @(); $udp = @()
if ({'$true' if include_network else '$false'}) {{
    $tcp = @(Get-NetTCPConnection -ErrorAction SilentlyContinue | Select-Object -First 120 | ForEach-Object {{
        [PSCustomObject]@{{ pid = [int]$_.OwningProcess; state = $_.State.ToString(); local = "$($_.LocalAddress):$($_.LocalPort)"; remote = "$($_.RemoteAddress):$($_.RemotePort)" }}
    }})
    $udp = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Select-Object -First 80 | ForEach-Object {{
        [PSCustomObject]@{{ pid = [int]$_.OwningProcess; local = "$($_.LocalAddress):$($_.LocalPort)" }}
    }})
}}
[PSCustomObject]@{{
    ok = $true
    process_count = @($procs).Count
    processes = @($procs)
    tcp = $tcp
    udp = $udp
}} | ConvertTo-Json -Depth 5 -Compress
"""
        res = self.exec(ps, powershell=True, timeout=30)
        if not res["ok"]:
            raise ControllerError((res["stderr"] or res["stdout"] or "proc_list failed").strip(), details=res)
        raw = res["stdout"].strip()
        j_idx = raw.find("{")
        if j_idx < 0:
            raise ControllerError("proc_list produced no JSON.", details=res)
        return json.loads(raw[j_idx:])

    def proc_inspect(
        self,
        pid_or_name: Any,
        include_dlls: bool = True,
        include_network: bool = True,
    ) -> Dict[str, Any]:
        target_str = str(pid_or_name).strip()
        if not target_str:
            raise ControllerError("proc_inspect requires a PID or process name.")
        is_pid = target_str.isdigit()
        tdir = self.profile.debug_tools_dir
        ps = f"""
$ErrorActionPreference = 'Stop'
$rawKey = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{_ps_b64_utf8(target_str)}'))
$procs = if ({'$true' if is_pid else '$false'}) {{
    @(Get-CimInstance Win32_Process -Filter "ProcessId = $rawKey")
}} else {{
    @(Get-CimInstance Win32_Process | Where-Object {{ $_.Name -like "*$rawKey*" }})
}}
if ($procs.Count -eq 0) {{ throw "No matching process found for '$rawKey'." }}
$ldPath = '{tdir}\\Sysinternals\\ListDlls\\Listdlls64.exe'
$items = @()
foreach ($pr in ($procs | Select-Object -First 3)) {{
    $pidVal = [int]$pr.ProcessId
    $dlls = @()
    if ({'$true' if include_dlls else '$false'} -and (Test-Path -LiteralPath $ldPath)) {{
        $dlls = @((& $ldPath -accepteula -nobanner $pidVal 2>$null) | Where-Object {{ $_ -match '^0x' }} | Select-Object -First 80)
    }}
    $conns = @()
    if ({'$true' if include_network else '$false'}) {{
        $conns = @(Get-NetTCPConnection -OwningProcess $pidVal -ErrorAction SilentlyContinue | ForEach-Object {{
            "$($_.State) $($_.LocalAddress):$($_.LocalPort) -> $($_.RemoteAddress):$($_.RemotePort)"
        }})
    }}
    $items += [PSCustomObject]@{{
        pid = $pidVal
        ppid = [int]$pr.ParentProcessId
        name = $pr.Name
        path = $pr.ExecutablePath
        cmdline = $pr.CommandLine
        ws_mb = [Math]::Round($pr.WorkingSetSize / 1MB, 1)
        tcp_connections = $conns
        dlls = $dlls
    }}
}}
[PSCustomObject]@{{ ok = $true; matches = $items }} | ConvertTo-Json -Depth 6 -Compress
"""
        res = self.exec(ps, powershell=True, timeout=30)
        if not res["ok"]:
            raise ControllerError((res["stderr"] or res["stdout"] or "proc_inspect failed").strip(), details=res)
        raw = res["stdout"].strip()
        j_idx = raw.find("{")
        if j_idx < 0:
            raise ControllerError("proc_inspect produced no JSON.", details=res)
        return json.loads(raw[j_idx:])

    @staticmethod
    def _validate_rel_path(rel_path: str) -> str:
        norm = rel_path.strip().replace("/", "\\")
        if not norm:
            return ""
        if ":" in norm or norm.startswith("\\"):
            raise ControllerError(f"Absolute paths or drive qualifiers are not allowed in workspace: {rel_path!r}")
        parts = [p for p in norm.split("\\") if p and p != "."]
        if any(p == ".." for p in parts):
            raise ControllerError(f"Parent traversal ('..') is forbidden in workspace path: {rel_path!r}")
        return "\\".join(parts)

    def workspace(
        self,
        action: str,
        rel_path: str = "",
        content: str = "",
        encoding: str = "utf-8",
        max_bytes: int = 65536,
    ) -> Dict[str, Any]:
        act = action.strip().lower()
        root_dir = self.profile.ai_work_dir
        clean_rel = self._validate_rel_path(rel_path) if rel_path else ""
        if act in ("read", "write", "mkdir", "delete", "info") and not clean_rel:
            if act != "info":
                raise ControllerError(f"Workspace action '{act}' requires a non-empty relative path.")

        ps = f"""
$ErrorActionPreference = 'Stop'
$base = [System.IO.Path]::GetFullPath([System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{_ps_b64_utf8(root_dir)}')))
New-Item -ItemType Directory -Force -Path $base | Out-Null
$rel = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{_ps_b64_utf8(clean_rel)}'))
$target = if ([string]::IsNullOrEmpty($rel)) {{ $base }} else {{ [System.IO.Path]::GetFullPath((Join-Path $base $rel)) }}
if ($target -ne $base -and -not $target.StartsWith($base.TrimEnd('\\') + '\\', [System.StringComparison]::OrdinalIgnoreCase)) {{
    throw "Path escape rejected: $target"
}}
$act = '{act}'
if ($act -eq 'list') {{
    if (-not (Test-Path -LiteralPath $target -PathType Container)) {{ throw "Directory not found: $rel" }}
    $entries = @(Get-ChildItem -LiteralPath $target -Force | Sort-Object PSIsContainer, Name -Descending | ForEach-Object {{
        [PSCustomObject]@{{
            name = $_.Name
            is_dir = $_.PSIsContainer
            size = if ($_.PSIsContainer) {{ 0 }} else {{ [int64]$_.Length }}
            modified_utc = $_.LastWriteTimeUtc.ToString('o')
        }}
    }})
    [PSCustomObject]@{{ ok = $true; root = $base; path = $target; entries = $entries }} | ConvertTo-Json -Depth 4 -Compress
}} elseif ($act -eq 'info') {{
    if (-not (Test-Path -LiteralPath $target)) {{ throw "Path not found: $rel" }}
    $it = Get-Item -LiteralPath $target -Force
    $sha = if ($it.PSIsContainer) {{ $null }} else {{ (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash }}
    [PSCustomObject]@{{ ok = $true; path = $it.FullName; is_dir = $it.PSIsContainer; size = if ($it.PSIsContainer) {{ 0 }} else {{ [int64]$it.Length }}; sha256 = $sha }} | ConvertTo-Json -Compress
}} elseif ($act -eq 'read') {{
    if (-not (Test-Path -LiteralPath $target -PathType Leaf)) {{ throw "File not found: $rel" }}
    $bytes = [System.IO.File]::ReadAllBytes($target)
    $lim = [Math]::Min($bytes.Length, {max(1, min(1048576, int(max_bytes)))})
    $slice = if ($lim -eq $bytes.Length) {{ $bytes }} else {{ $bytes[0..($lim-1)] }}
    $enc = '{encoding.lower()}'
    $txt = if ($enc -eq 'hex') {{ ([System.BitConverter]::ToString($slice) -replace '-', ' ') }} elseif ($enc -eq 'base64') {{ [Convert]::ToBase64String($slice) }} else {{ [System.Text.Encoding]::UTF8.GetString($slice) }}
    [PSCustomObject]@{{ ok = $true; path = $target; total_bytes = $bytes.Length; returned_bytes = $slice.Length; truncated = ($bytes.Length -gt $slice.Length); encoding = $enc; content = $txt }} | ConvertTo-Json -Compress
}} elseif ($act -eq 'write') {{
    $parent = Split-Path -Parent $target
    if ($parent) {{ New-Item -ItemType Directory -Force -Path $parent | Out-Null }}
    $b64 = '{_ps_b64_utf8(content)}'
    $bytes = if ('{encoding.lower()}' -eq 'base64') {{ [Convert]::FromBase64String([System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b64))) }} else {{ [Convert]::FromBase64String($b64) }}
    [System.IO.File]::WriteAllBytes($target, $bytes)
    [PSCustomObject]@{{ ok = $true; path = $target; bytes_written = $bytes.Length }} | ConvertTo-Json -Compress
}} elseif ($act -eq 'mkdir') {{
    New-Item -ItemType Directory -Force -Path $target | Out-Null
    [PSCustomObject]@{{ ok = $true; path = $target; created = $true }} | ConvertTo-Json -Compress
}} elseif ($act -eq 'delete') {{
    if (-not (Test-Path -LiteralPath $target)) {{ throw "Path not found: $rel" }}
    if ($target -eq $base) {{ throw "Refusing to delete workspace root." }}
    Remove-Item -LiteralPath $target -Recurse -Force
    [PSCustomObject]@{{ ok = $true; path = $target; deleted = $true }} | ConvertTo-Json -Compress
}} else {{
    throw "Unknown workspace action: $act"
}}
"""
        res = self.exec(ps, powershell=True, timeout=30)
        if not res["ok"]:
            raise ControllerError((res["stderr"] or res["stdout"] or "workspace operation failed").strip(), details=res)
        raw = res["stdout"].strip()
        j_idx = raw.find("{")
        if j_idx < 0:
            raise ControllerError("workspace returned no JSON output.", details=res)
        return json.loads(raw[j_idx:])

    # ------------------------------------------------------------------
    # Remote Debugging: Headless CDB (Launch & Attach), dbgsrv, ScyllaHide
    # ------------------------------------------------------------------

    def _ps_find_tool_snippet(self, tool_name: str) -> str:
        root = self.profile.debug_tools_dir
        return f"""
$candidates = @(
    '{root}\\WinDbg\\x64\\{tool_name}',
    '{root}\\DebuggingTools\\x64\\{tool_name}',
    'C:\\Program Files (x86)\\Windows Kits\\10\\Debuggers\\x64\\{tool_name}',
    'C:\\Program Files\\Windows Kits\\10\\Debuggers\\x64\\{tool_name}',
    '{root}\\WinDbg\\x86\\{tool_name}',
    'C:\\Program Files (x86)\\Windows Kits\\10\\Debuggers\\x86\\{tool_name}'
)
$toolPath = $null
foreach ($p in $candidates) {{
    if (Test-Path -LiteralPath $p) {{ $toolPath = $p; break }}
}}
if (-not $toolPath) {{
    $cmd = Get-Command '{tool_name}' -ErrorAction SilentlyContinue
    if ($cmd) {{ $toolPath = $cmd.Source }}
}}
"""

    def debug_exec(
        self,
        exe: str,
        args: str = "",
        cdb_cmd: str = ".echo === MODULES ===; lm; .echo === REGISTERS ===; r; .echo === DISASM ===; u @rip L10; q",
        cdb_path: Optional[str] = None,
        skip_initial_bp: bool = False,
        auto_quit: bool = True,
        timeout: int = 120,
    ) -> Dict[str, Any]:
        cmd_str = cdb_cmd.strip()
        if auto_quit and not re.search(r"(?:^|[;\s])(?:q|qd|qq)\s*$", cmd_str, re.IGNORECASE):
            cmd_str = f"{cmd_str}; q"

        exe_b64 = _ps_b64_utf8(exe)
        args_b64 = _ps_b64_utf8(args)
        cdb_cmd_b64 = _ps_b64_utf8(cmd_str)
        locator = f"$toolPath = '{cdb_path}'" if cdb_path else self._ps_find_tool_snippet("cdb.exe")
        skip_flag = "$true" if skip_initial_bp else "$false"

        ps_script = f"""
$ErrorActionPreference = 'Stop'
{locator}
if (-not $toolPath -or -not (Test-Path -LiteralPath $toolPath)) {{
    Write-Error "cdb.exe not found inside VM."
    exit 127
}}
$targetExe = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{exe_b64}'))
$targetArgs = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{args_b64}'))
$cdbCmd = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{cdb_cmd_b64}'))
$cdbArgs = New-Object System.Collections.Generic.List[string]
$cdbArgs.Add('-G')
if ({skip_flag}) {{ $cdbArgs.Add('-g') }}
$cdbArgs.Add('-c')
$cdbArgs.Add($cdbCmd)
$cdbArgs.Add($targetExe)
if (-not [string]::IsNullOrWhiteSpace($targetArgs)) {{
    $matches = [regex]::Matches($targetArgs, '[^\\s"]+|"([^"]*)"')
    foreach ($m in $matches) {{
        $val = if ($m.Groups[1].Success) {{ $m.Groups[1].Value }} else {{ $m.Value }}
        $cdbArgs.Add($val)
    }}
}}
& $toolPath @cdbArgs
exit $LASTEXITCODE
"""
        res = self.exec(ps_script, powershell=True, timeout=timeout)
        return {
            "ok": res["ok"],
            "action": "debug_exec",
            "exe": exe,
            "args": args,
            "cdb_cmd": cmd_str,
            "exit_code": res["exit_code"],
            "stdout": res["stdout"],
            "stderr": res["stderr"],
            "duration_sec": res["duration_sec"],
        }

    def debug_attach(
        self,
        pid: int,
        cdb_cmd: str = ".echo === MODULES ===; lm; .echo === STACKS ===; ~* k 10; .echo === REGISTERS ===; r; qd",
        non_invasive: bool = False,
        timeout: int = 90,
    ) -> Dict[str, Any]:
        pid_int = int(pid)
        if pid_int <= 0:
            raise ControllerError("debug_attach requires a positive PID.")
        cmd_str = cdb_cmd.strip()
        if not re.search(r"(?:^|[;\s])(?:qd|q|qq)\s*$", cmd_str, re.IGNORECASE):
            cmd_str = f"{cmd_str}; qd"

        locator = self._ps_find_tool_snippet("cdb.exe")
        pv_flag = "$true" if non_invasive else "$false"
        ps_script = f"""
$ErrorActionPreference = 'Stop'
{locator}
if (-not $toolPath -or -not (Test-Path -LiteralPath $toolPath)) {{
    Write-Error "cdb.exe not found inside VM."
    exit 127
}}
$cdbCmd = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{_ps_b64_utf8(cmd_str)}'))
$cdbArgs = New-Object System.Collections.Generic.List[string]
if ({pv_flag}) {{ $cdbArgs.Add('-pv') }}
$cdbArgs.Add('-p'); $cdbArgs.Add('{pid_int}')
$cdbArgs.Add('-c'); $cdbArgs.Add($cdbCmd)
& $toolPath @cdbArgs
exit $LASTEXITCODE
"""
        res = self.exec(ps_script, powershell=True, timeout=timeout)
        return {
            "ok": res["ok"],
            "action": "debug_attach",
            "pid": pid_int,
            "non_invasive": bool(non_invasive),
            "cdb_cmd": cmd_str,
            "exit_code": res["exit_code"],
            "stdout": res["stdout"],
            "stderr": res["stderr"],
            "duration_sec": res["duration_sec"],
        }

    def scyllahide_config(
        self,
        action: str = "get",
        profile: Optional[str] = None,
        settings: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        act = action.strip().lower()
        tdir = self.profile.debug_tools_dir
        ini_guess = f"{tdir}\\AVYHOOK\\x64\\plugins\\scylla_hide.ini"
        ini_fallback = f"{tdir}\\x64dbg-2026.05.27\\release\\x64\\plugins\\scylla_hide.ini"
        updates_json = json.dumps(settings or {})
        prof_b64 = _ps_b64_utf8(profile or "")
        upd_b64 = _ps_b64_utf8(updates_json)

        ps = f"""
$ErrorActionPreference = 'Stop'
$iniPath = '{ini_guess}'
if (-not (Test-Path -LiteralPath $iniPath)) {{
    $iniPath = '{ini_fallback}'
}}
if (-not (Test-Path -LiteralPath $iniPath)) {{
    $found = Get-ChildItem -Path '{tdir}' -Filter 'scylla_hide.ini' -Recurse -File -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $found) {{ throw "scylla_hide.ini not found under {tdir}" }}
    $iniPath = $found.FullName
}}
$lines = [System.Collections.Generic.List[string]](Get-Content -Path $iniPath -Encoding Ascii)
function Parse-Ini($ls) {{
    $secs = [ordered]@{{}}; $cur = ''
    foreach ($l in $ls) {{
        $t = $l.Trim()
        if ($t -match '^\\[(.+)\\]$') {{ $cur = $Matches[1]; if (-not $secs.Contains($cur)) {{ $secs[$cur] = [ordered]@{{}} }} }}
        elseif ($cur -and $t -match '^([^=]+)=(.*)$') {{ $secs[$cur][$Matches[1].Trim()] = $Matches[2].Trim() }}
    }}
    return $secs
}}
$parsed = Parse-Ini $lines
$curProf = if ($parsed['SETTINGS']) {{ $parsed['SETTINGS']['CurrentProfile'] }} else {{ $null }}
$reqProf = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{prof_b64}'))
$targetProf = if ([string]::IsNullOrWhiteSpace($reqProf)) {{ $curProf }} else {{ $reqProf }}
$act = '{act}'

if ($act -eq 'list_profiles') {{
    [PSCustomObject]@{{ ok = $true; ini_path = $iniPath; current_profile = $curProf; profiles = @($parsed.Keys | Where-Object {{ $_ -ne 'SETTINGS' }}) }} | ConvertTo-Json -Compress
}} elseif ($act -eq 'get') {{
    if (-not $parsed.Contains($targetProf)) {{ throw "Profile not found: $targetProf" }}
    [PSCustomObject]@{{ ok = $true; ini_path = $iniPath; current_profile = $curProf; profile = $targetProf; settings = $parsed[$targetProf] }} | ConvertTo-Json -Depth 4 -Compress
}} elseif ($act -eq 'set_profile') {{
    if ([string]::IsNullOrWhiteSpace($reqProf) -or -not $parsed.Contains($reqProf)) {{ throw "Invalid profile: $reqProf" }}
    $raw = Get-Content -Raw -Path $iniPath -Encoding Ascii
    $raw = [regex]::Replace($raw, '(?m)^CurrentProfile=.*$', "CurrentProfile=$reqProf")
    Set-Content -Path $iniPath -Value $raw -Encoding Ascii
    [PSCustomObject]@{{ ok = $true; ini_path = $iniPath; current_profile = $reqProf }} | ConvertTo-Json -Compress
}} elseif ($act -eq 'set_options') {{
    if (-not $parsed.Contains($targetProf)) {{ throw "Profile not found: $targetProf" }}
    $upd = ([System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{upd_b64}'))) | ConvertFrom-Json
    $inSec = $false; $seen = @{{}}; $out = New-Object System.Collections.Generic.List[string]
    foreach ($l in $lines) {{
        $t = $l.Trim()
        if ($t -match '^\\[(.+)\\]$') {{
            if ($inSec) {{
                foreach ($p in $upd.PSObject.Properties) {{ if (-not $seen.ContainsKey($p.Name)) {{ $out.Add("$($p.Name)=$($p.Value)") }} }}
            }}
            $inSec = ($Matches[1] -eq $targetProf)
            $out.Add($l)
        }} elseif ($inSec -and $t -match '^([^=]+)=') {{
            $k = $Matches[1].Trim()
            if ($upd.PSObject.Properties[$k]) {{ $out.Add("$k=$($upd.$k)"); $seen[$k] = $true }} else {{ $out.Add($l) }}
        }} else {{ $out.Add($l) }}
    }}
    if ($inSec) {{
        foreach ($p in $upd.PSObject.Properties) {{ if (-not $seen.ContainsKey($p.Name)) {{ $out.Add("$($p.Name)=$($p.Value)") }} }}
    }}
    Set-Content -Path $iniPath -Value $out -Encoding Ascii
    [PSCustomObject]@{{ ok = $true; ini_path = $iniPath; profile = $targetProf; updated = $upd }} | ConvertTo-Json -Depth 4 -Compress
}} else {{
    throw "Unknown scyllahide action: $act"
}}
"""
        res = self.exec(ps, powershell=True, timeout=30)
        if not res["ok"]:
            raise ControllerError((res["stderr"] or res["stdout"] or "scyllahide_config failed").strip(), details=res)
        raw = res["stdout"].strip()
        j_idx = raw.find("{")
        if j_idx < 0:
            raise ControllerError("scyllahide_config returned no JSON.", details=res)
        return json.loads(raw[j_idx:])

    def debug_server(self, action: str, port: Optional[int] = None) -> Dict[str, Any]:
        port_num = int(port or self.profile.debug_port)
        act = action.strip().lower()
        if act not in ("start", "stop", "status"):
            raise ControllerError(f"Invalid debug-server action '{action}'. Use start|stop|status.")

        host_connect = f"tcp:server={self.profile.ssh_host},port={port_num}"
        if act == "status":
            ps_script = f"""
$procs = @(Get-Process -Name dbgsrv -ErrorAction SilentlyContinue | Select-Object Id, Path, StartTime)
$listening = $false
try {{
    $conns = Get-NetTCPConnection -LocalPort {port_num} -State Listen -ErrorAction SilentlyContinue
    if ($conns) {{ $listening = $true }}
}} catch {{}}
[PSCustomObject]@{{
    running = ($procs.Count -gt 0)
    pids = @($procs | ForEach-Object {{ $_.Id }})
    port = {port_num}
    listening = $listening
}} | ConvertTo-Json -Compress
"""
            res = self.exec(ps_script, powershell=True, timeout=20)
            if not res["ok"]:
                raise ControllerError(res["stderr"].strip() or "Failed to query dbgsrv status", details=res)
            data = json.loads(res["stdout"].strip() or "{}")
            return {
                "ok": True,
                "action": "debug_server_status",
                "running": bool(data.get("running", False)),
                "pids": data.get("pids", []),
                "port": port_num,
                "listening": bool(data.get("listening", False)),
                "host_windbg_cmd": f"windbg.exe -premote {host_connect}",
                "host_cdb_cmd": f"cdb.exe -premote {host_connect}",
            }

        if act == "start":
            locator = self._ps_find_tool_snippet("dbgsrv.exe")
            ps_script = f"""
$ErrorActionPreference = 'Stop'
{locator}
if (-not $toolPath -or -not (Test-Path -LiteralPath $toolPath)) {{
    Write-Error "dbgsrv.exe not found inside VM."
    exit 127
}}
$ruleName = 'StealthVM-DbgSrv-{port_num}'
$existingRule = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
if (-not $existingRule) {{
    New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Action Allow -Protocol TCP -LocalPort {port_num} -ErrorAction SilentlyContinue | Out-Null
}} else {{
    Enable-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue | Out-Null
}}
$existing = @(Get-Process -Name dbgsrv -ErrorAction SilentlyContinue)
if ($existing.Count -eq 0) {{
    $cmdLine = "`"$toolPath`" -t tcp:port={port_num}"
    $wmiRes = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{{ CommandLine = $cmdLine }} -ErrorAction SilentlyContinue
    if ($wmiRes -and $wmiRes.ReturnValue -eq 0 -and $wmiRes.ProcessId) {{
        Start-Sleep -Milliseconds 700
        $pids = @([int]$wmiRes.ProcessId)
    }} else {{
        $p = Start-Process -FilePath $toolPath -ArgumentList @('-t', 'tcp:port={port_num}') -WindowStyle Hidden -PassThru
        Start-Sleep -Milliseconds 700
        $pids = @($p.Id)
    }}
}} else {{
    $pids = @($existing | ForEach-Object {{ $_.Id }})
}}
$listening = $false
try {{
    if (Get-NetTCPConnection -LocalPort {port_num} -State Listen -ErrorAction SilentlyContinue) {{ $listening = $true }}
}} catch {{}}
[PSCustomObject]@{{
    started = $true
    tool_path = $toolPath
    pids = $pids
    port = {port_num}
    listening = $listening
}} | ConvertTo-Json -Compress
"""
            res = self.exec(ps_script, powershell=True, timeout=30)
            if not res["ok"]:
                raise ControllerError(res["stderr"].strip() or "Failed to start dbgsrv.exe", details=res)
            data = json.loads(res["stdout"].strip() or "{}")
            return {
                "ok": True,
                "action": "debug_server_start",
                "running": True,
                "tool_path": data.get("tool_path"),
                "pids": data.get("pids", []),
                "port": port_num,
                "listening": bool(data.get("listening", False)),
                "host_windbg_cmd": f"windbg.exe -premote {host_connect}",
                "host_cdb_cmd": f"cdb.exe -premote {host_connect}",
            }

        ps_script = f"""
$stopped = @()
Get-Process -Name dbgsrv -ErrorAction SilentlyContinue | ForEach-Object {{
    $stopped += $_.Id
    Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
}}
Get-NetFirewallRule -DisplayName 'StealthVM-DbgSrv-*' -ErrorAction SilentlyContinue | Disable-NetFirewallRule -ErrorAction SilentlyContinue | Out-Null
[PSCustomObject]@{{
    stopped_pids = $stopped
    running = ((Get-Process -Name dbgsrv -ErrorAction SilentlyContinue).Count -gt 0)
}} | ConvertTo-Json -Compress
"""
        res = self.exec(ps_script, powershell=True, timeout=20)
        if not res["ok"]:
            raise ControllerError(res["stderr"].strip() or "Failed to stop dbgsrv.exe", details=res)
        data = json.loads(res["stdout"].strip() or "{}")
        return {
            "ok": True,
            "action": "debug_server_stop",
            "stopped_pids": data.get("stopped_pids", []),
            "running": bool(data.get("running", False)),
            "port": port_num,
        }

    # ------------------------------------------------------------------
    # Stealth Mode Toggle & Profile Customization
    # ------------------------------------------------------------------

    def stealth_mode(self, state: str) -> Dict[str, Any]:
        mode = state.strip().lower()
        if mode not in ("on", "off"):
            raise ControllerError(f"Invalid stealth-mode value '{state}'. Use 'on' or 'off'.")

        if mode == "on":
            ps_script = """
$targets = @('dbgsrv', 'AVYHOOK', 'AVYHOOK32', 'AVYHOOK_cli', 'AVYHOOK_srv', 'AVYHOOK_mon', 'AVYHOOK_exp', 'AVYHOOK_net', 'AVYHOOK_die', 'AVYHOOK_pe', 'windbg', 'windbgx', 'cdb', 'kd', 'x64dbg', 'x32dbg', 'labdbg64', 'headless', 'Procmon64', 'Procmon', 'procexp64', 'procexp')
$terminated = @()
foreach ($name in $targets) {
    Get-Process -Name $name -ErrorAction SilentlyContinue | ForEach-Object {
        $terminated += [PSCustomObject]@{ name = $_.ProcessName; pid = $_.Id }
        Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
    }
}
Get-NetFirewallRule -DisplayName 'StealthVM-DbgSrv-*' -ErrorAction SilentlyContinue | Disable-NetFirewallRule -ErrorAction SilentlyContinue | Out-Null
$sshd = Get-Service -Name sshd -ErrorAction SilentlyContinue
[PSCustomObject]@{
    stealth_mode = 'on'
    terminated = $terminated
    sshd_status = if ($sshd) { $sshd.Status.ToString() } else { 'unknown' }
    dbgsrv_running = ((Get-Process -Name dbgsrv -ErrorAction SilentlyContinue).Count -gt 0)
} | ConvertTo-Json -Compress
"""
            res = self.exec(ps_script, powershell=True, timeout=25)
            if not res["ok"]:
                raise ControllerError(res["stderr"].strip() or "Failed to enable stealth mode", details=res)
            data = json.loads(res["stdout"].strip() or "{}")
            return {
                "ok": True,
                "action": "stealth_mode",
                "stealth_mode": "on",
                "terminated_debug_processes": data.get("terminated", []),
                "dbgsrv_running": bool(data.get("dbgsrv_running", False)),
                "sshd_status": data.get("sshd_status", "unknown"),
                "note": "Debug listeners stopped; SSH and out-of-band HID/screenshots remain active.",
            }

        dbg = self.debug_server("start", port=self.profile.debug_port)
        return {
            "ok": True,
            "action": "stealth_mode",
            "stealth_mode": "off",
            "debug_server": dbg,
            "note": "Remote debug server (dbgsrv) started; re-enable stealth-mode before anti-debug/stealth runs.",
        }

    def profile_config(self, action: str = "get", updates: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        act = action.strip().lower()
        if act == "get":
            return {
                "ok": True,
                "action": "profile_get",
                "profile_path": str(self.profile_path),
                "editable_fields": sorted(EDITABLE_PROFILE_FIELDS),
                "profile": asdict(self.profile),
            }
        if act != "set":
            raise ControllerError(f"Unknown profile action '{action}'. Use get|set.")
        if not updates:
            raise ControllerError("Profile 'set' requires an 'updates' dictionary.")

        unknown = set(updates.keys()) - EDITABLE_PROFILE_FIELDS
        if unknown:
            raise ControllerError(f"Unsupported or protected profile fields: {sorted(unknown)}")

        for key, val in updates.items():
            if key == "qemu_memory_mb":
                ival = int(val)
                if ival < 2048:
                    raise ControllerError("qemu_memory_mb must be >= 2048 MiB.")
                val = ival
            elif key in ("ssh_port", "qmp_port", "debug_port", "kdnet_port"):
                ival = int(val)
                if not 1 <= ival <= 65535:
                    raise ControllerError(f"{key} must be in 1..65535.")
                val = ival
            elif key == "qemu_debug_port_forward":
                if val is not None:
                    ival = int(val)
                    if not 1 <= ival <= 65535:
                        raise ControllerError("qemu_debug_port_forward must be null or 1..65535.")
                    val = ival
            elif key == "qemu_cpu_brand":
                sval = str(val)
                if not sval.strip() or len(sval) > 48 or "," in sval or any(ord(c) < 32 or ord(c) > 126 for c in sval):
                    raise ControllerError("qemu_cpu_brand must be 1..48 printable ASCII chars with no comma.")
                val = sval
            elif key in ("qemu_stealth", "qemu_usb_tablet", "qemu_oem_tables"):
                val = bool(val)
            else:
                val = str(val)
            setattr(self.profile, key, val)

        saved = self.profile.save(self.profile_path)
        return {
            "ok": True,
            "action": "profile_set",
            "profile_path": str(saved),
            "updated_keys": sorted(updates.keys()),
            "profile": asdict(self.profile),
        }


# ----------------------------------------------------------------------
# CLI Formatting & Entrypoint
# ----------------------------------------------------------------------


def _print_human(result: Dict[str, Any]) -> None:
    if "summary" in result and "audit_exit_code" in result:
        s = result["summary"]
        print(f"Audit Verdict : {s.get('verdict', 'UNKNOWN')}")
        print(f"Stealth Score : {s.get('stealth_score', '?')}/100")
        print(
            f"VMP Verdict   : {s.get('vmp_verdict', '?')} | "
            f"General: {s.get('general_verdict', '?')} | "
            f"Hard Detects: {s.get('hard_detect_count', '?')} | "
            f"Soft Warnings: {s.get('soft_warning_count', '?')}"
        )
        hard = result.get("hard_detects", [])
        if hard:
            print("\nHARD_VM_DETECT findings:")
            for c in hard:
                print(f"  - [{c.get('id')}] {c.get('name')}: {c.get('detail')}")
        return

    if "stdout" in result and "exit_code" in result and result.get("action") in (None, "debug_exec", "debug_attach"):
        if result["stdout"]:
            sys.stdout.write(result["stdout"])
            if not result["stdout"].endswith("\n"):
                sys.stdout.write("\n")
        if result.get("stderr"):
            sys.stderr.write(result["stderr"])
            if not result["stderr"].endswith("\n"):
                sys.stderr.write("\n")
        return

    if "vm" in result and "ssh" in result:
        vm = result["vm"]
        ssh = result["ssh"]
        print(f"VM Name       : {result['vm_name']} ({result['backend']})")
        print(f"Power State   : {vm.get('power_state', 'unknown')}")
        print(
            f"SSH           : {ssh['user']}@{ssh['host']}:{ssh['port']} "
            f"(port_open={ssh['port_open']}, reachable={ssh['reachable']}"
            + (f", guest={ssh['guest_hostname']}" if ssh.get("guest_hostname") else "")
            + ")"
        )
        if ssh.get("error"):
            print(f"SSH Note      : {ssh['error']}")
        print(f"Snapshots     : {result.get('snapshot_count', 0)}")
        for snap in result.get("snapshots", []):
            marker = "*" if snap.get("current") else " "
            print(f"  {marker} {snap.get('name')} ({snap.get('uuid', snap.get('id', ''))})")
        return

    print(json.dumps(result, indent=2))


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vm_controller.py",
        description="Host-to-VM AI Control, Out-of-Band HID, RE Triage & Remote Debugging Bridge",
    )
    parser.add_argument("--profile", type=Path, default=None, help="Path to vm_profile.json")
    parser.add_argument("--json", dest="as_json", action="store_true", help="Output structured JSON")

    sub = parser.add_subparsers(dest="command", required=True)

    def add_json_flag(p: argparse.ArgumentParser) -> None:
        p.add_argument("--json", dest="as_json", action="store_true", default=argparse.SUPPRESS, help="Output JSON")

    p_status = sub.add_parser("status", help="Show VM power state, SSH reachability, and snapshots")
    p_status.add_argument("--no-ssh", action="store_true", help="Skip live SSH probe")
    add_json_flag(p_status)

    p_start = sub.add_parser("start", help="Start the VM")
    p_start.add_argument("--headless", action="store_true", help="Start VM in headless mode")
    p_start.add_argument("--separate", action="store_true", help="Start VirtualBox VM in detachable separate mode")
    p_start.add_argument("--memory", type=int, default=None, help="QEMU RAM override in MiB")
    p_start.add_argument("--cpu-brand", default=None, help="QEMU CPU brand override")
    p_start.add_argument("--wait-for-ssh", action="store_true", help="Wait until guest SSH is ready")
    p_start.add_argument("--timeout", type=int, default=90, help="Wait timeout in seconds")
    add_json_flag(p_start)

    p_stop = sub.add_parser("stop", help="Stop the VM")
    p_stop.add_argument("--acpi", action="store_true", help="Graceful ACPI/SSH shutdown instead of immediate poweroff")
    p_stop.add_argument("--wait", action="store_true", help="Wait for VM to reach stopped/poweroff state")
    p_stop.add_argument("--timeout", type=int, default=90, help="Wait timeout in seconds")
    add_json_flag(p_stop)

    p_reboot = sub.add_parser("reboot", help="Reboot the VM")
    p_reboot.add_argument("--hard", action="store_true", help="Force hypervisor reset instead of SSH shutdown /r")
    add_json_flag(p_reboot)

    p_exec = sub.add_parser("exec", help="Execute command inside VM over OpenSSH")
    p_exec.add_argument("cmd", help="Command (or PowerShell script if --powershell is set)")
    p_exec.add_argument("--powershell", "-ps", action="store_true", help="Run via PowerShell -EncodedCommand")
    p_exec.add_argument("--timeout", type=int, default=60, help="Execution timeout in seconds")
    add_json_flag(p_exec)

    p_upload = sub.add_parser("upload", help="Upload local file or directory to VM via SCP")
    p_upload.add_argument("local", help="Local source path")
    p_upload.add_argument("remote", help="Remote destination path inside VM")
    p_upload.add_argument("--timeout", type=int, default=180, help="Transfer timeout in seconds")
    add_json_flag(p_upload)

    p_download = sub.add_parser("download", help="Download remote file or directory from VM via SCP")
    p_download.add_argument("remote", help="Remote source path inside VM")
    p_download.add_argument("local", help="Local destination path")
    p_download.add_argument("-r", "--recursive", action="store_true", help="Copy directory recursively")
    p_download.add_argument("--timeout", type=int, default=180, help="Transfer timeout in seconds")
    add_json_flag(p_download)

    p_shot = sub.add_parser("screenshot", help="Capture out-of-band VM framebuffer PNG")
    p_shot.add_argument("out", help="Output PNG path")
    p_shot.add_argument("--base64", action="store_true", help="Include base64-encoded image in JSON output")
    add_json_flag(p_shot)

    p_mem = sub.add_parser("memory-dump", help="Dump guest physical memory via QMP")
    p_mem.add_argument("out", help="Output dump path on host")
    p_mem.add_argument("--format", default="elf", help="Dump format (default: elf)")
    p_mem.add_argument("--paging", action="store_true", help="Do guest paging resolution")
    p_mem.add_argument("--timeout", type=int, default=180, help="Timeout in seconds")
    add_json_flag(p_mem)

    p_type = sub.add_parser("type", help="Inject out-of-band HID keyboard text")
    p_type.add_argument("text", help="Text to type into VM")
    add_json_flag(p_type)

    p_key = sub.add_parser("key", help="Inject out-of-band HID key name, chord, or XT scancodes")
    p_key.add_argument("scancode_or_keyname", help="Key name/chord (enter, win+r, ctrl+alt+del) or scancodes")
    add_json_flag(p_key)

    p_mouse = sub.add_parser("mouse", help="Inject out-of-band QMP usb-tablet mouse events")
    p_mouse.add_argument(
        "action",
        choices=["move", "click", "double_click", "right_click", "down", "up", "drag", "scroll_up", "scroll_down"],
    )
    p_mouse.add_argument("--x", type=float, default=None, help="X coordinate (pixels or 0..1 normalized)")
    p_mouse.add_argument("--y", type=float, default=None, help="Y coordinate (pixels or 0..1 normalized)")
    p_mouse.add_argument("--x2", type=float, default=None, help="Drag target X")
    p_mouse.add_argument("--y2", type=float, default=None, help="Drag target Y")
    p_mouse.add_argument("--button", default="left", choices=["left", "middle", "right"])
    p_mouse.add_argument("--width", type=int, default=1920, help="Screen pixel width reference (default 1920)")
    p_mouse.add_argument("--height", type=int, default=1080, help="Screen pixel height reference (default 1080)")
    p_mouse.add_argument("--scroll-clicks", type=int, default=3)
    add_json_flag(p_mouse)

    p_clip = sub.add_parser("clipboard", help="Read/write VM Session 1 clipboard or sync with Host")
    p_clip.add_argument("action", choices=["get_vm", "set_vm", "host_to_vm", "vm_to_host", "type_host"])
    p_clip.add_argument("--text", default=None, help="Text payload for set_vm")
    add_json_flag(p_clip)

    p_gui = sub.add_parser("gui-launch", help="Launch a GUI tool visibly in Session 1 desktop")
    p_gui.add_argument("target", help="Tool alias (x64dbg, x64dbg-stealth, die, pe-bear, windbg, brave, notepad...) or path")
    p_gui.add_argument("--args", default="", help="Optional command arguments")
    p_gui.add_argument("--workdir", default="", help="Optional working directory")
    p_gui.add_argument("--wait-sec", type=float, default=1.5)
    p_gui.add_argument("--screenshot", default=None, help="Optional PNG screenshot path after launch")
    add_json_flag(p_gui)

    p_snap = sub.add_parser("snapshot", help="Manage VM snapshots")
    snap_sub = p_snap.add_subparsers(dest="snap_action", required=True)
    p_snap_list = snap_sub.add_parser("list", help="List snapshots")
    add_json_flag(p_snap_list)
    p_snap_take = snap_sub.add_parser("take", help="Take a snapshot")
    p_snap_take.add_argument("name", help="Snapshot name")
    p_snap_take.add_argument("--description", default="", help="Optional snapshot description")
    add_json_flag(p_snap_take)
    p_snap_restore = snap_sub.add_parser("restore", help="Restore a snapshot")
    p_snap_restore.add_argument("name", help="Snapshot name")
    add_json_flag(p_snap_restore)
    p_snap_delete = snap_sub.add_parser("delete", help="Delete a snapshot")
    p_snap_delete.add_argument("name", help="Snapshot name")
    add_json_flag(p_snap_delete)

    p_audit = sub.add_parser("audit", help="Run vm-audit.exe --json inside VM")
    p_audit.add_argument("--vmp-only", action="store_true", help="Only evaluate VMProtect-relevant checks")
    p_audit.add_argument("--timeout", type=int, default=60, help="Audit timeout in seconds")
    add_json_flag(p_audit)

    p_bm = sub.add_parser("benchmark", help="Run stealth or anti-debug benchmark suite")
    p_bm.add_argument("suite", choices=["vm-audit", "anti-debug-audit", "vmaware", "al-khaser"])
    p_bm.add_argument("--check", dest="checks", action="append", default=None, help="al-khaser check name")
    p_bm.add_argument("--sleep-sec", type=int, default=2)
    p_bm.add_argument("--timeout", type=int, default=240)
    add_json_flag(p_bm)

    p_triage = sub.add_parser("re-triage", help="Static PE/DIE/entropy/hash/strings triage inside VM")
    p_triage.add_argument("path", help="Target file path inside VM")
    p_triage.add_argument("--floss", action="store_true", help="Run Mandiant FLOSS instead of strings64")
    p_triage.add_argument("--max-strings", type=int, default=40)
    p_triage.add_argument("--timeout", type=int, default=120)
    add_json_flag(p_triage)

    p_plist = sub.add_parser("proc-list", help="List guest processes and network sockets")
    p_plist.add_argument("--filter", default="", help="Process name filter")
    p_plist.add_argument("--no-network", action="store_true")
    p_plist.add_argument("--no-cmdline", action="store_true")
    add_json_flag(p_plist)

    p_pinsp = sub.add_parser("proc-inspect", help="Inspect process DLLs and sockets")
    p_pinsp.add_argument("target", help="PID or process name")
    p_pinsp.add_argument("--no-dlls", action="store_true")
    p_pinsp.add_argument("--no-network", action="store_true")
    add_json_flag(p_pinsp)

    p_ws = sub.add_parser("workspace", help="Operate inside guest ai work folder safely")
    p_ws.add_argument("action", choices=["list", "read", "write", "mkdir", "delete", "info"])
    p_ws.add_argument("--path", default="", help="Relative path inside ai work")
    p_ws.add_argument("--content", default="", help="Content for write")
    p_ws.add_argument("--encoding", default="utf-8", choices=["utf-8", "hex", "base64"])
    p_ws.add_argument("--max-bytes", type=int, default=65536)
    add_json_flag(p_ws)

    p_dbg_exec = sub.add_parser("debug-exec", help="Run headless CDB inside VM over SSH")
    p_dbg_exec.add_argument("--exe", required=True, help="Target executable path inside VM")
    p_dbg_exec.add_argument("--args", default="", help="Arguments passed to target executable")
    p_dbg_exec.add_argument(
        "--cdb-cmd",
        default=".echo === MODULES ===; lm; .echo === REGISTERS ===; r; .echo === DISASM ===; u @rip L10; q",
        help="Semicolon-separated CDB commands",
    )
    p_dbg_exec.add_argument("--cdb-path", default=None, help="Explicit cdb.exe path inside VM")
    p_dbg_exec.add_argument("--skip-initial-bp", action="store_true", help="Pass -g to skip initial breakpoint")
    p_dbg_exec.add_argument("--no-auto-quit", action="store_true", help="Do not auto-append '; q'")
    p_dbg_exec.add_argument("--timeout", type=int, default=120, help="Timeout in seconds")
    add_json_flag(p_dbg_exec)

    p_dbg_att = sub.add_parser("debug-attach", help="Attach headless CDB to a running guest PID")
    p_dbg_att.add_argument("--pid", type=int, required=True)
    p_dbg_att.add_argument("--cdb-cmd", default=".echo === MODULES ===; lm; .echo === STACKS ===; ~* k 10; r; qd")
    p_dbg_att.add_argument("--non-invasive", action="store_true", help="Pass -pv non-invasive attach")
    p_dbg_att.add_argument("--timeout", type=int, default=90)
    add_json_flag(p_dbg_att)

    p_dbg_srv = sub.add_parser("debug-server", help="Manage remote dbgsrv.exe inside VM")
    p_dbg_srv.add_argument("action", choices=["start", "stop", "status"], help="Action")
    p_dbg_srv.add_argument("--port", type=int, default=None, help="TCP port (default from profile: 5005)")
    add_json_flag(p_dbg_srv)

    p_sh = sub.add_parser("scyllahide", help="Inspect or update guest ScyllaHide INI config")
    p_sh.add_argument("action", choices=["get", "list_profiles", "set_profile", "set_options"])
    p_sh.add_argument("--profile-name", default=None)
    p_sh.add_argument("--settings-json", default=None, help="JSON object of INI key=value settings")
    add_json_flag(p_sh)

    p_stealth = sub.add_parser("stealth-mode", help="Toggle optional guest debug listeners on/off")
    p_stealth.add_argument("state", choices=["on", "off"], help="on = stop debug listeners; off = start dbgsrv")
    add_json_flag(p_stealth)

    p_prof = sub.add_parser("profile", help="Inspect or update host VM profile settings")
    p_prof.add_argument("action", choices=["get", "set"])
    p_prof.add_argument("--updates-json", default=None, help="JSON object of editable profile keys")
    add_json_flag(p_prof)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    ns = parser.parse_args(argv)
    as_json = bool(getattr(ns, "as_json", False))

    profile_path = ns.profile or (Path(os.environ["VM_PROFILE"]) if os.environ.get("VM_PROFILE") else None)

    try:
        ctrl = VMController(profile_path=profile_path)
        cmd = ns.command

        if cmd == "status":
            result = ctrl.status(check_ssh=not ns.no_ssh)
        elif cmd == "start":
            result = ctrl.start(
                headless=ns.headless,
                separate=ns.separate,
                memory_mb=ns.memory,
                cpu_brand=ns.cpu_brand,
                wait_for_ssh=ns.wait_for_ssh,
                wait_timeout=ns.timeout,
            )
        elif cmd == "stop":
            result = ctrl.stop(acpi=ns.acpi, wait=ns.wait, wait_timeout=ns.timeout)
        elif cmd == "reboot":
            result = ctrl.reboot(hard=ns.hard)
        elif cmd == "exec":
            result = ctrl.exec(ns.cmd, powershell=ns.powershell, timeout=ns.timeout)
        elif cmd == "upload":
            result = ctrl.upload(ns.local, ns.remote, timeout=ns.timeout)
        elif cmd == "download":
            result = ctrl.download(ns.remote, ns.local, recursive=ns.recursive, timeout=ns.timeout)
        elif cmd == "screenshot":
            result = ctrl.screenshot(ns.out, include_base64=ns.base64)
        elif cmd == "memory-dump":
            result = ctrl.memory_dump(ns.out, fmt=ns.format, paging=ns.paging, timeout=ns.timeout)
        elif cmd == "type":
            result = ctrl.type_text(ns.text)
        elif cmd == "key":
            result = ctrl.send_key(ns.scancode_or_keyname)
        elif cmd == "mouse":
            result = ctrl.mouse(
                ns.action,
                x=ns.x,
                y=ns.y,
                button=ns.button,
                screen_width=ns.width,
                screen_height=ns.height,
                x2=ns.x2,
                y2=ns.y2,
                scroll_clicks=ns.scroll_clicks,
            )
        elif cmd == "clipboard":
            result = ctrl.clipboard(ns.action, text=ns.text)
        elif cmd == "gui-launch":
            result = ctrl.gui_launch(
                ns.target,
                args=ns.args,
                workdir=ns.workdir,
                wait_sec=ns.wait_sec,
                screenshot_path=ns.screenshot,
            )
        elif cmd == "snapshot":
            if ns.snap_action == "list":
                result = ctrl.snapshot_list()
            elif ns.snap_action == "take":
                result = ctrl.snapshot_take(ns.name, description=ns.description)
            elif ns.snap_action == "restore":
                result = ctrl.snapshot_restore(ns.name)
            elif ns.snap_action == "delete":
                result = ctrl.snapshot_delete(ns.name)
            else:
                raise ControllerError(f"Unknown snapshot action: {ns.snap_action}")
        elif cmd == "audit":
            result = ctrl.audit(vmp_only=ns.vmp_only, timeout=ns.timeout)
        elif cmd == "benchmark":
            result = ctrl.run_benchmark(ns.suite, checks=ns.checks, sleep_sec=ns.sleep_sec, timeout=ns.timeout)
        elif cmd == "re-triage":
            result = ctrl.re_triage(ns.path, run_floss=ns.floss, max_strings=ns.max_strings, timeout=ns.timeout)
        elif cmd == "proc-list":
            result = ctrl.proc_list(
                filter_name=ns.filter,
                include_network=not ns.no_network,
                include_cmdline=not ns.no_cmdline,
            )
        elif cmd == "proc-inspect":
            result = ctrl.proc_inspect(
                ns.target,
                include_dlls=not ns.no_dlls,
                include_network=not ns.no_network,
            )
        elif cmd == "workspace":
            result = ctrl.workspace(
                ns.action,
                rel_path=ns.path,
                content=ns.content,
                encoding=ns.encoding,
                max_bytes=ns.max_bytes,
            )
        elif cmd == "debug-exec":
            result = ctrl.debug_exec(
                exe=ns.exe,
                args=ns.args,
                cdb_cmd=ns.cdb_cmd,
                cdb_path=ns.cdb_path,
                skip_initial_bp=ns.skip_initial_bp,
                auto_quit=not ns.no_auto_quit,
                timeout=ns.timeout,
            )
        elif cmd == "debug-attach":
            result = ctrl.debug_attach(
                pid=ns.pid,
                cdb_cmd=ns.cdb_cmd,
                non_invasive=ns.non_invasive,
                timeout=ns.timeout,
            )
        elif cmd == "debug-server":
            result = ctrl.debug_server(ns.action, port=ns.port)
        elif cmd == "scyllahide":
            settings = json.loads(ns.settings_json) if ns.settings_json else None
            result = ctrl.scyllahide_config(ns.action, profile=ns.profile_name, settings=settings)
        elif cmd == "stealth-mode":
            result = ctrl.stealth_mode(ns.state)
        elif cmd == "profile":
            updates = json.loads(ns.updates_json) if ns.updates_json else None
            result = ctrl.profile_config(ns.action, updates=updates)
        else:
            raise ControllerError(f"Unhandled command: {cmd}")

        if as_json:
            print(json.dumps(result, indent=2))
        else:
            _print_human(result)

        if cmd in ("exec", "debug-exec", "debug-attach") and not result.get("ok", True):
            return int(result.get("exit_code") or 1)
        return 0

    except ControllerError as exc:
        err_payload = {"ok": False, "error": str(exc), "details": exc.details}
        if as_json:
            print(json.dumps(err_payload, indent=2))
        else:
            sys.stderr.write(f"ERROR: {exc}\n")
        return 1
    except Exception as exc:  # pragma: no cover
        err_payload = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        if as_json:
            print(json.dumps(err_payload, indent=2))
        else:
            sys.stderr.write(f"UNEXPECTED ERROR: {type(exc).__name__}: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

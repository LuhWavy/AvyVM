#!/usr/bin/env python3
"""Zero-daemon Host <-> QEMU VM clipboard bridge and out-of-band QMP typer."""
from __future__ import annotations

import argparse
import base64
import ctypes
from ctypes import wintypes
import hashlib
import json
import socket
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parent.parent
PROFILE_PATH = PROJECT_ROOT / 'ai-control' / 'vm_profile_qemu.json'

CF_UNICODETEXT = 13
GMEM_MOVEABLE = 0x0002

user32 = ctypes.WinDLL('user32', use_last_error=True)
kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)

user32.OpenClipboard.argtypes = [wintypes.HWND]
user32.OpenClipboard.restype = wintypes.BOOL
user32.CloseClipboard.argtypes = []
user32.CloseClipboard.restype = wintypes.BOOL
user32.EmptyClipboard.argtypes = []
user32.EmptyClipboard.restype = wintypes.BOOL
user32.IsClipboardFormatAvailable.argtypes = [wintypes.UINT]
user32.IsClipboardFormatAvailable.restype = wintypes.BOOL
user32.GetClipboardData.argtypes = [wintypes.UINT]
user32.GetClipboardData.restype = ctypes.c_void_p
user32.SetClipboardData.argtypes = [wintypes.UINT, ctypes.c_void_p]
user32.SetClipboardData.restype = ctypes.c_void_p

kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
kernel32.GlobalAlloc.restype = ctypes.c_void_p
kernel32.GlobalFree.argtypes = [ctypes.c_void_p]
kernel32.GlobalFree.restype = ctypes.c_void_p
kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
kernel32.GlobalLock.restype = ctypes.c_void_p
kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
kernel32.GlobalUnlock.restype = wintypes.BOOL


def load_cfg(profile_path: Path = PROFILE_PATH) -> dict:
    data = json.loads(profile_path.read_text(encoding='utf-8'))
    return {
        'host': data.get('ssh_host', '127.0.0.1'),
        'port': int(data.get('ssh_port', 2223)),
        'user': data.get('ssh_user', 'Alex'),
        'key': str(data.get('ssh_key', PROJECT_ROOT / 'ai-control' / 'keys' / 'vm_ed25519')),
        'qmp_host': data.get('qmp_host', '127.0.0.1'),
        'qmp_port': int(data.get('qmp_port', 4445)),
    }


def _open_clipboard_retry(retries: int = 8, delay: float = 0.04) -> None:
    for _ in range(retries):
        if user32.OpenClipboard(None):
            return
        time.sleep(delay)
    raise OSError(f'OpenClipboard failed (err={ctypes.get_last_error()})')


def get_host_clipboard() -> str | None:
    if not user32.IsClipboardFormatAvailable(CF_UNICODETEXT):
        return None
    _open_clipboard_retry()
    try:
        handle = user32.GetClipboardData(CF_UNICODETEXT)
        if not handle:
            return None
        ptr = kernel32.GlobalLock(handle)
        if not ptr:
            return None
        try:
            return ctypes.wstring_at(ptr)
        finally:
            kernel32.GlobalUnlock(handle)
    finally:
        user32.CloseClipboard()


def set_host_clipboard(text: str) -> None:
    buf = ctypes.create_unicode_buffer(text)
    nbytes = ctypes.sizeof(buf)
    hmem = kernel32.GlobalAlloc(GMEM_MOVEABLE, nbytes)
    if not hmem:
        raise MemoryError('GlobalAlloc failed')
    ptr = kernel32.GlobalLock(hmem)
    if not ptr:
        kernel32.GlobalFree(hmem)
        raise MemoryError('GlobalLock failed')
    ctypes.memmove(ptr, ctypes.addressof(buf), nbytes)
    kernel32.GlobalUnlock(hmem)

    _open_clipboard_retry()
    try:
        if not user32.EmptyClipboard():
            kernel32.GlobalFree(hmem)
            raise OSError(f'EmptyClipboard failed (err={ctypes.get_last_error()})')
        if not user32.SetClipboardData(CF_UNICODETEXT, hmem):
            kernel32.GlobalFree(hmem)
            raise OSError(f'SetClipboardData failed (err={ctypes.get_last_error()})')
    finally:
        user32.CloseClipboard()


def _ssh_ps(cfg: dict, ps_script: str, timeout: int = 15) -> subprocess.CompletedProcess:
    encoded = base64.b64encode(ps_script.encode('utf-16le')).decode('ascii')
    cmd = [
        'ssh.exe',
        '-o', 'BatchMode=yes',
        '-o', 'StrictHostKeyChecking=accept-new',
        '-o', 'ConnectTimeout=5',
        '-p', str(cfg['port']),
        '-i', cfg['key'],
        f"{cfg['user']}@{cfg['host']}",
        f'powershell -NoProfile -NonInteractive -EncodedCommand {encoded}',
    ]
    return subprocess.run(
        cmd, capture_output=True, text=True, timeout=timeout, check=False,
        creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
    )


def _is_guest_session_active(cfg: dict) -> tuple[bool, str]:
    res = _ssh_ps(cfg, 'query user 2>&1', timeout=10)
    out = (res.stdout or '') + (res.stderr or '')
    for line in out.splitlines():
        if cfg['user'].lower() in line.lower() and 'active' in line.lower():
            return True, line.strip()
    return False, out.strip() or 'No active interactive session'


def host_to_vm(cfg: dict, text: str | None = None) -> tuple[bool, str]:
    if text is None:
        text = get_host_clipboard()
    if text is None:
        return False, 'Host clipboard does not contain text.'

    active, sess_info = _is_guest_session_active(cfg)
    if not active:
        return False, (
            f'Guest user {cfg["user"]} does not have an Active desktop session ({sess_info}). '
            'Sign into the VM desktop or use "type-host" for login/lock screen typing.'
        )

    b64_utf8 = base64.b64encode(text.encode('utf-8')).decode('ascii')
    ps = f"""
$t = Join-Path $env:LOCALAPPDATA 'Temp'
$inF = Join-Path $t 'clip_in.b64'
$dnF = Join-Path $t 'clip_in.done'
Remove-Item -Path $dnF -Force -ErrorAction SilentlyContinue
Set-Content -Path $inF -Value '{b64_utf8}' -Encoding Ascii
$r = & schtasks.exe /Run /TN '\\UserClipWrite' 2>&1
if ($LASTEXITCODE -ne 0) {{ throw ($r -join ' ') }}
for ($i = 0; $i -lt 40; $i++) {{
    if (Test-Path $dnF) {{
        $st = (Get-Content -Raw -Path $dnF).Trim()
        Write-Output "CLIP_WRITE=$st"
        exit 0
    }}
    Start-Sleep -Milliseconds 100
}}
throw 'Timed out waiting for UserClipWrite'
"""
    res = _ssh_ps(cfg, ps, timeout=15)
    if res.returncode != 0 or 'CLIP_WRITE=OK' not in (res.stdout or ''):
        return False, (res.stderr or res.stdout or 'host-to-vm failed').strip()
    return True, f'Copied {len(text)} chars from Host -> VM clipboard.'


def vm_to_host(cfg: dict) -> tuple[bool, str, str | None]:
    active, sess_info = _is_guest_session_active(cfg)
    if not active:
        return False, f'Guest user {cfg["user"]} has no Active desktop session ({sess_info}).', None

    ps = """
$t = Join-Path $env:LOCALAPPDATA 'Temp'
$outF = Join-Path $t 'clip_out.b64'
$dnF = Join-Path $t 'clip_out.done'
Remove-Item -Path $dnF -Force -ErrorAction SilentlyContinue
$r = & schtasks.exe /Run /TN '\\UserClipRead' 2>&1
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
    res = _ssh_ps(cfg, ps, timeout=15)
    if res.returncode != 0:
        return False, (res.stderr or res.stdout or 'vm-to-host failed').strip(), None

    status = ''
    b64 = ''
    for line in (res.stdout or '').splitlines():
        if line.startswith('CLIP_STATUS='):
            status = line.split('=', 1)[1].strip()
        elif line.startswith('CLIP_B64='):
            b64 = line.split('=', 1)[1].strip()

    if status == 'EMPTY':
        return True, 'VM clipboard is empty (or non-text).', None
    if status != 'OK':
        return False, f'Unexpected UserClipRead status: {status!r}', None

    text = base64.b64decode(b64).decode('utf-8') if b64 else ''
    set_host_clipboard(text)
    return True, f'Copied {len(text)} chars from VM -> Host clipboard.', text


QMP_KEYMAP = {
    ' ': ('spc', False), '\n': ('ret', False), '\r': ('ret', False), '\t': ('tab', False),
    '-': ('minus', False), '_': ('minus', True), '=': ('equal', False), '+': ('equal', True),
    '[': ('bracket_left', False), '{': ('bracket_left', True),
    ']': ('bracket_right', False), '}': ('bracket_right', True),
    ';': ('semicolon', False), ':': ('semicolon', True),
    "'": ('apostrophe', False), '"': ('apostrophe', True),
    '`': ('grave_accent', False), '~': ('grave_accent', True),
    '\\': ('backslash', False), '|': ('backslash', True),
    ',': ('comma', False), '<': ('comma', True),
    '.': ('dot', False), '>': ('dot', True),
    '/': ('slash', False), '?': ('slash', True),
    '!': ('1', True), '@': ('2', True), '#': ('3', True), '$': ('4', True), '%': ('5', True),
    '^': ('6', True), '&': ('7', True), '*': ('8', True), '(': ('9', True), ')': ('0', True),
}


def _qmp_cmd(sock: socket.socket, f, payload: dict) -> dict:
    sock.sendall((json.dumps(payload) + '\r\n').encode('utf-8'))
    while True:
        line = f.readline()
        if not line:
            raise RuntimeError('QMP connection closed')
        msg = json.loads(line)
        if 'event' in msg:
            continue
        return msg


def type_host_qmp(cfg: dict, text: str | None = None) -> tuple[bool, str]:
    if text is None:
        text = get_host_clipboard()
    if not text:
        return False, 'Host clipboard is empty or non-text.'

    with socket.create_connection((cfg['qmp_host'], cfg['qmp_port']), timeout=5) as sock:
        f = sock.makefile('r', encoding='utf-8')
        _ = json.loads(f.readline())  # QMP greeting
        r = _qmp_cmd(sock, f, {'execute': 'qmp_capabilities'})
        if 'error' in r:
            return False, f'qmp_capabilities failed: {r}'

        sent = 0
        for ch in text:
            if 'a' <= ch <= 'z' or '0' <= ch <= '9':
                qkey, shift = ch, False
            elif 'A' <= ch <= 'Z':
                qkey, shift = ch.lower(), True
            elif ch in QMP_KEYMAP:
                qkey, shift = QMP_KEYMAP[ch]
            else:
                continue
            keys = ([{'type': 'qcode', 'data': 'shift'}] if shift else []) + [{'type': 'qcode', 'data': qkey}]
            resp = _qmp_cmd(sock, f, {'execute': 'send-key', 'arguments': {'keys': keys, 'hold-time': 20}})
            if 'error' in resp:
                return False, f'QMP send-key error: {resp}'
            sent += 1
            time.sleep(0.015)
    return True, f'Typed {sent} characters into VM via out-of-band QMP HID.'


def _hash_text(text: str | None) -> str:
    if text is None:
        return ''
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def cmd_sync(cfg: dict, interval: float) -> int:
    print(f'Bidirectional Host <-> VM Clipboard Sync active (interval={interval:.1f}s).')
    print('Keep this window minimized; press Ctrl+C or close window to stop.\n')

    last_host_hash = _hash_text(get_host_clipboard())
    last_guest_hash = ''
    was_paused = False

    while True:
        try:
            cur_host = get_host_clipboard()
            cur_host_hash = _hash_text(cur_host)
            if cur_host is not None and cur_host_hash != last_host_hash:
                ok, msg = host_to_vm(cfg, cur_host)
                if ok:
                    last_host_hash = cur_host_hash
                    last_guest_hash = cur_host_hash
                    was_paused = False
                    print(f'[Host -> VM] {msg}', flush=True)
                elif not was_paused:
                    print(f'[Paused] {msg}', flush=True)
                    was_paused = True

            ok, msg, guest_text = vm_to_host(cfg)
            if ok:
                was_paused = False
                if guest_text is not None:
                    cur_guest_hash = _hash_text(guest_text)
                    if cur_guest_hash and cur_guest_hash != last_guest_hash and cur_guest_hash != last_host_hash:
                        last_guest_hash = cur_guest_hash
                        last_host_hash = cur_guest_hash
                        print(f'[VM -> Host] Copied {len(guest_text)} chars.', flush=True)
            elif not was_paused:
                print(f'[Paused] {msg}', flush=True)
                was_paused = True

            time.sleep(interval)
        except KeyboardInterrupt:
            print('\nClipboard sync stopped.')
            return 0
        except Exception as exc:
            if not was_paused:
                print(f'[Waiting for VM] {exc}', flush=True)
                was_paused = True
            time.sleep(max(interval, 2.0))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)

    sub.add_parser('host-to-vm', help='Copy Host clipboard text into VM Session 1 clipboard.')
    sub.add_parser('vm-to-host', help='Copy VM Session 1 clipboard text into Host clipboard.')
    sub.add_parser('type-host', help='Type Host clipboard ASCII text into VM via QMP (works on lock screen).')
    p_sync = sub.add_parser('sync', help='Live bidirectional Host <-> VM clipboard sync.')
    p_sync.add_argument('--interval', type=float, default=1.5, help='Polling interval in seconds (default 1.5).')

    args = parser.parse_args()
    cfg = load_cfg()

    if args.action == 'host-to-vm':
        ok, msg = host_to_vm(cfg)
        print(('[OK] ' if ok else '[ERROR] ') + msg)
        return 0 if ok else 1
    if args.action == 'vm-to-host':
        ok, msg, _ = vm_to_host(cfg)
        print(('[OK] ' if ok else '[ERROR] ') + msg)
        return 0 if ok else 1
    if args.action == 'type-host':
        ok, msg = type_host_qmp(cfg)
        print(('[OK] ' if ok else '[ERROR] ') + msg)
        return 0 if ok else 1
    if args.action == 'sync':
        return cmd_sync(cfg, max(0.5, args.interval))
    return 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as exc:
        print(f'[ERROR] {exc}', file=sys.stderr)
        sys.exit(1)

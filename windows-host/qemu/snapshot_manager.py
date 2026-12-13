#!/usr/bin/env python3
"""Offline QCOW2 + UEFI vars snapshot manager for Win10-LTSC-QEMU."""
import argparse
import json
import msvcrt
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
QEMU_IMG = HERE.parent / 'qemu-native' / 'runtime-11.1.3' / 'qemu-img.exe'
FALLBACK_QEMU_IMG = HERE / 'runtime-stable' / 'qemu-img.exe'
DISK_DIR = HERE / 'disk'
OVERLAY = DISK_DIR / 'win10-ltsc-session.qcow2'
VARS = DISK_DIR / 'uefi-vars.fd'
LOCK_FILE = DISK_DIR / 'launcher.lock'
VARS_SNAP_DIR = DISK_DIR / 'snapshots-vars'

VALID_NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')


def resolve_qemu_img() -> Path:
    if QEMU_IMG.is_file():
        return QEMU_IMG
    if FALLBACK_QEMU_IMG.is_file():
        return FALLBACK_QEMU_IMG
    raise RuntimeError(f'qemu-img.exe not found at {QEMU_IMG} or {FALLBACK_QEMU_IMG}')


def check_vm_stopped() -> None:
    """Strictly refuse to touch QCOW2/vars while QEMU is running or launcher.lock is held."""
    res = subprocess.run(
        ['tasklist', '/FI', 'IMAGENAME eq qemu-system-x86_64.exe', '/NH'],
        capture_output=True, text=True, check=False,
        creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
    )
    if 'qemu-system-x86_64.exe' in (res.stdout or ''):
        raise RuntimeError(
            'qemu-system-x86_64.exe is currently running! '
            'Shut down the VM cleanly (Stop Stealth VM.bat) before managing snapshots.'
        )

    if LOCK_FILE.exists():
        with open(LOCK_FILE, 'a+b') as lf:
            try:
                lf.seek(0)
                msvcrt.locking(lf.fileno(), msvcrt.LK_NBLCK, 1)
                msvcrt.locking(lf.fileno(), msvcrt.LK_UNLCK, 1)
            except OSError as exc:
                raise RuntimeError(
                    'launcher.lock is currently held by another process; refusing to touch QCOW2.'
                ) from exc


def validate_name(name: str) -> str:
    if not VALID_NAME_RE.match(name):
        raise ValueError(
            f'Invalid snapshot name {name!r}. Use 1-64 chars: letters, digits, ., _, - (must start with alphanumeric).'
        )
    return name


def vars_backup_path(name: str) -> Path:
    return VARS_SNAP_DIR / f'{name}.uefi-vars.fd'


def cmd_list(qemu_img: Path, as_json: bool) -> int:
    if not OVERLAY.is_file():
        raise RuntimeError(f'Overlay image not found: {OVERLAY}')
    proc = subprocess.run(
        [str(qemu_img), 'snapshot', '-l', str(OVERLAY)],
        capture_output=True, text=True, check=False,
        creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
    )
    if proc.returncode != 0:
        raise RuntimeError(f'qemu-img snapshot -l failed: {proc.stderr.strip() or proc.stdout.strip()}')

    vars_backups = {}
    if VARS_SNAP_DIR.is_dir():
        for p in sorted(VARS_SNAP_DIR.glob('*.uefi-vars.fd')):
            snap_name = p.name[:-len('.uefi-vars.fd')]
            vars_backups[snap_name] = {
                'path': str(p),
                'size': p.stat().st_size,
            }

    if as_json:
        print(json.dumps({
            'ok': True,
            'overlay': str(OVERLAY),
            'uefi_vars': str(VARS),
            'raw_snapshot_list': proc.stdout.strip(),
            'uefi_vars_backups': vars_backups,
        }, indent=2))
    else:
        print(f'Overlay: {OVERLAY}')
        print(proc.stdout.rstrip() or '(no snapshots)')
        print('\nSynced UEFI variable backups:')
        if not vars_backups:
            print('  (none)')
        else:
            for k, v in vars_backups.items():
                print(f'  - {k}: {v["path"]} ({v["size"]} bytes)')
    return 0


def cmd_create(qemu_img: Path, name: str, as_json: bool) -> int:
    validate_name(name)
    check_vm_stopped()
    if not OVERLAY.is_file():
        raise RuntimeError(f'Overlay image not found: {OVERLAY}')
    if not VARS.is_file():
        raise RuntimeError(f'UEFI vars file not found: {VARS}')

    VARS_SNAP_DIR.mkdir(parents=True, exist_ok=True)
    vpath = vars_backup_path(name)

    proc = subprocess.run(
        [str(qemu_img), 'snapshot', '-c', name, str(OVERLAY)],
        capture_output=True, text=True, check=False,
        creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
    )
    if proc.returncode != 0:
        raise RuntimeError(f'qemu-img snapshot -c failed: {proc.stderr.strip() or proc.stdout.strip()}')

    shutil.copy2(VARS, vpath)
    if as_json:
        print(json.dumps({
            'ok': True,
            'action': 'create',
            'snapshot': name,
            'overlay': str(OVERLAY),
            'uefi_vars_backup': str(vpath),
        }, indent=2))
    else:
        print(f'[OK] Created QCOW2 snapshot {name!r} and backed up UEFI vars -> {vpath}')
    return 0


def cmd_restore(qemu_img: Path, name: str, as_json: bool) -> int:
    validate_name(name)
    check_vm_stopped()
    if not OVERLAY.is_file():
        raise RuntimeError(f'Overlay image not found: {OVERLAY}')

    proc = subprocess.run(
        [str(qemu_img), 'snapshot', '-a', name, str(OVERLAY)],
        capture_output=True, text=True, check=False,
        creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
    )
    if proc.returncode != 0:
        raise RuntimeError(f'qemu-img snapshot -a failed: {proc.stderr.strip() or proc.stdout.strip()}')

    vpath = vars_backup_path(name)
    vars_restored = False
    if vpath.is_file():
        shutil.copy2(vpath, VARS)
        vars_restored = True

    if as_json:
        print(json.dumps({
            'ok': True,
            'action': 'restore',
            'snapshot': name,
            'uefi_vars_restored': vars_restored,
        }, indent=2))
    else:
        note = f'restored UEFI vars from {vpath}' if vars_restored else 'WARNING: no matching UEFI vars backup found'
        print(f'[OK] Restored QCOW2 snapshot {name!r} ({note})')
    return 0


def cmd_delete(qemu_img: Path, name: str, as_json: bool) -> int:
    validate_name(name)
    check_vm_stopped()
    if not OVERLAY.is_file():
        raise RuntimeError(f'Overlay image not found: {OVERLAY}')

    proc = subprocess.run(
        [str(qemu_img), 'snapshot', '-d', name, str(OVERLAY)],
        capture_output=True, text=True, check=False,
        creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
    )
    if proc.returncode != 0:
        raise RuntimeError(f'qemu-img snapshot -d failed: {proc.stderr.strip() or proc.stdout.strip()}')

    vpath = vars_backup_path(name)
    vars_deleted = False
    if vpath.is_file():
        vpath.unlink()
        vars_deleted = True

    if as_json:
        print(json.dumps({
            'ok': True,
            'action': 'delete',
            'snapshot': name,
            'uefi_vars_deleted': vars_deleted,
        }, indent=2))
    else:
        print(f'[OK] Deleted QCOW2 snapshot {name!r}' + (' and UEFI vars backup' if vars_deleted else ''))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--json', action='store_true', help='Emit JSON output.')
    sub = parser.add_subparsers(dest='action', required=True)

    sub.add_parser('list', help='List QCOW2 snapshots and synced UEFI vars backups.')
    p_create = sub.add_parser('create', help='Create an offline QCOW2 snapshot + UEFI vars backup.')
    p_create.add_argument('name', help='Snapshot name (alphanumeric, ., _, -).')
    p_restore = sub.add_parser('restore', help='Restore an offline QCOW2 snapshot + UEFI vars backup.')
    p_restore.add_argument('name', help='Snapshot name to restore.')
    p_delete = sub.add_parser('delete', help='Delete an offline QCOW2 snapshot + UEFI vars backup.')
    p_delete.add_argument('name', help='Snapshot name to delete.')

    args = parser.parse_args()
    qemu_img = resolve_qemu_img()

    if args.action == 'list':
        return cmd_list(qemu_img, args.json)
    if args.action == 'create':
        return cmd_create(qemu_img, args.name, args.json)
    if args.action == 'restore':
        return cmd_restore(qemu_img, args.name, args.json)
    if args.action == 'delete':
        return cmd_delete(qemu_img, args.name, args.json)
    return 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as exc:
        print(f'[ERROR] {exc}', file=sys.stderr)
        sys.exit(1)
